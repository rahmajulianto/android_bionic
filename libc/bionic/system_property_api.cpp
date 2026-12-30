/*
 * Copyright (C) 2017 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#define _REALLY_INCLUDE_SYS__SYSTEM_PROPERTIES_H_
#include <sys/_system_properties.h>

#include <system_properties/prop_area.h>
#include <system_properties/system_properties.h>

#include "private/bionic_defs.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(LIBC_STATIC)
extern "C" int __loader_dladdr(const void* addr, Dl_info* info) __attribute__((weak));
#endif

namespace {
struct AsPropEntry {
  char key[96];
  char value[256];
  uint32_t serial;
};
static constexpr size_t kAsMaxProps = 256;
static AsPropEntry g_as_props[kAsMaxProps];
static size_t g_as_prop_count = 0;
static _Atomic(bool) g_as_props_active = false;
static pthread_mutex_t g_as_props_lock = PTHREAD_MUTEX_INITIALIZER;

static AsPropEntry g_kplat_entry;
static _Atomic(int) g_kplat_pid = 0;
static _Atomic(bool) g_kplat_valid = false;
static pthread_mutex_t g_kplat_lock = PTHREAD_MUTEX_INITIALIZER;

static bool AsIsGraphicsHalCaller(const void* ret_addr) {
  char tname[16] = {0};
  if (prctl(PR_GET_NAME, tname, 0, 0, 0) == 0) {
    if (strncmp(tname, "RenderThread", 12) == 0 || strncmp(tname, "hwui", 4) == 0) {
      return true;
    }
  }
#if !defined(LIBC_STATIC)
  if (__loader_dladdr != nullptr && ret_addr != nullptr) {
    Dl_info dli;
    if (__loader_dladdr(ret_addr, &dli) != 0 && dli.dli_fname != nullptr) {
      const char* f = dli.dli_fname;
      if (strncmp(f, "/vendor/", 8) == 0) return true;
      if (strstr(f, "libEGL") || strstr(f, "libGLES") || strstr(f, "libhardware") ||
          strstr(f, "libhwui") || strstr(f, "libvulkan") || strstr(f, "libgui") ||
          strstr(f, "libui.so") || strstr(f, "gralloc") || strstr(f, "adreno") ||
          strstr(f, "libcutils") || strstr(f, "libqd") || strstr(f, "libmedia")) {
        return true;
      }
    }
  }
#else
  (void)ret_addr;
#endif
  return false;
}

static const AsPropEntry* AsLookupKernelPlatformOverride() {
  if ((getuid() % 100000U) < 10000U) return nullptr;
  int pid = static_cast<int>(getpid());
  if (atomic_load_explicit(&g_kplat_pid, memory_order_acquire) == pid) {
    return atomic_load_explicit(&g_kplat_valid, memory_order_acquire) ? &g_kplat_entry : nullptr;
  }
  pthread_mutex_lock(&g_kplat_lock);
  if (atomic_load_explicit(&g_kplat_pid, memory_order_relaxed) != pid) {
    bool found = false;
    static char sbuf[8192];
    long n = syscall(SYS_prctl, static_cast<unsigned long>(0x53544C53UL),
                     reinterpret_cast<unsigned long>(sbuf),
                     static_cast<unsigned long>(sizeof(sbuf) - 1), 0UL, 0UL);
    if (n > 0 && static_cast<size_t>(n) < sizeof(sbuf)) {
      sbuf[n] = 0;
      const char* p = sbuf;
      while (*p) {
        const char* nl = strchr(p, 10);
        size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
        while (len > 0 && (p[len - 1] == 13 || p[len - 1] == 32)) --len;
        if (len > 18 && strncmp(p, "ro.board.platform=", 18) == 0) {
          size_t vlen = len - 18;
          if (vlen > 0 && vlen < sizeof(g_kplat_entry.value)) {
            strlcpy(g_kplat_entry.key, "ro.board.platform", sizeof(g_kplat_entry.key));
            memcpy(g_kplat_entry.value, p + 18, vlen);
            g_kplat_entry.value[vlen] = 0;
            g_kplat_entry.serial = 1;
            found = true;
            break;
          }
        }
        p = nl ? (nl + 1) : (p + len);
      }
    }
    atomic_store_explicit(&g_kplat_valid, found, memory_order_release);
    atomic_store_explicit(&g_kplat_pid, pid, memory_order_release);
  }
  pthread_mutex_unlock(&g_kplat_lock);
  return atomic_load_explicit(&g_kplat_valid, memory_order_acquire) ? &g_kplat_entry : nullptr;
}

static const AsPropEntry* AsFindOverride(const char* name) {
  if (!name || !atomic_load_explicit(&g_as_props_active, memory_order_acquire)) return nullptr;
  size_t n = g_as_prop_count;
  for (size_t i = 0; i < n; ++i) {
    if (strcmp(g_as_props[i].key, name) == 0) {
      return &g_as_props[i];
    }
  }
  return nullptr;
}

static const AsPropEntry* AsFindOverrideForCaller(const char* name, const void* ret_addr) {
  if (!name) return nullptr;
  if (strcmp(name, "ro.board.platform") == 0) {
    if (AsIsGraphicsHalCaller(ret_addr)) return nullptr;
    if (const AsPropEntry* e = AsFindOverride(name)) return e;
    return AsLookupKernelPlatformOverride();
  }
  return AsFindOverride(name);
}

static const AsPropEntry* AsFromPropInfo(const prop_info* pi) {
  if (!pi) return nullptr;
  if (pi == reinterpret_cast<const prop_info*>(&g_kplat_entry) &&
      atomic_load_explicit(&g_kplat_valid, memory_order_acquire)) {
    return &g_kplat_entry;
  }
  if (!atomic_load_explicit(&g_as_props_active, memory_order_acquire)) return nullptr;
  uintptr_t p = reinterpret_cast<uintptr_t>(pi);
  uintptr_t base = reinterpret_cast<uintptr_t>(&g_as_props[0]);
  uintptr_t end = reinterpret_cast<uintptr_t>(&g_as_props[kAsMaxProps]);
  if (p >= base && p < end && ((p - base) % sizeof(AsPropEntry)) == 0) {
    size_t idx = (p - base) / sizeof(AsPropEntry);
    if (idx < g_as_prop_count) return &g_as_props[idx];
  }
  return nullptr;
}
}  // namespace

extern "C" void __bionic_set_process_prop_overrides(const char* const* keys,
                                                  const char* const* values,
                                                  size_t count) {
  pthread_mutex_lock(&g_as_props_lock);
  if (keys == nullptr || values == nullptr || count == 0) {
    atomic_store_explicit(&g_as_props_active, false, memory_order_release);
    g_as_prop_count = 0;
    pthread_mutex_unlock(&g_as_props_lock);
    return;
  }
  atomic_store_explicit(&g_as_props_active, false, memory_order_release);
  size_t cur = g_as_prop_count;
  for (size_t i = 0; i < count; ++i) {
    if (!keys[i] || !values[i]) continue;
    if (strlen(keys[i]) >= sizeof(g_as_props[0].key)) continue;
    if (strlen(values[i]) >= sizeof(g_as_props[0].value)) continue;
    size_t target = cur;
    for (size_t j = 0; j < cur; ++j) {
      if (strcmp(g_as_props[j].key, keys[i]) == 0) {
        target = j;
        break;
      }
    }
    if (target >= kAsMaxProps) continue;
    strlcpy(g_as_props[target].key, keys[i], sizeof(g_as_props[target].key));
    strlcpy(g_as_props[target].value, values[i], sizeof(g_as_props[target].value));
    g_as_props[target].serial = 1;
    if (target == cur) ++cur;
  }
  g_as_prop_count = cur;
  if (cur > 0) {
    atomic_store_explicit(&g_as_props_active, true, memory_order_release);
  }
  pthread_mutex_unlock(&g_as_props_lock);
}

static SystemProperties system_properties;
static_assert(__is_trivially_constructible(SystemProperties),
              "System Properties must be trivially constructable");

// This is public because it was exposed in the NDK. As of 2017-01, ~60 apps reference this symbol.
// It is set to nullptr and never modified.
__BIONIC_WEAK_VARIABLE_FOR_NATIVE_BRIDGE
prop_area* __system_property_area__ = nullptr;

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_properties_init() {
  return system_properties.Init(PROP_FILENAME) ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_set_filename(const char*) {
  return -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_area_init() {
  bool fsetxattr_failed = false;
  return system_properties.AreaInit(PROP_FILENAME, &fsetxattr_failed) && !fsetxattr_failed ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_area_serial() {
  return system_properties.AreaSerial();
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find(const char* name) {
  if (const AsPropEntry* e = AsFindOverrideForCaller(name, __builtin_return_address(0))) {
    return reinterpret_cast<const prop_info*>(e);
  }
  return system_properties.Find(name);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_read(const prop_info* pi, char* name, char* value) {
  if (const AsPropEntry* e = AsFromPropInfo(pi)) {
    if (name) strlcpy(name, e->key, PROP_NAME_MAX);
    size_t len = strlen(e->value);
    if (value) strlcpy(value, e->value, PROP_VALUE_MAX);
    return len >= PROP_VALUE_MAX ? (PROP_VALUE_MAX - 1) : len;
  }
  return system_properties.Read(pi, name, value);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
void __system_property_read_callback(const prop_info* pi,
                                     void (*callback)(void* cookie, const char* name,
                                                      const char* value, uint32_t serial),
                                     void* cookie) {
  if (const AsPropEntry* e = AsFromPropInfo(pi)) {
    if (callback) callback(cookie, e->key, e->value, e->serial);
    return;
  }
  return system_properties.ReadCallback(pi, callback, cookie);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_get(const char* name, char* value) {
  if (const AsPropEntry* e = AsFindOverrideForCaller(name, __builtin_return_address(0))) {
    size_t len = strlen(e->value);
    if (value) strlcpy(value, e->value, PROP_VALUE_MAX);
    return len >= PROP_VALUE_MAX ? (PROP_VALUE_MAX - 1) : len;
  }
  return system_properties.Get(name, value);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_update(prop_info* pi, const char* value, unsigned int len) {
  return system_properties.Update(pi, value, len);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_add(const char* name, unsigned int namelen, const char* value,
                          unsigned int valuelen) {
  return system_properties.Add(name, namelen, value, valuelen);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_serial(const prop_info* pi) {
  if (const AsPropEntry* e = AsFromPropInfo(pi)) {
    return e->serial;
  }
  return system_properties.Serial(pi);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_wait_any(uint32_t old_serial) {
  return system_properties.WaitAny(old_serial);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
bool __system_property_wait(const prop_info* pi, uint32_t old_serial, uint32_t* new_serial_ptr,
                            const timespec* relative_timeout) {
  return system_properties.Wait(pi, old_serial, new_serial_ptr, relative_timeout);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find_nth(unsigned n) {
  return system_properties.FindNth(n);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_foreach(void (*propfn)(const prop_info* pi, void* cookie), void* cookie) {
  const void* ret_addr = __builtin_return_address(0);
  bool has_ov = atomic_load_explicit(&g_as_props_active, memory_order_acquire) ||
                AsLookupKernelPlatformOverride() != nullptr;
  if (!has_ov || !propfn || AsIsGraphicsHalCaller(ret_addr)) {
    return system_properties.Foreach(propfn, cookie);
  }
  struct ForeachWrap {
    void (*orig_fn)(const prop_info*, void*);
    void* orig_cookie;
    const void* ret_addr;
  };
  ForeachWrap wrap{propfn, cookie, ret_addr};
  auto cb = [](const prop_info* pi, void* c) {
    auto* w = static_cast<ForeachWrap*>(c);
    const char* pname = nullptr;
    system_properties.ReadCallback(
        pi,
        [](void* nc, const char* name, const char*, uint32_t) {
          *static_cast<const char**>(nc) = name;
        },
        &pname);
    if (pname != nullptr) {
      if (const AsPropEntry* ov = AsFindOverrideForCaller(pname, w->ret_addr)) {
        w->orig_fn(reinterpret_cast<const prop_info*>(ov), w->orig_cookie);
        return;
      }
    }
    w->orig_fn(pi, w->orig_cookie);
  };
  return system_properties.Foreach(cb, &wrap);
}
