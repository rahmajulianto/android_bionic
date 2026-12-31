/*
 * Copyright (C) 2020 The Android Open Source Project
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

/*
 * Backport of AOSP Bionic flat AtexitArray (bionic/libc/bionic/atexit.cpp)
 * onto Android 10 libc. Replaces the legacy OpenBSD linked-list page header
 * with a contiguous AtexitEntry table and recompaction logic, growing via
 * mmap + memcpy + munmap so Android 10 seccomp policies (which block or
 * restrict MREMAP_MAYMOVE) never trigger SIGSYS.
 */

#include "atexit.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/prctl.h>
#include <sys/types.h>

#include <async_safe/log.h>

#include "private/bionic_page.h"

extern void __libc_stdio_cleanup(void);
extern void __unregister_atfork(void* dso);

typedef struct AtexitEntry {
  void (*fn)(void*);  /* the __cxa_atexit callback */
  void* arg;          /* argument for fn callback */
  void* dso;          /* shared module handle */
} AtexitEntry;

typedef struct AtexitArray {
  AtexitEntry* array_;
  size_t size_;
  size_t extracted_count_;
  size_t capacity_;
  uint64_t total_appends_;
} AtexitArray;

static inline size_t atexit_page_start_of_index(size_t idx) {
  return PAGE_START(idx * sizeof(AtexitEntry));
}

static inline size_t atexit_page_end_of_index(size_t idx) {
  return PAGE_END(idx * sizeof(AtexitEntry));
}

static inline bool atexit_array_needs_recompaction(const AtexitArray* a) {
  return atexit_page_end_of_index(a->size_ - a->extracted_count_) <
         atexit_page_end_of_index(a->size_);
}

static void atexit_array_set_writable(AtexitArray* a, bool writable,
                                      size_t start_idx, size_t num_entries) {
  if (a->array_ == NULL || num_entries == 0) return;

  const size_t start_byte = atexit_page_start_of_index(start_idx);
  const size_t stop_byte = atexit_page_end_of_index(start_idx + num_entries);
  const size_t byte_len = stop_byte - start_byte;
  if (byte_len == 0) return;

  const int prot = PROT_READ | (writable ? PROT_WRITE : 0);
  if (mprotect((char*)a->array_ + start_byte, byte_len, prot) != 0) {
    async_safe_fatal("mprotect failed on atexit array: %m");
  }
}

static bool atexit_array_next_capacity(size_t capacity, size_t* result) {
  if (capacity == 0) {
    *result = PAGE_END(sizeof(AtexitEntry)) / sizeof(AtexitEntry);
    return true;
  }
  size_t num_bytes = 0;
  if (__builtin_mul_overflow(atexit_page_end_of_index(capacity), (size_t)2, &num_bytes)) {
    async_safe_format_log(ANDROID_LOG_WARN, "libc",
                          "__cxa_atexit: capacity calculation overflow");
    return false;
  }
  *result = num_bytes / sizeof(AtexitEntry);
  return true;
}

static __attribute__((noinline)) bool atexit_array_expand_capacity(AtexitArray* a) {
  size_t new_capacity = 0;
  if (!atexit_array_next_capacity(a->capacity_, &new_capacity)) return false;
  const size_t new_capacity_bytes = atexit_page_end_of_index(new_capacity);
  const size_t old_capacity_bytes = a->capacity_ > 0 ? atexit_page_end_of_index(a->capacity_) : 0;

  /*
   * Android 10 seccomp policies (mediaswcodec, mediacodec, crash_dump,
   * configstore) disallow or restrict MREMAP_MAYMOVE, while mmap,
   * mprotect(PROT_READ|PROT_WRITE), munmap, madvise, and prctl(PR_SET_VMA)
   * are permitted everywhere. Grow via mmap + memcpy + munmap so the table
   * remains a single contiguous [anon:atexit handlers] VMA without mremap.
   */
  void* new_pages = mmap(NULL, new_capacity_bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (new_pages == MAP_FAILED) {
    async_safe_format_log(ANDROID_LOG_WARN, "libc",
                          "__cxa_atexit: mmap failed to allocate %zu bytes: %m",
                          new_capacity_bytes);
    return false;
  }

  if (a->array_ != NULL) {
    memcpy(new_pages, a->array_, a->size_ * sizeof(AtexitEntry));
    munmap(a->array_, old_capacity_bytes);
  }

  prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, new_pages, new_capacity_bytes, "atexit handlers");
  a->array_ = (AtexitEntry*)new_pages;
  a->capacity_ = new_capacity;
  atexit_array_set_writable(a, false, 0, a->capacity_);
  return true;
}

static __attribute__((noinline)) bool atexit_array_append_entry(AtexitArray* a,
                                                                const AtexitEntry entry) {
  if (a->size_ >= a->capacity_ && !atexit_array_expand_capacity(a)) return false;

  size_t idx = a->size_++;

  atexit_array_set_writable(a, true, idx, 1);
  a->array_[idx] = entry;
  ++a->total_appends_;
  atexit_array_set_writable(a, false, idx, 1);

  return true;
}

static __attribute__((noinline)) AtexitEntry atexit_array_extract_entry(AtexitArray* a,
                                                                        size_t idx) {
  AtexitEntry result = a->array_[idx];
  const AtexitEntry empty = { NULL, NULL, NULL };

  atexit_array_set_writable(a, true, idx, 1);
  a->array_[idx] = empty;
  ++a->extracted_count_;
  atexit_array_set_writable(a, false, idx, 1);

  return result;
}

static __attribute__((noinline)) void atexit_array_recompact(AtexitArray* a) {
  if (!atexit_array_needs_recompaction(a)) return;

  atexit_array_set_writable(a, true, 0, a->size_);

  size_t src = 0, dst = 0;
  while (src < a->size_ && a->array_[src].fn != NULL) {
    ++src;
    ++dst;
  }

  const AtexitEntry empty = { NULL, NULL, NULL };
  for (; src < a->size_; ++src) {
    const AtexitEntry entry = a->array_[src];
    a->array_[src] = empty;
    if (entry.fn != NULL) {
      a->array_[dst++] = entry;
    }
  }

  size_t old_bytes = atexit_page_end_of_index(a->size_);
  size_t new_bytes = atexit_page_end_of_index(dst);
  if (new_bytes < old_bytes) {
    madvise((char*)a->array_ + new_bytes, old_bytes - new_bytes, MADV_DONTNEED);
  }

  atexit_array_set_writable(a, false, 0, a->size_);

  a->size_ = dst;
  a->extracted_count_ = 0;
}

static __attribute__((used)) AtexitArray g_array;
static pthread_mutex_t g_atexit_lock = PTHREAD_MUTEX_INITIALIZER;

static inline void atexit_lock(void) {
  pthread_mutex_lock(&g_atexit_lock);
}

static inline void atexit_unlock(void) {
  pthread_mutex_unlock(&g_atexit_lock);
}

int __cxa_atexit(void (*func)(void*), void* arg, void* dso) {
  int result = -1;

  if (func != NULL) {
    const AtexitEntry entry = { .fn = func, .arg = arg, .dso = dso };
    atexit_lock();
    if (atexit_array_append_entry(&g_array, entry)) {
      result = 0;
    }
    atexit_unlock();
  }

  return result;
}

void __cxa_finalize(void* dso) {
  atexit_lock();

  static uint32_t call_depth = 0;
  ++call_depth;

restart:;
  const uint64_t total_appends = g_array.total_appends_;

  for (size_t idx = g_array.size_; idx > 0; --idx) {
    const size_t i = idx - 1;
    if (g_array.array_[i].fn == NULL || (dso != NULL && g_array.array_[i].dso != dso)) {
      continue;
    }

    const AtexitEntry entry = atexit_array_extract_entry(&g_array, i);

    atexit_unlock();
    entry.fn(entry.arg);
    atexit_lock();

    if (g_array.total_appends_ != total_appends) {
      goto restart;
    }
  }

  --call_depth;
  if (call_depth == 0 && dso != NULL) {
    atexit_array_recompact(&g_array);
  }

  atexit_unlock();

  if (dso != NULL) {
    __unregister_atfork(dso);
  } else {
    __libc_stdio_cleanup();
  }
}
