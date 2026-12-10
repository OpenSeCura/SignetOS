/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

//
// vm_pages.hpp - what vm.cpp and paging.cpp give each other
//
// Paging reads the entries of pool pages and changes them only through the
// two moves below (vm.hpp, PAGES), so every write to a page table is in
// vm.cpp. Everything here needs `s_lock` held. Only vm.cpp and paging.cpp
// include this.
//

#include <stddef.h>
#include <stdint.h>
#include <signetos/lock.hpp>

namespace signetos::vm {

// The VM lock (lock.hpp).
extern SpinLock s_lock;

// Gives page `va`, in use with no frame (Fresh or Swapped), the frame `pa`.
// The caller has put in the frame what the page holds, or does so before
// anything can reach the page.
void give_frame_locked(uint64_t va, uint64_t pa);

// Checks pool page `va` if it is stale (vm.hpp, CHECKED PAGES); true if it
// was. Anything else is left alone.
bool check_page_locked(uint64_t va);

#if defined(SIGNETOS_PAGING)

uint64_t entry_locked(uint64_t va);
uint64_t take_frame_locked(uint64_t va, uint64_t slot);
bool test_and_clear_accessed_locked(uint64_t va);
bool mark_accessed_locked(uint64_t va);

void slot_reclaimed_locked(uint64_t slot);
size_t swap_slots();
size_t reserve_frames_count();

#else

inline void slot_reclaimed_locked(uint64_t) {}
inline size_t reserve_frames_count() { return 0; }

#endif

}  // namespace signetos::vm
