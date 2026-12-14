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
// irq.hpp - Per-hart interrupt state and runner stop events
//

#include <stdint.h>

#include <signetos/trap.hpp>
#include <signetos/types.hpp>

namespace signetos::irq {

using trap::IRQ_M_EXT;
using trap::IRQ_M_SOFT;
using trap::IRQ_M_TIMER;
using trap::TRAP_EXIT;
using trap::TRAP_FUTEX;
using trap::TRAP_YIELD;

struct Event {
  uint64_t cause;
  uint64_t aux;
  uint64_t aux2;
};

// Enables only `MIE_MSIE` (cross-hart poke) and turns the timer off.
void init_hart();

// Arms this hart's timer for `deadline` and enables timer + external IRQs.
void arm(uint64_t deadline);

// Disarms this hart's timer and disables timer + external IRQs.
void disarm();

// Idles this hart in `wfi` until `deadline` or an external IRQ arrives,
// servicing any cross-hart pokes along the way. Returns `IRQ_M_EXT` or
// `IRQ_M_TIMER`.
uint64_t wait_idle(uint64_t deadline);

void on_poke();

}  // namespace signetos::irq
