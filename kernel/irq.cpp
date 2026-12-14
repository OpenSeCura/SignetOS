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

/*
 * irq.cpp - Per-hart interrupt state (irq.hpp)
 */

#include <signetos/asm_macros.h>
#include <signetos/hw/clint.hpp>
#include <signetos/irq.hpp>
#include <signetos/smp.hpp>

namespace signetos::irq {
namespace {

constexpr uint64_t MIE_MTIE = 1ULL << 7;
constexpr uint64_t MIE_MEIE = 1ULL << 11;

}  // namespace

void init_hart() {
  clint::set_timer(clint::TIMER_OFF);
  clint::clear_ipi();
  __asm__ volatile("csrw mie, %0" : : "r"(static_cast<uint64_t>(MIE_MSIE)));
}

void arm(uint64_t deadline) {
  clint::set_timer(deadline);
  __asm__ volatile("csrs mie, %0" : : "r"(MIE_MEIE | MIE_MTIE));
}

void disarm() {
  clint::set_timer(clint::TIMER_OFF);
  __asm__ volatile("csrc mie, %0" : : "r"(MIE_MEIE | MIE_MTIE));
}

uint64_t wait_idle(uint64_t deadline) {
  arm(deadline);
  uint64_t cause = IRQ_M_TIMER;
  for (;;) {
    uint64_t mip = 0;
    __asm__ volatile("csrr %0, mip" : "=r"(mip));
    if ((mip & MIE_MSIE) != 0) {
      on_poke();
      continue;
    }
    if ((mip & MIE_MEIE) != 0) {
      cause = IRQ_M_EXT;
      break;
    }
    if ((mip & MIE_MTIE) != 0) {
      cause = IRQ_M_TIMER;
      break;
    }
    __asm__ volatile("wfi");
  }
  disarm();
  return cause;
}

void on_poke() { smp::on_poke(); }

}  // namespace signetos::irq
