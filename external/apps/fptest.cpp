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
 * fptest.cpp - The floating-point registers are a thread's own
 *
 * `run fptest [-w WORKER] [ROUNDS]`, or `fpstress [N] [ROUNDS]` in the shell
 * for N of them at once.
 *
 * Checks what include/signetos/asm_macros.h, FLOATING POINT, says the kernel
 * does with f0..f31:
 *
 *   1. A call into another compartment (the console) leaves the caller's
 *      callee-saved registers, fs0..fs11, as they were.
 *   2. The same call hands back the caller-saved ones, ft0..ft11 and
 *      fa0..fa7, zero: nothing of the callee's comes back in them.
 *   3. Being preempted changes none of them: eight sums are kept in
 *      registers through ROUNDS long loops and compared with the same sums
 *      in integers. Several instances at once (each a thread, each with its
 *      own numbers) preempt one another all the time.
 *
 * Exit status: 0 passed; 1 a check failed (a line says which); 2 a fault.
 */

#include "runtime.hpp"

#include <stdint.h>

namespace signetos::user {
namespace {

#define FPTEST_MANIFEST(X)                            \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)   \
  M_SERVICE(X, UART_SENTRY, "uart")
SIGNETOS_MANIFEST(FPTEST_MANIFEST, 64 * 1024)

constexpr uint64_t DEFAULT_ROUNDS = 40;
constexpr uint64_t STEPS_PER_ROUND = 400'000;

Capability s_invoke = nullptr;
Capability s_uart = nullptr;
uint64_t s_worker = 0;

void out(const char* text) { print(s_invoke, s_uart, text); }

void say(const char* text, uint64_t value) {
  LineBuffer line;
  line.str("[fptest ");
  line.dec(s_worker);
  line.str("] ");
  line.str(text);
  line.dec(value);
  line.str("\n");
  out(line.buf);
}

uint64_t number(const char* text) {
  uint64_t value = 0;
  for (; *text >= '0' && *text <= '9'; ++text) {
    value = value * 10 + static_cast<uint64_t>(*text - '0');
  }
  return value;
}

// 1 and 2: a call through the switcher. Returns how many registers came
// back wrong.
__attribute__((noinline)) uint64_t call_check() {
  uint64_t kept[12];
  for (uint64_t i = 0; i < 12; ++i) {
    // Any bits will do; these are different for every register and worker.
    kept[i] = 0x3FF0000000000000ULL + ((s_worker + 1) << 20) + i * 0x1111;
  }
  uint64_t got[12];
  uint64_t volatile_bits[4];
  const char* empty = "";
  // The registers are loaded, the console is called (a compartment call:
  // the switcher saves and scrubs on the way in, restores and scrubs on the
  // way out), and they are read back, with nothing in between that the
  // compiler might use them for.
  __asm__ volatile(
      "fmv.d.x fs0, %[k0]\n fmv.d.x fs1, %[k1]\n fmv.d.x fs2, %[k2]\n"
      "fmv.d.x fs3, %[k3]\n fmv.d.x fs4, %[k4]\n fmv.d.x fs5, %[k5]\n"
      "fmv.d.x fs6, %[k6]\n fmv.d.x fs7, %[k7]\n fmv.d.x fs8, %[k8]\n"
      "fmv.d.x fs9, %[k9]\n fmv.d.x fs10, %[k10]\n fmv.d.x fs11, %[k11]\n"
      "fmv.d.x ft0, %[k0]\n fmv.d.x ft11, %[k1]\n"
      "fmv.d.x fa0, %[k2]\n fmv.d.x fa7, %[k3]\n"
      :
      : [k0] "r"(kept[0]), [k1] "r"(kept[1]), [k2] "r"(kept[2]),
        [k3] "r"(kept[3]), [k4] "r"(kept[4]), [k5] "r"(kept[5]),
        [k6] "r"(kept[6]), [k7] "r"(kept[7]), [k8] "r"(kept[8]),
        [k9] "r"(kept[9]), [k10] "r"(kept[10]), [k11] "r"(kept[11])
      : "fs0", "fs1", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
        "fs10", "fs11", "ft0", "ft11", "fa0", "fa7");
  out(empty);
  __asm__ volatile(
      "fmv.x.d %[g0], fs0\n fmv.x.d %[g1], fs1\n fmv.x.d %[g2], fs2\n"
      "fmv.x.d %[g3], fs3\n fmv.x.d %[g4], fs4\n fmv.x.d %[g5], fs5\n"
      "fmv.x.d %[g6], fs6\n fmv.x.d %[g7], fs7\n fmv.x.d %[g8], fs8\n"
      "fmv.x.d %[g9], fs9\n fmv.x.d %[g10], fs10\n fmv.x.d %[g11], fs11\n"
      : [g0] "=&r"(got[0]), [g1] "=&r"(got[1]), [g2] "=&r"(got[2]),
        [g3] "=&r"(got[3]), [g4] "=&r"(got[4]), [g5] "=&r"(got[5]),
        [g6] "=&r"(got[6]), [g7] "=&r"(got[7]), [g8] "=&r"(got[8]),
        [g9] "=&r"(got[9]), [g10] "=&r"(got[10]), [g11] "=&r"(got[11]));
  __asm__ volatile(
      "fmv.x.d %[v0], ft0\n fmv.x.d %[v1], ft11\n"
      "fmv.x.d %[v2], fa0\n fmv.x.d %[v3], fa7\n"
      : [v0] "=&r"(volatile_bits[0]), [v1] "=&r"(volatile_bits[1]),
        [v2] "=&r"(volatile_bits[2]), [v3] "=&r"(volatile_bits[3]));
  uint64_t wrong = 0;
  for (uint64_t i = 0; i < 12; ++i) {
    wrong += got[i] != kept[i] ? 1 : 0;
  }
  for (uint64_t i = 0; i < 4; ++i) {
    wrong += volatile_bits[i] != 0 ? 1 : 0;
  }
  return wrong;
}

// 3: eight sums in floating-point registers, and the same in integers.
// Every term is a small whole number, so the sums are exact and must agree
// unless a register changed under the loop. Returns how many differ.
__attribute__((noinline)) uint64_t loop_check(uint64_t round) {
  double f0 = 0, f1 = 0, f2 = 0, f3 = 0, f4 = 0, f5 = 0, f6 = 0, f7 = 0;
  uint64_t i0 = 0, i1 = 0, i2 = 0, i3 = 0, i4 = 0, i5 = 0, i6 = 0, i7 = 0;
  uint64_t term = (s_worker + 1) * 7 + round;
  for (uint64_t step = 0; step < STEPS_PER_ROUND; ++step) {
    term = (term * 5 + 1) & 0xFFF;
    const double value = static_cast<double>(term);
    f0 += value;
    i0 += term;
    f1 += value + 1.0;
    i1 += term + 1;
    f2 += value + 2.0;
    i2 += term + 2;
    f3 += value + 3.0;
    i3 += term + 3;
    f4 += value + 4.0;
    i4 += term + 4;
    f5 += value + 5.0;
    i5 += term + 5;
    f6 += value + 6.0;
    i6 += term + 6;
    f7 += value + 7.0;
    i7 += term + 7;
  }
  return (f0 != static_cast<double>(i0) ? 1 : 0) +
         (f1 != static_cast<double>(i1) ? 1 : 0) +
         (f2 != static_cast<double>(i2) ? 1 : 0) +
         (f3 != static_cast<double>(i3) ? 1 : 0) +
         (f4 != static_cast<double>(i4) ? 1 : 0) +
         (f5 != static_cast<double>(i5) ? 1 : 0) +
         (f6 != static_cast<double>(i6) ? 1 : 0) +
         (f7 != static_cast<double>(i7) ? 1 : 0);
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("fptest")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];
  if (!sealing::is_sealed_as(OType::EntryPoint, s_uart)) {
    return -1;
  }
  if (!capability_is_valid(arg) || sealing::is_sealed(arg) ||
      !capability_has_perms(arg, perms::DataRw) ||
      capability_get_length(arg) < sizeof(init::AppRequest)) {
    out("[fptest] not invoked with an AppRequest\n");
    return -1;
  }
  auto* request = reinterpret_cast<init::AppRequest*>(arg);
  request->args[init::APP_ARGS_MAX - 1] = '\0';
  const char* cursor = request->args;
  if (cursor[0] == '-' && cursor[1] == 'w' && cursor[2] == ' ') {
    cursor += 3;
    s_worker = number(cursor);
    while (*cursor != '\0' && *cursor != ' ') {
      ++cursor;
    }
    while (*cursor == ' ') {
      ++cursor;
    }
  }
  const uint64_t rounds = *cursor != '\0' ? number(cursor) : DEFAULT_ROUNDS;

  uint64_t call_failures = 0;
  uint64_t loop_failures = 0;
  for (uint64_t round = 0; round < rounds; ++round) {
    call_failures += call_check();
    loop_failures += loop_check(round);
  }
  if (call_failures != 0) {
    say("FAILED: registers changed across a compartment call: ", call_failures);
  }
  if (loop_failures != 0) {
    say("FAILED: sums changed under a loop: ", loop_failures);
  }
  const bool passed = call_failures == 0 && loop_failures == 0;
  if (passed) {
    say("passed, rounds: ", rounds);
  }
  request->status = passed ? 0 : 1;
  return request->status;
}

}  // namespace signetos::user
