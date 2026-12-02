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

// fmath.hpp - The floating-point functions the model needs
//
// A compartment has no C library, so these are written out: square root (one
// instruction), and exp, log, tanh, sin and cos in double precision, accurate
// to well beyond what a float result keeps. No tables, no errno, no rounding
// mode: plain arithmetic the compiler turns into F and D instructions.
// tools/gemma_host.cpp checks each against the host's libm.

#pragma once

#include <stdint.h>

namespace gemma {

inline float sqrt_f(float x) {
#if defined(__riscv)
  float result;
  __asm__("fsqrt.s %0, %1" : "=f"(result) : "f"(x));
  return result;
#else
  return __builtin_sqrtf(x);
#endif
}

inline double from_bits(uint64_t bits) {
  double value;
  __builtin_memcpy(&value, &bits, sizeof(value));
  return value;
}

inline uint64_t to_bits(double value) {
  uint64_t bits;
  __builtin_memcpy(&bits, &value, sizeof(bits));
  return bits;
}

// e^x. 0 below -700 and the largest double above 700.
inline double exp_d(double x) {
  if (x < -700.0) {
    return 0.0;
  }
  if (x > 700.0) {
    return 1.7976931348623157e308;
  }
  // x = k ln 2 + r with |r| <= ln 2 / 2; ln 2 in two parts so r is exact.
  constexpr double INV_LN2 = 1.4426950408889634;
  constexpr double LN2_HI = 6.93147180369123816490e-01;
  constexpr double LN2_LO = 1.90821492927058770002e-10;
  const double scaled = x * INV_LN2;
  const int64_t k = static_cast<int64_t>(scaled + (scaled >= 0 ? 0.5 : -0.5));
  const double kd = static_cast<double>(k);
  const double r = (x - kd * LN2_HI) - kd * LN2_LO;
  // e^r by its series: r^13 / 13! is below 2e-16 for |r| <= 0.347.
  double sum = 1.0 / 479001600.0;
  sum = sum * r + 1.0 / 39916800.0;
  sum = sum * r + 1.0 / 3628800.0;
  sum = sum * r + 1.0 / 362880.0;
  sum = sum * r + 1.0 / 40320.0;
  sum = sum * r + 1.0 / 5040.0;
  sum = sum * r + 1.0 / 720.0;
  sum = sum * r + 1.0 / 120.0;
  sum = sum * r + 1.0 / 24.0;
  sum = sum * r + 1.0 / 6.0;
  sum = sum * r + 0.5;
  sum = sum * r + 1.0;
  sum = sum * r + 1.0;
  // Times 2^k, which is a double with exponent k and nothing else.
  return sum * from_bits(static_cast<uint64_t>(k + 1023) << 52);
}

// The natural logarithm of a positive, finite, normal x.
inline double log_d(double x) {
  constexpr double LN2 = 6.93147180559945286227e-01;
  constexpr double SQRT2 = 1.4142135623730951;
  const uint64_t bits = to_bits(x);
  int64_t exponent = static_cast<int64_t>((bits >> 52) & 0x7FF) - 1023;
  // The mantissa as a double in [1, 2), then in [sqrt(1/2), sqrt(2)).
  double m = from_bits((bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52));
  if (m > SQRT2) {
    m *= 0.5;
    exponent += 1;
  }
  // ln m = 2 atanh(s), s = (m - 1) / (m + 1), |s| < 0.172.
  const double s = (m - 1.0) / (m + 1.0);
  const double s2 = s * s;
  double sum = 1.0 / 23.0;
  sum = sum * s2 + 1.0 / 21.0;
  sum = sum * s2 + 1.0 / 19.0;
  sum = sum * s2 + 1.0 / 17.0;
  sum = sum * s2 + 1.0 / 15.0;
  sum = sum * s2 + 1.0 / 13.0;
  sum = sum * s2 + 1.0 / 11.0;
  sum = sum * s2 + 1.0 / 9.0;
  sum = sum * s2 + 1.0 / 7.0;
  sum = sum * s2 + 1.0 / 5.0;
  sum = sum * s2 + 1.0 / 3.0;
  sum = sum * s2 + 1.0;
  return static_cast<double>(exponent) * LN2 + 2.0 * s * sum;
}

inline double tanh_d(double x) {
  if (x > 20.0) {
    return 1.0;
  }
  if (x < -20.0) {
    return -1.0;
  }
  return 1.0 - 2.0 / (exp_d(2.0 * x) + 1.0);
}

// sin and cos of x together, for |x| up to about a million: x is reduced by
// multiples of pi/2 kept in two parts, which loses nothing that matters at
// that size, and the rest is the two series on [-pi/4, pi/4].
inline void sincos_d(double x, double* sin_out, double* cos_out) {
  constexpr double TWO_OVER_PI = 6.36619772367581382433e-01;
  constexpr double PIO2_HI = 1.57079632673412561417e+00;
  constexpr double PIO2_LO = 6.07710050650619224932e-11;
  constexpr double PIO2_LOLO = 2.02226624879595063154e-21;
  const double scaled = x * TWO_OVER_PI;
  const int64_t k = static_cast<int64_t>(scaled + (scaled >= 0 ? 0.5 : -0.5));
  const double kd = static_cast<double>(k);
  const double r = ((x - kd * PIO2_HI) - kd * PIO2_LO) - kd * PIO2_LOLO;
  const double r2 = r * r;
  double s = -1.0 / 1307674368000.0;
  s = s * r2 + 1.0 / 6227020800.0;
  s = s * r2 - 1.0 / 39916800.0;
  s = s * r2 + 1.0 / 362880.0;
  s = s * r2 - 1.0 / 5040.0;
  s = s * r2 + 1.0 / 120.0;
  s = s * r2 - 1.0 / 6.0;
  s = s * r2 + 1.0;
  s *= r;
  double c = 1.0 / 20922789888000.0;
  c = c * r2 - 1.0 / 87178291200.0;
  c = c * r2 + 1.0 / 479001600.0;
  c = c * r2 - 1.0 / 3628800.0;
  c = c * r2 + 1.0 / 40320.0;
  c = c * r2 - 1.0 / 720.0;
  c = c * r2 + 1.0 / 24.0;
  c = c * r2 - 0.5;
  c = c * r2 + 1.0;
  switch (k & 3) {
    case 0:
      *sin_out = s;
      *cos_out = c;
      break;
    case 1:
      *sin_out = c;
      *cos_out = -s;
      break;
    case 2:
      *sin_out = -s;
      *cos_out = -c;
      break;
    default:
      *sin_out = -c;
      *cos_out = s;
      break;
  }
}

}  // namespace gemma
