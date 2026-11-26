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
// netspec.hpp - Network reach arithmetic, parsing and formatting
//
// Grammar for a NetReach:
//   A.B.C.D[/bits][:lo[-hi]][@llo[-lhi]][/protos]   protos: udp, tcp, any
//   any                                              = 0.0.0.0/0:0-65535/udp,tcp
//
// Defaults for omitted parts: /32, :0-65535, @=remote range, /udp.
// Header-only and freestanding (no libc / memcpy).
//

#include "abi.hpp"

namespace signetos::init {

inline uint32_t reach_mask(uint8_t bits) {
  return bits == 0 ? 0u : (bits >= 32 ? ~0u : ~0u << (32 - bits));
}

inline void reach_set(NetReach* dst, const NetReach& src) {
  dst->addr = src.addr;
  dst->bits = src.bits;
  dst->protos = src.protos;
  dst->port_lo = src.port_lo;
  dst->port_hi = src.port_hi;
  dst->lport_lo = src.lport_lo;
  dst->lport_hi = src.lport_hi;
  dst->pad_[0] = 0;
  dst->pad_[1] = 0;
}

inline NetReach reach_any() {
  NetReach r{};
  r.protos = NET_PROTO_ALL;
  r.port_hi = 65535;
  r.lport_hi = 65535;
  return r;
}

inline bool reach_valid(const NetReach& r) {
  return r.bits <= 32 && r.port_lo <= r.port_hi && r.lport_lo <= r.lport_hi &&
         (r.protos & ~NET_PROTO_ALL) == 0 && r.protos != 0;
}

// True if every endpoint and local port `c` permits is also permitted by `p`.
inline bool reach_within(const NetReach& c, const NetReach& p) {
  if (!reach_valid(c) || !reach_valid(p) || c.bits < p.bits) {
    return false;
  }
  const uint32_t m = reach_mask(p.bits);
  return (c.addr & m) == (p.addr & m) &&
         c.port_lo >= p.port_lo && c.port_hi <= p.port_hi &&
         c.lport_lo >= p.lport_lo && c.lport_hi <= p.lport_hi &&
         (c.protos & ~p.protos) == 0;
}

inline bool reach_allows(const NetReach& r, uint32_t ip, uint16_t port,
                         uint8_t proto) {
  const uint32_t m = reach_mask(r.bits);
  return (ip & m) == (r.addr & m) && port >= r.port_lo && port <= r.port_hi &&
         (r.protos & proto) != 0;
}

inline bool reach_intersect(const NetReach& a, const NetReach& b, NetReach* out) {
  const NetReach& wide = a.bits <= b.bits ? a : b;
  const NetReach& narrow = a.bits <= b.bits ? b : a;
  if ((wide.addr & reach_mask(wide.bits)) !=
      (narrow.addr & reach_mask(wide.bits))) {
    return false;
  }
  NetReach r{};
  r.addr = narrow.addr & reach_mask(narrow.bits);
  r.bits = narrow.bits;
  r.port_lo = a.port_lo > b.port_lo ? a.port_lo : b.port_lo;
  r.port_hi = a.port_hi < b.port_hi ? a.port_hi : b.port_hi;
  r.lport_lo = a.lport_lo > b.lport_lo ? a.lport_lo : b.lport_lo;
  r.lport_hi = a.lport_hi < b.lport_hi ? a.lport_hi : b.lport_hi;
  r.protos = static_cast<uint8_t>(a.protos & b.protos);
  if (!reach_valid(r)) {
    return false;
  }
  reach_set(out, r);
  return true;
}

namespace netspec_detail {

inline bool number(const char** s, uint64_t max, uint64_t* out) {
  const char* p = *s;
  if (*p < '0' || *p > '9') return false;
  uint64_t v = 0;
  while (*p >= '0' && *p <= '9') {
    v = v * 10 + static_cast<uint64_t>(*p++ - '0');
    if (v > max) return false;
  }
  *s = p;
  *out = v;
  return true;
}

inline bool port_range(const char** s, uint16_t* lo_out, uint16_t* hi_out) {
  uint64_t lo = 0, hi = 0;
  if (!number(s, 65535, &lo)) return false;
  hi = lo;
  if (**s == '-') {
    ++(*s);
    if (!number(s, 65535, &hi)) return false;
  }
  if (lo > hi) return false;
  *lo_out = static_cast<uint16_t>(lo);
  *hi_out = static_cast<uint16_t>(hi);
  return true;
}

inline bool word(const char** s, const char* w) {
  const char* p = *s;
  while (*w != '\0' && *p == *w) { ++p; ++w; }
  if (*w != '\0') return false;
  *s = p;
  return true;
}

}  // namespace netspec_detail

inline bool parse_reach(const char* s, NetReach* out) {
  using namespace netspec_detail;
  if (s == nullptr) return false;
  NetReach r = reach_any();
  if (*s == '\0' || word(&s, "any")) {
    if (*s != '\0') return false;
    reach_set(out, r);
    return true;
  }
  uint32_t addr = 0;
  for (int i = 0; i < 4; ++i) {
    uint64_t octet = 0;
    if (!number(&s, 255, &octet) || (i < 3 && *s++ != '.')) return false;
    addr = (addr << 8) | static_cast<uint32_t>(octet);
  }
  r.addr = addr;
  r.bits = 32;
  r.protos = NET_PROTO_UDP;
  if (*s == '/' && s[1] >= '0' && s[1] <= '9') {
    ++s;
    uint64_t bits = 0;
    if (!number(&s, 32, &bits)) return false;
    r.bits = static_cast<uint8_t>(bits);
  }
  if (*s == ':') {
    ++s;
    if (!port_range(&s, &r.port_lo, &r.port_hi)) return false;
  }
  r.lport_lo = r.port_lo;
  r.lport_hi = r.port_hi;
  if (*s == '@') {
    ++s;
    if (!port_range(&s, &r.lport_lo, &r.lport_hi)) return false;
  }
  if (*s == '/') {
    ++s;
    uint8_t protos = 0;
    for (;;) {
      if (word(&s, "udp")) protos |= NET_PROTO_UDP;
      else if (word(&s, "tcp")) protos |= NET_PROTO_TCP;
      else if (word(&s, "any")) protos |= NET_PROTO_ALL;
      else return false;
      if (*s != ',') break;
      ++s;
    }
    r.protos = protos;
  }
  if (*s != '\0') return false;
  r.addr &= reach_mask(r.bits);
  reach_set(out, r);
  return true;
}

inline void format_ip(uint32_t ip, char* buf) {
  size_t pos = 0;
  for (int i = 3; i >= 0; --i) {
    uint32_t v = (ip >> (8 * i)) & 0xff;
    char d[3];
    size_t n = 0;
    do { d[n++] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0);
    while (n > 0) buf[pos++] = d[--n];
    if (i != 0) buf[pos++] = '.';
  }
  buf[pos] = '\0';
}

inline void format_reach(const NetReach& r, char* buf) {
  size_t pos = 0;
  auto put = [&](char c) { if (pos + 1 < NET_REACH_STR_MAX) buf[pos++] = c; };
  auto dec = [&](uint64_t v) {
    char d[20];
    size_t n = 0;
    do { d[n++] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0);
    while (n > 0) put(d[--n]);
  };
  auto str = [&](const char* s) { while (*s != '\0') put(*s++); };
  char ip[16];
  format_ip(r.addr, ip);
  str(ip);
  put('/'); dec(r.bits);
  put(':'); dec(r.port_lo); put('-'); dec(r.port_hi);
  if (r.lport_lo != r.port_lo || r.lport_hi != r.port_hi) {
    put('@'); dec(r.lport_lo); put('-'); dec(r.lport_hi);
  }
  put('/');
  if ((r.protos & NET_PROTO_UDP) != 0) str("udp");
  if ((r.protos & NET_PROTO_UDP) != 0 && (r.protos & NET_PROTO_TCP) != 0) put(',');
  if ((r.protos & NET_PROTO_TCP) != 0) str("tcp");
  if ((r.protos & NET_PROTO_ALL) == 0) str("none");
  buf[pos] = '\0';
}

inline bool parse_ip(const char* s, uint32_t* out) {
  NetReach r;
  if (!parse_reach(s, &r) || r.bits != 32 || r.port_lo != 0 ||
      r.port_hi != 65535) {
    return false;
  }
  *out = r.addr;
  return true;
}

}  // namespace signetos::init
