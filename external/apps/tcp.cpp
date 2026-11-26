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
 * tcp.cpp - HTTP-over-TCP client using separate NetReach & NetQuota
 *
 *   host$     python3 tools/http_test_server.py
 *   SignetOS> run tcp.bin get [/path] [port]
 *
 * Holds a client-only NetReach pinned to 10.0.2.2:8080/tcp (ephemeral local
 * ports only, no LISTEN/DERIVE) and a separate pay-only 64 KiB NetQuota.
 */

#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

#define TCP_MANIFEST(X)                                                      \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)                          \
  M_SERVICE(X, UART_SENTRY, "uart")                                          \
  M_QUOTA_VM(X, VM_QUOTA)                                                    \
  M_SERVICE(X, NET_CONNECT, "net.connect")                                   \
  M_SERVICE(X, NET_SEND, "net.send")                                         \
  M_SERVICE(X, NET_RECV, "net.recv")                                         \
  M_SERVICE(X, NET_CLOSE, "net.close")                                       \
  M_SERVICE(X, NET_STAT, "net.stat")                                         \
  M_SERVICE(X, NET_RING, "net.ring")                                         \
  M_SERVICE(X, NET_RING_SYNC, "net.ring_sync")                               \
  M_NET_REACH(X, NET_REACH, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_CLIENT,                            \
              "10.0.2.2/32:8080@49152-65535/tcp")                            \
  M_QUOTA_NET(X, NET_QUOTA, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_PAY, 256 * 1024, 256 * 1024, 1)
SIGNETOS_MANIFEST(TCP_MANIFEST, 256 * 1024)

constexpr uint32_t HOST_IP = 0x0a000202;  // 10.0.2.2
constexpr uint64_t RECV_TIMEOUT_US = 10'000'000;

Capability s_invoke = nullptr, s_uart = nullptr;
alignas(16) char s_request[256];
alignas(16) char s_response[1024];
alignas(16) init::NetStat s_rstat, s_qstat;

void out(const char* msg) { print(s_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_invoke, s_uart, p, v, s);
}
bool str_eq(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) { ++a; ++b; }
  return *a == *b;
}
const char* first_word(char* s, char** rest) {
  while (*s == ' ') ++s;
  char* p = s;
  while (*p != '\0' && *p != ' ') ++p;
  if (*p != '\0') { *p++ = '\0'; while (*p == ' ') ++p; }
  *rest = p;
  return s;
}
uint64_t parse_dec(const char* s, uint64_t fallback) {
  if (*s < '0' || *s > '9') return fallback;
  uint64_t v = 0;
  while (*s >= '0' && *s <= '9') v = v * 10 + static_cast<uint64_t>(*s++ - '0');
  return v;
}
template <typename T>
Capability bounded(T* p) {
  return capability_set_bounds(reinterpret_cast<Capability>(p), sizeof(T));
}
void fail(const char* what, int64_t st) {
  out("[tcp]      "); out(what);
  out_dec(": status -", static_cast<uint64_t>(-st), "\n");
}
bool put(size_t* pos, const char* s) {
  for (; *s != '\0'; ++s) {
    if (*pos + 1 >= sizeof(s_request)) return false;
    s_request[(*pos)++] = *s;
  }
  s_request[*pos] = '\0';
  return true;
}

void report(Capability* rw) {
  if (invoke<int64_t>(s_invoke, rw[SLOT_NET_STAT], rw[SLOT_NET_REACH],
                      bounded(&s_rstat)) != init::NET_OK ||
      invoke<int64_t>(s_invoke, rw[SLOT_NET_STAT], rw[SLOT_NET_QUOTA],
                      bounded(&s_qstat)) != init::NET_OK) {
    return;
  }
  char reach[init::NET_REACH_STR_MAX];
  init::format_reach(s_rstat.reach, reach);
  out("[tcp]      reach "); out(reach);
  out_dec("; tx ", s_qstat.tx_used, " / ");
  out_dec("", s_qstat.tx_limit, " B, rx ");
  out_dec("", s_qstat.rx_used, " / ");
  out_dec("", s_qstat.rx_limit, " B\n");
}

int64_t do_get(Capability* rw, const char* path, uint16_t port) {
  size_t pos = 0;
  if (!put(&pos, "GET ") || !put(&pos, path) ||
      !put(&pos, " HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n")) {
    out("[tcp]      path too long\n");
    return -1;
  }
  out_dec("[tcp]      connecting to 10.0.2.2:", port, "\n");
  Capability sock = invoke<Capability>(
      s_invoke, rw[SLOT_NET_CONNECT], rw[SLOT_NET_REACH], rw[SLOT_NET_QUOTA],
      uint64_t{HOST_IP}, uint64_t{port}, rw[SLOT_VM_QUOTA]);
  if (!capability_is_valid(sock)) {
    const int64_t st = init::cap_error(sock, init::NET_BAD_REQUEST);
    fail("connect failed", st);
    return st;
  }
  const Capability req = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(s_request), pos), perms::Load);
  int64_t st = invoke<int64_t>(s_invoke, rw[SLOT_NET_SEND], sock, req, uint64_t{pos});
  if (st < 0) {
    fail("send failed", st);
    invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
    return st;
  }
  size_t got = 0;
  for (;;) {
    const size_t room = sizeof(s_response) - 1 - got;
    if (room == 0) break;
    const Capability buf = capability_set_bounds(
        reinterpret_cast<Capability>(s_response + got), room);
    const int64_t n = invoke<int64_t>(s_invoke, rw[SLOT_NET_RECV], sock, buf,
                                      uint64_t{room}, RECV_TIMEOUT_US);
    if (n == 0) break;
    if (n < 0) { fail("recv failed", n); st = n; break; }
    got += static_cast<size_t>(n);
  }
  invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
  s_response[got] = '\0';
  if (got == 0) return st < 0 ? st : -1;
  size_t eol = 0;
  while (eol < got && s_response[eol] != '\r' && s_response[eol] != '\n') ++eol;
  const char saved = s_response[eol];
  s_response[eol] = '\0';
  out_dec("[tcp]      received ", got, " bytes: "); out(s_response); out("\n");
  s_response[eol] = saved;
  for (size_t i = 0; i + 3 < got; ++i) {
    if (s_response[i] == '\r' && s_response[i + 1] == '\n' &&
        s_response[i + 2] == '\r' && s_response[i + 3] == '\n') {
      out("[tcp]      body: "); out(s_response + i + 4);
      if (s_response[got - 1] != '\n') out("\n");
      break;
    }
  }
  return st < 0 ? st : 0;
}

alignas(16) uint8_t s_chunk[4096];

int64_t do_bench(Capability* rw, uint16_t port, uint64_t ticks_per_us) {
  constexpr uint64_t TOTAL = 64 * 1024;
  constexpr uint64_t RING_TOTAL = 32 * 1024;
  auto now_us = [&]() {
    uint64_t t;
    __asm__ volatile("csrr %0, time" : "=r"(t));
    return ticks_per_us > 0 ? t / ticks_per_us : t / 10;
  };

  Capability sock = invoke<Capability>(
      s_invoke, rw[SLOT_NET_CONNECT], rw[SLOT_NET_REACH], rw[SLOT_NET_QUOTA],
      uint64_t{HOST_IP}, uint64_t{port}, rw[SLOT_VM_QUOTA]);
  if (!capability_is_valid(sock)) {
    const int64_t st = init::cap_error(sock, init::NET_BAD_REQUEST);
    fail("bench connect failed", st);
    return st;
  }

  // Stream echo (wraps both 16 KiB TX and RX rings multiple times).
  const uint64_t t0 = now_us();
  uint64_t sent = 0, recvd = 0;
  uint32_t bad = 0;
  while (sent < TOTAL || recvd < TOTAL) {
    if (sent < TOTAL) {
      const uint64_t n = (TOTAL - sent) > sizeof(s_chunk) ? sizeof(s_chunk) : (TOTAL - sent);
      for (uint64_t i = 0; i < n; ++i) s_chunk[i] = static_cast<uint8_t>((sent + i) & 0xff);
      const Capability ro = capability_and_perms(
          capability_set_bounds(reinterpret_cast<Capability>(s_chunk), n), perms::Load);
      const int64_t w = invoke<int64_t>(s_invoke, rw[SLOT_NET_SEND], sock, ro, n);
      if (w < 0) { fail("bench send failed", w); invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock); return w; }
      sent += static_cast<uint64_t>(w);
    }
    while (recvd < sent) {
      const uint64_t want = (sent - recvd) > sizeof(s_chunk) ? sizeof(s_chunk) : (sent - recvd);
      const Capability rw_buf = capability_set_bounds(reinterpret_cast<Capability>(s_chunk), want);
      const int64_t r = invoke<int64_t>(s_invoke, rw[SLOT_NET_RECV], sock, rw_buf, want, RECV_TIMEOUT_US);
      if (r <= 0) { fail("bench recv failed", r); invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock); return -1; }
      for (int64_t i = 0; i < r; ++i) {
        if (s_chunk[i] != static_cast<uint8_t>((recvd + static_cast<uint64_t>(i)) & 0xff)) bad += 1;
      }
      recvd += static_cast<uint64_t>(r);
    }
  }
  const uint64_t us_stream = now_us() - t0;

  // Shared-ring echo over the same TCP connection.
  Capability rcap = invoke<Capability>(s_invoke, rw[SLOT_NET_RING], sock, rw[SLOT_VM_QUOTA]);
  if (!capability_is_valid(rcap)) {
    const int64_t st = init::cap_error(rcap, init::NET_BAD_REQUEST);
    fail("bench ring failed", st);
    invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
    return st;
  }
  auto* ring = static_cast<init::NetRing*>(rcap);
  const uint64_t t1 = now_us();
  uint64_t rsent = 0, rrecvd = 0;
  uint32_t tx_prod = 0, rx_cons = 0;
  while (rsent < RING_TOTAL || rrecvd < RING_TOTAL) {
    uint32_t tc = __atomic_load_n(&ring->tx_cons, __ATOMIC_ACQUIRE);
    while (rsent < RING_TOTAL && (tx_prod - tc) < init::NET_RING_SLOTS) {
      uint64_t n = RING_TOTAL - rsent;
      if (n > init::NET_RING_DATA_MAX) n = init::NET_RING_DATA_MAX;
      init::NetRingSlot& sl = ring->tx[tx_prod & (init::NET_RING_SLOTS - 1)];
      sl.len = static_cast<uint16_t>(n);
      for (uint64_t i = 0; i < n; ++i) sl.data[i] = static_cast<uint8_t>((rsent + i) ^ 0x5a);
      tx_prod += 1;
      rsent += n;
    }
    __atomic_store_n(&ring->tx_prod, tx_prod, __ATOMIC_RELEASE);
    const int64_t st = invoke<int64_t>(s_invoke, rw[SLOT_NET_RING_SYNC], sock, uint64_t{500'000});
    if (st < 0) { fail("bench ring_sync failed", st); invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock); return st; }
    const uint32_t rp = __atomic_load_n(&ring->rx_prod, __ATOMIC_ACQUIRE);
    while (rx_cons != rp) {
      const init::NetRingSlot& sl = ring->rx[rx_cons & (init::NET_RING_SLOTS - 1)];
      for (uint16_t i = 0; i < sl.len; ++i) {
        if (sl.data[i] != static_cast<uint8_t>((rrecvd + i) ^ 0x5a)) bad += 1;
      }
      rrecvd += sl.len;
      rx_cons += 1;
    }
    __atomic_store_n(&ring->rx_cons, rx_cons, __ATOMIC_RELEASE);
  }
  const uint64_t us_ring = now_us() - t1;

  invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
  out_dec("[tcp]      stream echo: ", TOTAL, " B in ");
  out_dec("", us_stream / 1000, " ms; ring echo: ");
  out_dec("", RING_TOTAL, " B in ");
  out_dec("", us_ring / 1000, " ms; errors=");
  out_dec("", bad, "\n");
  return bad == 0 ? 0 : -1;
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("tcp")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];
  if (!capability_is_valid(arg) || capability_get_length(arg) < sizeof(init::AppRequest)) {
    return -1;
  }
  auto* req = static_cast<init::AppRequest*>(arg);
  req->args[init::APP_ARGS_MAX - 1] = '\0';
  req->status = 1;

  char* rest = nullptr;
  const char* mode = first_word(req->args, &rest);
  int64_t st = 1;
  if (str_eq(mode, "get")) {
    char* after = nullptr;
    const char* path = first_word(rest, &after);
    if (path[0] == '\0') path = "/hello";
    const uint64_t port = parse_dec(after, 8080);
    st = do_get(rw, path, static_cast<uint16_t>(port));
  } else if (str_eq(mode, "bench")) {
    const uint64_t port = parse_dec(rest, 8080);
    st = do_bench(rw, static_cast<uint16_t>(port), req->ticks_per_us);
  } else {
    out("[tcp]      usage: run tcp.bin get [/path] [port] | bench [port]\n");
    return 1;
  }

  report(rw);
  req->status = st == 0 ? 0 : 1;
  return req->status;
}

}  // namespace signetos::user
