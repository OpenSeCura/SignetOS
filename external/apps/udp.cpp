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
 * udp.cpp - UDP client / echo listener using separate NetReach & NetQuota
 *
 *   run udp.bin send <text>   send <text> to 10.0.2.2:5555
 *   run udp.bin listen [n]    bind UDP 5555, print and echo n datagrams (def 1)
 */

#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

#define UDP_MANIFEST(X)                                                      \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)                          \
  M_SERVICE(X, UART_SENTRY, "uart")                                          \
  M_QUOTA_VM(X, VM_QUOTA)                                                    \
  M_SERVICE(X, NET_OPEN, "net.open")                                         \
  M_SERVICE(X, NET_CLOSE, "net.close")                                       \
  M_SERVICE(X, NET_SENDTO, "net.sendto")                                     \
  M_SERVICE(X, NET_RECVFROM, "net.recvfrom")                                 \
  M_SERVICE(X, NET_STAT, "net.stat")                                         \
  M_NET_REACH(X, NET_REACH, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_CLIENT |                           \
                  ::signetos::init::NET_RIGHT_LISTEN,                        \
              "10.0.2.2/32:0-65535/udp")                                     \
  M_QUOTA_NET(X, NET_QUOTA, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_PAY, 64 * 1024, 64 * 1024, 2)
SIGNETOS_MANIFEST(UDP_MANIFEST, 256 * 1024)

constexpr uint32_t HOST_IP = 0x0a000202;  // 10.0.2.2
constexpr uint16_t PORT = 5555;
constexpr uint64_t LISTEN_TIMEOUT_US = 30'000'000;

Capability s_invoke = nullptr, s_uart = nullptr;
alignas(16) char s_buf[512];
alignas(16) init::NetAddr s_from;
alignas(16) init::NetStat s_rstat, s_qstat;

void out(const char* msg) { print(s_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_invoke, s_uart, p, v, s);
}
void out_status(const char* what, int64_t st) {
  out(what); out_dec(": status -", static_cast<uint64_t>(-st), "\n");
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
Capability buf_cap(size_t len) {
  return capability_set_bounds(reinterpret_cast<Capability>(s_buf), len);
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
  out("[udp]      reach "); out(reach);
  out_dec("; tx ", s_qstat.tx_used, " / ");
  out_dec("", s_qstat.tx_limit, " B, rx ");
  out_dec("", s_qstat.rx_used, " / ");
  out_dec("", s_qstat.rx_limit, " B\n");
}

int64_t do_send(Capability* rw, Capability sock, const char* text) {
  size_t len = 0;
  while (text[len] != '\0' && len + 1 < sizeof(s_buf)) { s_buf[len] = text[len]; ++len; }
  if (len == 0) {
    const char hello[] = "hello from SignetOS";
    for (; len + 1 < sizeof(hello); ++len) s_buf[len] = hello[len];
  }
  s_buf[len++] = '\n';
  const int64_t n = invoke<int64_t>(
      s_invoke, rw[SLOT_NET_SENDTO], sock,
      capability_and_perms(buf_cap(len), perms::Load), uint64_t{len},
      uint64_t{HOST_IP}, uint64_t{PORT});
  if (n < 0) { out_status("[udp]      sendto 10.0.2.2:5555 failed", n); return n; }
  out_dec("[udp]      sent ", static_cast<uint64_t>(n), " bytes to 10.0.2.2:5555\n");
  return 0;
}

int64_t do_listen(Capability* rw, Capability sock, uint64_t count) {
  out_dec("[udp]      listening on port 5555 for ", count, " datagram(s)\n");
  for (uint64_t i = 0; i < count; ++i) {
    s_from.ip = 0; s_from.port = 0;
    const int64_t n = invoke<int64_t>(
        s_invoke, rw[SLOT_NET_RECVFROM], sock, buf_cap(sizeof(s_buf) - 1),
        uint64_t{sizeof(s_buf) - 1}, bounded(&s_from), LISTEN_TIMEOUT_US);
    if (n < 0) { out_status("[udp]      recvfrom failed", n); return n; }
    s_buf[n] = '\0';
    char ip[16];
    init::format_ip(s_from.ip, ip);
    out("[udp]      from "); out(ip); out_dec(":", s_from.port, ": "); out(s_buf);
    if (n == 0 || s_buf[n - 1] != '\n') out("\n");
    const int64_t echoed = invoke<int64_t>(
        s_invoke, rw[SLOT_NET_SENDTO], sock,
        capability_and_perms(buf_cap(static_cast<size_t>(n)), perms::Load),
        static_cast<uint64_t>(n), uint64_t{s_from.ip}, uint64_t{s_from.port});
    if (echoed < 0) out_status("[udp]      echo failed", echoed);
  }
  return 0;
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("udp")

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
  const bool listen = str_eq(mode, "listen");
  if (!listen && !str_eq(mode, "send")) {
    out("[udp]      usage: run udp.bin send <text> | run udp.bin listen [n]\n");
    return 1;
  }
  Capability sock = invoke<Capability>(
      s_invoke, rw[SLOT_NET_OPEN], rw[SLOT_NET_REACH], rw[SLOT_NET_QUOTA],
      static_cast<uint64_t>(listen ? PORT : 0), rw[SLOT_VM_QUOTA]);
  if (!capability_is_valid(sock)) {
    out_status("[udp]      net.open failed", init::cap_error(sock, init::NET_BAD_REQUEST));
    return 1;
  }
  const int64_t st = listen ? do_listen(rw, sock, parse_dec(rest, 1))
                            : do_send(rw, sock, rest);
  invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
  report(rw);
  req->status = st == 0 ? 0 : 1;
  return req->status;
}

}  // namespace signetos::user
