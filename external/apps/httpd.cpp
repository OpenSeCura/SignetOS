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
 * httpd.cpp - HTTP server using separate NetReach & NetQuota
 *
 *   SignetOS> run httpd.bin [n]          serve n requests (default 3, verbose)
 *   SignetOS> run httpd.bin bench [sec]  keep-alive multi-conn server for wrk
 *   host$     curl http://localhost:8081/
 *   host$     wrk -t2 -c8 -d10s http://127.0.0.1:8081/
 */

#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

#define HTTPD_MANIFEST(X)                                                    \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)                          \
  M_SERVICE(X, UART_SENTRY, "uart")                                          \
  M_QUOTA_VM(X, VM_QUOTA)                                                    \
  M_SERVICE(X, NET_LISTEN, "net.listen")                                     \
  M_SERVICE(X, NET_ACCEPT, "net.accept")                                     \
  M_SERVICE(X, NET_SEND, "net.send")                                         \
  M_SERVICE(X, NET_RECV, "net.recv")                                         \
  M_SERVICE(X, NET_CLOSE, "net.close")                                       \
  M_SERVICE(X, NET_STAT, "net.stat")                                         \
  M_SERVICE(X, NET_RING, "net.ring")                                         \
  M_SERVICE(X, NET_RING_SYNC, "net.ring_sync")                               \
  M_NET_REACH(X, NET_REACH, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_SERVER,                            \
              "10.0.2.2/32:0-65535@8080/tcp")                                \
  M_QUOTA_NET(X, NET_QUOTA, ::signetos::init::MANIFEST_REQUIRED,             \
              ::signetos::init::NET_RIGHT_PAY,                               \
              512 * 1024 * 1024, 512 * 1024 * 1024, 132)
SIGNETOS_MANIFEST(HTTPD_MANIFEST, 20 * 1024 * 1024)

constexpr uint16_t PORT = 8080;
constexpr size_t   MAX_CONNS = 128;
constexpr uint64_t ACCEPT_TIMEOUT_US = 60'000'000;
constexpr uint64_t RECV_TIMEOUT_US = 2'000'000;
constexpr uint64_t BENCH_DONE_IDLE_US = 5'000'000;    // exit 5s after all conns close
constexpr uint64_t BENCH_CONN_IDLE_US = 30'000'000;   // exit 30s if conns stay silent

#define HTTPD_BODY \
    "<!doctype html><html><body style=\"font-family:sans-serif\">" \
    "<h1>Hello from SignetOS</h1>" \
    "<p>Served by httpd.bin over isolated net handles.</p>" \
    "</body></html>"

static_assert(sizeof(HTTPD_BODY) - 1 == 153);

const char PAGE_CLOSE[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 153\r\n"
    "Connection: close\r\n"
    "\r\n"
    HTTPD_BODY;

const char PAGE_KA[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 153\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
    HTTPD_BODY;

struct Conn {
  Capability sock;
  init::NetRing* ring;
  uint32_t tx_prod;
  uint32_t rx_cons;
  uint8_t  hdr_state;  // matches \r\n\r\n across reads (0..3)
};

Capability s_invoke = nullptr, s_uart = nullptr;
uint64_t s_ticks_per_us = 10;
alignas(16) char s_request[512];
alignas(16) init::NetStat s_qstat;
Conn s_conns[MAX_CONNS];

inline uint64_t now_us() {
  uint64_t t;
  __asm__ volatile("csrr %0, time" : "=r"(t));
  return t / s_ticks_per_us;
}

void out(const char* msg) { print(s_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_invoke, s_uart, p, v, s);
}
template <typename T>
Capability bounded(T* p) {
  return capability_set_bounds(reinterpret_cast<Capability>(p), sizeof(T));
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
  while (*s == ' ') ++s;
  if (*s < '0' || *s > '9') return fallback;
  uint64_t v = 0;
  while (*s >= '0' && *s <= '9') v = v * 10 + static_cast<uint64_t>(*s++ - '0');
  return v;
}

void copy_bytes(uint8_t* dst, const uint8_t* src, size_t n) {
  for (size_t i = 0; i < n; ++i) dst[i] = src[i];
}

void serve_one(Capability* rw, Capability conn) {
  const int64_t n = invoke<int64_t>(
      s_invoke, rw[SLOT_NET_RECV], conn,
      capability_set_bounds(reinterpret_cast<Capability>(s_request), sizeof(s_request) - 1),
      uint64_t{sizeof(s_request) - 1}, RECV_TIMEOUT_US);
  if (n > 0) {
    size_t eol = 0;
    while (eol < static_cast<size_t>(n) && s_request[eol] != '\r' && s_request[eol] != '\n') ++eol;
    s_request[eol] = '\0';
    out("[httpd]    "); out(s_request); out("\n");
  }
  const Capability page = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(const_cast<char*>(PAGE_CLOSE)),
                            sizeof(PAGE_CLOSE) - 1),
      perms::Load);
  const int64_t sent = invoke<int64_t>(s_invoke, rw[SLOT_NET_SEND], conn, page,
                                       uint64_t{sizeof(PAGE_CLOSE) - 1});
  out_dec("[httpd]      -> sent ", sent > 0 ? static_cast<uint64_t>(sent) : 0, " bytes\n");
  invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], conn);
}

void close_conn(Capability* rw, Conn& c) {
  if (capability_is_valid(c.sock)) {
    invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], c.sock);
  }
  c.sock = nullptr;
  c.ring = nullptr;
  c.tx_prod = 0;
  c.rx_cons = 0;
  c.hdr_state = 0;
}

// Counts completed HTTP requests (\r\n\r\n) in `buf[0..len)`.
uint32_t scan_requests(Conn& c, const uint8_t* buf, uint16_t len) {
  uint32_t reqs = 0;
  uint8_t st = c.hdr_state;
  for (uint16_t i = 0; i < len; ++i) {
    const uint8_t b = buf[i];
    if (st == 0) st = (b == '\r') ? 1 : 0;
    else if (st == 1) st = (b == '\n') ? 2 : (b == '\r' ? 1 : 0);
    else if (st == 2) st = (b == '\r') ? 3 : 0;
    else if (st == 3) {
      if (b == '\n') { reqs += 1; st = 0; }
      else st = (b == '\r') ? 1 : 0;
    }
  }
  c.hdr_state = st;
  return reqs;
}

void run_bench(Capability* rw, Capability listener, uint64_t wait_sec) {
  for (size_t i = 0; i < MAX_CONNS; ++i) {
    s_conns[i].sock = nullptr;
    s_conns[i].ring = nullptr;
    s_conns[i].tx_prod = 0;
    s_conns[i].rx_cons = 0;
    s_conns[i].hdr_state = 0;
  }
  const uint64_t wait_us = wait_sec * 1'000'000ULL;
  const uint64_t boot_t = now_us();
  uint64_t first_req_t = 0;
  uint64_t last_req_t = 0;
  uint64_t total_reqs = 0;
  uint64_t total_conns = 0;
  size_t active = 0;
  size_t rr = 0;

  out("[httpd]    bench mode (keep-alive, up to 128 conns) on port 8080 (host: http://localhost:8081/)\n");

  for (;;) {
    bool did_work = false;

    // Accept any pending connections into free slots.
    while (active < MAX_CONNS) {
      const uint64_t timeout = (active == 0) ? 50'000ULL : 0ULL;
      Capability sock = invoke<Capability>(
          s_invoke, rw[SLOT_NET_ACCEPT], listener, rw[SLOT_NET_QUOTA],
          timeout, rw[SLOT_VM_QUOTA]);
      if (!capability_is_valid(sock)) break;
      Capability rcap = invoke<Capability>(
          s_invoke, rw[SLOT_NET_RING], sock, rw[SLOT_VM_QUOTA]);
      if (!capability_is_valid(rcap)) {
        invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], sock);
        break;
      }
      for (Conn& c : s_conns) {
        if (!capability_is_valid(c.sock)) {
          c.sock = sock;
          c.ring = static_cast<init::NetRing*>(rcap);
          c.tx_prod = 0;
          c.rx_cons = 0;
          c.hdr_state = 0;
          active += 1;
          total_conns += 1;
          did_work = true;
          break;
        }
      }
    }

    // Service all active keep-alive connections via their shared rings.
    for (size_t i = 0; i < MAX_CONNS; ++i) {
      Conn& c = s_conns[i];
      if (!capability_is_valid(c.sock)) continue;
      const uint64_t timeout = (active == 1 && !did_work) ? 10'000ULL : 0ULL;
      const int64_t st = invoke<int64_t>(s_invoke, rw[SLOT_NET_RING_SYNC], c.sock, timeout);
      if (st < 0) {
        close_conn(rw, c);
        active -= 1;
        did_work = true;
        continue;
      }
      const uint32_t rp = __atomic_load_n(&c.ring->rx_prod, __ATOMIC_ACQUIRE);
      uint32_t reqs = 0;
      const bool got_rx = (c.rx_cons != rp);
      while (c.rx_cons != rp) {
        const init::NetRingSlot& sl = c.ring->rx[c.rx_cons & (init::NET_RING_SLOTS - 1)];
        reqs += scan_requests(c, sl.data, sl.len);
        c.rx_cons += 1;
      }
      if (got_rx) {
        __atomic_store_n(&c.ring->rx_cons, c.rx_cons, __ATOMIC_RELEASE);
      }
      if (reqs > 0) {
        uint32_t tc = __atomic_load_n(&c.ring->tx_cons, __ATOMIC_ACQUIRE);
        uint32_t queued = 0;
        while (queued < reqs && (c.tx_prod - tc) < init::NET_RING_SLOTS) {
          init::NetRingSlot& tx = c.ring->tx[c.tx_prod & (init::NET_RING_SLOTS - 1)];
          tx.len = static_cast<uint16_t>(sizeof(PAGE_KA) - 1);
          copy_bytes(tx.data, reinterpret_cast<const uint8_t*>(PAGE_KA), tx.len);
          c.tx_prod += 1;
          queued += 1;
        }
        __atomic_store_n(&c.ring->tx_prod, c.tx_prod, __ATOMIC_RELEASE);
        const int64_t fst = invoke<int64_t>(s_invoke, rw[SLOT_NET_RING_SYNC], c.sock, uint64_t{0});
        if (fst < 0) {
          close_conn(rw, c);
          active -= 1;
        }
        const uint64_t now = now_us();
        if (first_req_t == 0) first_req_t = now;
        last_req_t = now;
        total_reqs += queued;
        did_work = true;
      }
    }

    const uint64_t now = now_us();
    if (total_reqs > 0 && active == 0 && now - last_req_t >= BENCH_DONE_IDLE_US) break;
    if (total_reqs > 0 && now - last_req_t >= BENCH_CONN_IDLE_US) break;
    if (total_reqs == 0 && active == 0 && now - boot_t >= wait_us) break;

    if (!did_work && active > 1) {
      // Sleep briefly on one active connection to avoid spinning CPU.
      for (size_t k = 0; k < MAX_CONNS; ++k) {
        const size_t idx = (rr + k) % MAX_CONNS;
        if (capability_is_valid(s_conns[idx].sock)) {
          rr = (idx + 1) % MAX_CONNS;
          invoke<int64_t>(s_invoke, rw[SLOT_NET_RING_SYNC], s_conns[idx].sock, uint64_t{1'000});
          break;
        }
      }
    }
  }

  for (Conn& c : s_conns) close_conn(rw, c);

  const uint64_t elapsed_ms =
      (total_reqs > 0 && last_req_t > first_req_t) ? (last_req_t - first_req_t) / 1000 : 0;
  const uint64_t rps = elapsed_ms > 0 ? (total_reqs * 1000) / elapsed_ms : 0;
  out_dec("[httpd]    bench done: ", total_reqs, " reqs across ");
  out_dec("", total_conns, " conn(s) in ");
  out_dec("", elapsed_ms, " ms (");
  out_dec("", rps, " req/s)\n");
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("httpd")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];
  auto* req = static_cast<init::AppRequest*>(arg);
  req->args[init::APP_ARGS_MAX - 1] = '\0';
  req->status = 1;
  if (req->ticks_per_us > 0) s_ticks_per_us = req->ticks_per_us;

  char* rest = nullptr;
  const char* arg0 = first_word(req->args, &rest);
  const bool bench = str_eq(arg0, "bench");

  Capability listener = invoke<Capability>(
      s_invoke, rw[SLOT_NET_LISTEN], rw[SLOT_NET_REACH], rw[SLOT_NET_QUOTA],
      uint64_t{PORT}, rw[SLOT_VM_QUOTA]);
  if (!capability_is_valid(listener)) {
    out_dec("[httpd]    listen failed: status -",
            static_cast<uint64_t>(-init::cap_error(listener, init::NET_BAD_REQUEST)), "\n");
    return 1;
  }

  if (bench) {
    const uint64_t wait_sec = parse_dec(rest, 60);
    run_bench(rw, listener, wait_sec);
  } else {
    const uint64_t count = parse_dec(arg0, 3);
    out_dec("[httpd]    listening on port 8080 (host: http://localhost:8081/) for ",
            count, " request(s)\n");
    for (uint64_t i = 0; i < count; ++i) {
      Capability conn = invoke<Capability>(
          s_invoke, rw[SLOT_NET_ACCEPT], listener, rw[SLOT_NET_QUOTA],
          ACCEPT_TIMEOUT_US, rw[SLOT_VM_QUOTA]);
      if (!capability_is_valid(conn)) {
        out_dec("[httpd]    accept failed: status -",
                static_cast<uint64_t>(-init::cap_error(conn, init::NET_BAD_REQUEST)), "\n");
        break;
      }
      serve_one(rw, conn);
    }
  }

  invoke<int64_t>(s_invoke, rw[SLOT_NET_CLOSE], listener);
  if (invoke<int64_t>(s_invoke, rw[SLOT_NET_STAT], rw[SLOT_NET_QUOTA],
                      bounded(&s_qstat)) == init::NET_OK) {
    out_dec("[httpd]    quota: tx ", s_qstat.tx_used, " B, rx ");
    out_dec("", s_qstat.rx_used, " B\n");
  }
  req->status = 0;
  return 0;
}

}  // namespace signetos::user
