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
 * net.cpp - SignetOS PoC User-Space Network Service Compartment
 *
 * Separate hardware-sealed handle types for resource budgets and access:
 *   - OType::NetQuota   bounds TX bytes, RX bytes and open sockets only.
 *   - OType::NetReach   bounds IPv4 prefix, port ranges, protocols and rights.
 *   - OType::NetSocket  names a live UDP or TCP socket with per-handle rights.
 *
 * Every handle, socket buffer and shared ring is paid for by the caller's
 * QuotaVm. Closing a handle revokes it and every handle derived through it.
 */

#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

#define NET_MANIFEST(X)                                      \
  M_QUOTA_VM(X, VM_QUOTA)                                    \
  M_OTYPE(X, SEAL_QUOTA, ::signetos::OType::NetQuota)        \
  M_OTYPE(X, SEAL_REACH, ::signetos::OType::NetReach)        \
  M_OTYPE(X, SEAL_SOCKET, ::signetos::OType::NetSocket)      \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)                    \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)                \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)          \
  M_SYSCALL(X, SYS_SENTRY, sentry)                           \
  M_SERVICE(X, UART_SENTRY, "uart")                          \
  M_SERVICE_OPT(X, NIC_SEND, "nic.send")                     \
  M_SERVICE_OPT(X, NIC_RECV, "nic.recv")                     \
  M_SERVICE(X, SCHED_BLOCK, "sched.block")                   \
  M_SERVICE(X, SCHED_WAKE, "sched.wake")                     \
  M_SERVICE(X, LOCK_WAIT, "sched.lock_wait")                 \
  M_SERVICE(X, LOCK_WAKE, "sched.lock_wake")
SIGNETOS_MANIFEST(NET_MANIFEST, 384 * 1024)

// --- Wire & protocol constants ----------------------------------------------

constexpr size_t   ETH_HDR           = 14;
constexpr uint16_t ETH_P_IP          = 0x0800;
constexpr uint16_t ETH_P_ARP         = 0x0806;
constexpr size_t   ARP_BYTES         = 28;
constexpr uint16_t ARP_REQUEST       = 1;
constexpr uint16_t ARP_REPLY         = 2;
constexpr size_t   IP_HDR            = 20;
constexpr uint8_t  IPPROTO_ICMP      = 1;
constexpr uint8_t  IPPROTO_TCP       = 6;
constexpr uint8_t  IPPROTO_UDP       = 17;
constexpr size_t   UDP_HDR           = 8;
constexpr size_t   TCP_HDR           = 20;
constexpr size_t   ICMP_HDR          = 8;
constexpr uint8_t  ICMP_ECHO_REPLY   = 0;
constexpr uint8_t  ICMP_ECHO_REQUEST = 8;
constexpr uint8_t  IP_TTL            = 64;
constexpr uint8_t  TCP_FIN = 0x01, TCP_SYN = 0x02, TCP_RST = 0x04,
                   TCP_PSH = 0x08, TCP_ACK = 0x10;
static_assert(ETH_HDR + IP_HDR + UDP_HDR + init::NET_DATAGRAM_MAX == init::NIC_FRAME_MAX);
static_assert(ETH_HDR + IP_HDR + TCP_HDR + init::NET_TCP_MSS == init::NIC_FRAME_MAX);
static_assert((init::NET_TCP_RX_RING & (init::NET_TCP_RX_RING - 1)) == 0);
static_assert((init::NET_TCP_TX_RING & (init::NET_TCP_TX_RING - 1)) == 0);
static_assert((init::NET_SOCKET_RX_SLOTS & (init::NET_SOCKET_RX_SLOTS - 1)) == 0);
static_assert((init::NET_RING_SLOTS & (init::NET_RING_SLOTS - 1)) == 0);

constexpr uint8_t  BROADCAST_MAC[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr size_t   ARP_ENTRIES      = 16;
constexpr size_t   SOCK_BUCKETS     = 128;
constexpr size_t   CONN_BUCKETS     = 256;
constexpr size_t   TCP_OOO_MAX      = 8;
constexpr size_t   HELD_MAX         = 16;
constexpr uint16_t EPHEMERAL_FIRST  = 49152;

constexpr uint32_t TCP_CLOSED = 0, TCP_SYN_SENT = 1, TCP_ESTABLISHED = 2,
                   TCP_CLOSE_WAIT = 3, TCP_RESET = 4, TCP_LISTEN = 5;

constexpr uint64_t ARP_WAIT_US            = 2'000;
constexpr int      ARP_TRIES              = 5;
constexpr uint64_t WAIT_SLICE_US          = 50'000;
constexpr uint64_t RX_WAIT_US             = 50'000;
constexpr uint64_t RX_POLL_US             = 2'000;
constexpr uint64_t TIMER_INTERVAL_US      = 20'000;
constexpr int      SEND_TRIES             = 8;
constexpr uint64_t TCP_INIT_RTO_US        = 300'000;
constexpr uint64_t TCP_MIN_RTO_US         = 50'000;
constexpr uint64_t TCP_MAX_RTO_US         = 5'000'000;
constexpr uint64_t TCP_CLOCK_GRAN_US      = 10'000;
constexpr uint32_t TCP_MAX_RETRIES        = 10;
constexpr uint64_t TCP_CONNECT_TIMEOUT_US = 5'000'000;
constexpr uint64_t TCP_SEND_TIMEOUT_US    = 5'000'000;
constexpr size_t   RX_FRAME_STRIDE        = 1536;

// --- Handle, QuotaNode, Socket & Buffers ------------------------------------

struct QuotaNode;
struct Socket;

struct alignas(16) Handle {
  Capability self;         // allocation page (when !embedded)
  Capability funding;      // QuotaVm that paid for `self`
  Handle* parent;
  Handle* first_child;
  Handle* next_sibling;
  uint32_t kind;           // NET_KIND_QUOTA / REACH / SOCKET
  uint32_t rights;         // NET_RIGHT_*
  uint32_t is_open;
  uint32_t embedded;       // 1 if embedded at offset 0 of QuotaNode or Socket
  uint32_t refs;           // active operations on this handle (e.g. ring_sync)
  uint32_t ring_tx_cons;   // authoritative TX consumer index (private to net)
  uint32_t ring_rx_prod;   // authoritative RX producer index (private to net)
  uint32_t ring_busy;      // 1 while ring_sync is running on this handle
  Capability ring_page;    // caller-funded shared NetRing, or null
  Capability ring_funding;
  union {
    QuotaNode* quota;
    Socket* socket;
  };
  init::NetReach reach;
};
static_assert(sizeof(Handle) <= vm::PAGE_SIZE);

struct alignas(16) QuotaNode {
  Handle primary;          // must be first
  uint64_t lock;           // leaf lock for TX/RX/socket counters
  QuotaNode* parent;
  uint64_t tx_limit;
  uint64_t tx_used;
  uint64_t rx_limit;
  uint64_t rx_used;
  uint32_t sock_limit;
  uint32_t sock_used;
  uint32_t live_sockets;
  uint32_t child_nodes;
  uint32_t closed;
  uint32_t pad_;
  Capability page;
  Capability funding;
};
static_assert(sizeof(QuotaNode) <= vm::PAGE_SIZE);

struct alignas(16) Datagram {
  uint32_t src_ip;
  uint16_t src_port;
  uint16_t len;
  uint8_t data[init::NET_DATAGRAM_MAX];
};

struct alignas(16) UdpBuf {
  Datagram dgram[init::NET_SOCKET_RX_SLOTS];
};
static_assert(sizeof(UdpBuf) <= 16 * 1024);

struct alignas(16) TcpBuf {
  uint8_t rx_ring[init::NET_TCP_RX_RING];
  uint8_t tx_ring[init::NET_TCP_TX_RING];
};
static_assert(sizeof(TcpBuf) == 32 * 1024);

struct OooSeg {
  uint32_t seq;
  uint32_t len;
};

constexpr size_t PENDING_EARLY_MAX = 256;

struct PendingConn {
  uint32_t remote_ip;
  uint16_t remote_port;
  uint16_t snd_wnd;
  uint8_t  remote_mac[6];
  uint8_t  state;          // 0=empty, 1=SYN_RCVD, 2=ESTABLISHED
  uint8_t  eof;
  uint32_t rcv_nxt;
  uint32_t snd_una;
  uint32_t snd_nxt;
  uint64_t sent_at;
  uint32_t retries;
  uint16_t early_len;
  uint16_t pad_;
  uint8_t  early[PENDING_EARLY_MAX];
};

struct alignas(16) ListenBuf {
  PendingConn backlog[init::NET_LISTEN_BACKLOG];
};
static_assert(sizeof(ListenBuf) <= 64 * 1024);

enum SockBufKind : uint32_t { BUF_UDP = 1, BUF_TCP = 2, BUF_LISTEN = 3 };

struct alignas(16) Socket {
  Handle primary;          // must be first
  uint64_t lock;           // per-socket lock (never acquire s_lock while held)
  Socket* next_sock;       // global socket list
  Socket* hash_next;       // port or 4-tuple hash bucket chain
  QuotaNode* payer;
  uint32_t refcount;       // protected by s_lock
  uint32_t closed;         // protected by s_lock
  uint32_t proto;          // NET_PROTO_UDP or NET_PROTO_TCP
  uint32_t state;          // TCP_*
  uint16_t local_port;
  uint16_t remote_port;
  uint32_t remote_ip;
  uint64_t rx_waiter_tid;
  uint64_t tx_waiter_tid;
  uint32_t rx_head;        // UDP: oldest slot; TCP: oldest unread byte
  uint32_t rx_count;       // UDP: queued datagrams; TCP: unread bytes
  uint32_t tx_head;        // TCP: ring index of snd_una
  uint32_t tx_len;         // TCP: buffered bytes (>= snd_nxt - snd_una)
  uint32_t snd_una;
  uint32_t snd_nxt;
  uint32_t snd_wnd;
  uint32_t rcv_nxt;
  uint32_t cwnd;
  uint32_t ssthresh;
  uint32_t dup_acks;
  uint32_t retries;
  uint64_t srtt_us;
  uint64_t rttvar_us;
  uint64_t rto_us;
  uint64_t rto_deadline_us;
  uint64_t rtt_start_us;
  uint32_t rtt_seq;
  uint8_t  rtt_active;
  uint8_t  syn_unacked;
  uint8_t  eof;
  uint8_t  child;
  uint8_t  remote_mac[6];
  uint8_t  in_conn_table;
  uint8_t  pad_;
  OooSeg   ooo[TCP_OOO_MAX];
  uint32_t ooo_count;
  uint32_t backlog_count;
  Capability page;
  Capability funding;
  Capability buf_page;
  Capability buf_funding;
  union {
    UdpBuf* udp;
    TcpBuf* tcp;
    ListenBuf* listen;
  } buf;
};
static_assert(sizeof(Socket) <= vm::PAGE_SIZE, "Socket header must fit in one page");

struct ArpEntry {
  uint32_t ip;
  uint8_t mac[6];
  uint8_t valid;
  uint8_t pad_;
};

// Tracks locks and socket refs held by active threads so faults clean up.
struct HeldSlot {
  uint64_t tid;
  uint64_t* sock_lock;
  uint64_t* quota_lock;
  Socket* sock_ref;
  Handle* handle_ref;
  uint32_t owns_ring_busy;
};

// --- Service state ----------------------------------------------------------

Capability s_self_comp    = nullptr;
Capability s_seal_quota   = nullptr;
Capability s_seal_reach   = nullptr;
Capability s_seal_socket  = nullptr;
Capability s_gate_alloc   = nullptr;
Capability s_gate_dealloc = nullptr;
Capability s_gate_invoke  = nullptr;
Capability s_uart         = nullptr;
Capability s_nic_send     = nullptr;
Capability s_nic_recv     = nullptr;
Capability s_sched_block  = nullptr;
Capability s_sched_wake   = nullptr;
Capability s_lock_wait    = nullptr;
Capability s_lock_wake    = nullptr;

QuotaNode* s_root_quota = nullptr;
Handle*    s_root_reach = nullptr;
Socket*    s_sockets    = nullptr;
Socket*    s_buckets[SOCK_BUCKETS];
Socket*    s_conn_buckets[CONN_BUCKETS];
Socket*    s_timer_list[256];
uint64_t   s_net_secret = 0;
uint64_t   s_port_nonce = 0;

uint32_t s_ip = 0, s_mask = 0, s_gateway = 0;
uint32_t s_features = 0;
uint32_t s_queues = 1;
uint32_t s_rx_q_claim = 0;
uint8_t  s_mac[6];
uint64_t s_ticks_per_us = 10;
bool     s_present = false;
bool     s_first_call_done = false;
bool     s_stop = false;

ArpEntry s_arp[ARP_ENTRIES];
size_t   s_arp_next = 0;
uint64_t s_arp_waiter = 0;
uint64_t s_echo_second = 0, s_echo_in_second = 0;

alignas(16) init::NicPktDesc s_rx_descs[init::NET_MAX_QUEUES][init::NIC_BATCH_MAX];
alignas(16) uint8_t s_rx_buf[init::NET_MAX_QUEUES][init::NIC_BATCH_MAX * RX_FRAME_STRIDE];

constexpr size_t TX_BATCH_MAX = 8;
constexpr size_t TX_POOL_SLOTS = 4;
struct alignas(16) TxScratch {
  uint64_t owner_tid;
  uint64_t pad_;
  init::NicPktDesc descs[TX_BATCH_MAX];
  uint8_t buf[TX_BATCH_MAX * RX_FRAME_STRIDE];
};
TxScratch s_tx_pool[TX_POOL_SLOTS];

struct TxScratchScope {
  TxScratch* p;
  TxScratchScope() : p(nullptr) {
    const uint64_t me = self_tid();
    const uint64_t tag = me != 0 ? me : 1;
    for (size_t i = 0; i < TX_POOL_SLOTS; ++i) {
      uint64_t zero = 0;
      if (__atomic_compare_exchange_n(&s_tx_pool[i].owner_tid, &zero, tag,
                                      false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        p = &s_tx_pool[i];
        return;
      }
    }
  }
  ~TxScratchScope() {
    if (p != nullptr) __atomic_store_n(&p->owner_tid, uint64_t{0}, __ATOMIC_RELEASE);
  }
};

uint64_t s_dgrams_in = 0, s_dgrams_out = 0;
uint64_t s_segs_in = 0, s_segs_out = 0;
uint64_t s_drop_reach = 0, s_drop_quota = 0, s_drop_full = 0, s_drop_noport = 0;
uint64_t s_echo_replies = 0;

uint64_t s_lock = 0;  // table lock: s_lock -> Socket::lock -> QuotaNode::lock
bool s_lock_poisoned = false;
HeldSlot s_held[HELD_MAX];

// --- Low-level helpers ------------------------------------------------------

void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_gate_invoke, s_uart, p, v, s);
}

void copy_bytes(uint8_t* dst, const uint8_t* src, size_t n) {
  size_t i = 0;
  const uint64_t a = capability_get_address(reinterpret_cast<Capability>(dst)) |
                     capability_get_address(reinterpret_cast<Capability>(const_cast<uint8_t*>(src)));
  if ((a & 7) == 0) {
    for (; i + 8 <= n; i += 8) {
      *reinterpret_cast<uint64_t*>(dst + i) = *reinterpret_cast<const uint64_t*>(src + i);
    }
  }
  for (; i < n; ++i) dst[i] = src[i];
}

void zero_bytes(void* dst, size_t n) {
  auto* p = static_cast<uint8_t*>(dst);
  size_t i = 0;
  if ((capability_get_address(reinterpret_cast<Capability>(p)) & 7) == 0) {
    for (; i + 8 <= n; i += 8) *reinterpret_cast<uint64_t*>(p + i) = 0;
  }
  for (; i < n; ++i) p[i] = 0;
}

bool buffer_ok(Capability buf, uint64_t need, uint64_t bytes) {
  return cap_buffer_ok(buf, need, static_cast<size_t>(bytes));
}

bool mem_quota_ok(Capability q) {
  return is_global_sealed(OType::QuotaVm, q, perms::Load);
}

inline uint64_t read_time() {
  uint64_t t;
  __asm__ volatile("csrr %0, time" : "=r"(t));
  return t;
}

inline uint64_t now_us() { return read_time() / s_ticks_per_us; }

inline uint64_t mix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

// RFC 6528 style initial sequence number: 4 us clock + keyed hash of the 4-tuple.
inline uint32_t tcp_isn(uint32_t remote_ip, uint16_t local_port, uint16_t remote_port) {
  const uint64_t ips = (uint64_t{s_ip} << 32) | remote_ip;
  const uint64_t ports = (uint64_t{local_port} << 16) | remote_port;
  const uint64_t h = mix64(mix64(s_net_secret ^ ips) ^ ports);
  return static_cast<uint32_t>((now_us() >> 2) + h);
}

inline uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
  return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3];
}
inline void wr16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
inline void wr32(uint8_t* p, uint32_t v) {
  p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}
inline void copy_mac(uint8_t* d, const uint8_t* s) { for (size_t i = 0; i < 6; ++i) d[i] = s[i]; }
inline bool mac_is(const uint8_t* a, const uint8_t* b) {
  for (size_t i = 0; i < 6; ++i) if (a[i] != b[i]) return false;
  return true;
}
inline bool seq_ge(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) >= 0; }
inline bool seq_gt(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) > 0; }
inline bool seq_lt(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }
inline uint32_t port_bucket(uint16_t port) { return port & (SOCK_BUCKETS - 1); }
inline uint32_t conn_bucket(uint16_t lport, uint32_t rip, uint16_t rport) {
  return (lport ^ rport ^ (rip >> 16) ^ rip) & (CONN_BUCKETS - 1);
}
inline uint32_t tx_queue_for(uint16_t port) { return s_queues > 1 ? (port % s_queues) : 0; }

uint16_t fold_sum(uint64_t sum, const uint8_t* p, size_t n) {
  size_t i = 0;
  for (; i + 8 <= n; i += 8) {
    sum += static_cast<uint32_t>((p[i] << 8) | p[i + 1]);
    sum += static_cast<uint32_t>((p[i + 2] << 8) | p[i + 3]);
    sum += static_cast<uint32_t>((p[i + 4] << 8) | p[i + 5]);
    sum += static_cast<uint32_t>((p[i + 6] << 8) | p[i + 7]);
  }
  for (; i + 1 < n; i += 2) sum += static_cast<uint32_t>((p[i] << 8) | p[i + 1]);
  if ((n & 1) != 0) sum += static_cast<uint32_t>(p[n - 1] << 8);
  while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
  return static_cast<uint16_t>(~sum);
}

uint16_t pseudo_sum_raw(uint32_t src, uint32_t dst, uint8_t proto, uint32_t len) {
  uint64_t sum = (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) +
                 proto + len;
  while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
  return static_cast<uint16_t>(sum);
}

uint16_t checksum(const uint8_t* p, size_t n) { return fold_sum(0, p, n); }

uint16_t tcp_checksum(uint32_t src, uint32_t dst, const uint8_t* seg, size_t n) {
  const uint64_t sum = (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) +
                       IPPROTO_TCP + static_cast<uint32_t>(n);
  return fold_sum(sum, seg, n);
}

uint16_t udp_checksum(uint32_t src, uint32_t dst, const uint8_t* seg, size_t n) {
  const uint64_t sum = (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) +
                       IPPROTO_UDP + static_cast<uint32_t>(n);
  return fold_sum(sum, seg, n);
}

// --- Lock tracking & fault cleanup ------------------------------------------

HeldSlot* held_acquire() {
  const uint64_t me = self_tid();
  for (size_t i = 0; i < HELD_MAX; ++i) {
    uint64_t zero = 0;
    if (__atomic_compare_exchange_n(&s_held[i].tid, &zero, me, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      s_held[i].sock_lock = nullptr;
      s_held[i].quota_lock = nullptr;
      s_held[i].sock_ref = nullptr;
      s_held[i].handle_ref = nullptr;
      s_held[i].owns_ring_busy = 0;
      return &s_held[i];
    }
  }
  return nullptr;
}

void held_release(HeldSlot* hs) {
  if (hs == nullptr) return;
  hs->sock_lock = nullptr;
  hs->quota_lock = nullptr;
  hs->sock_ref = nullptr;
  hs->handle_ref = nullptr;
  hs->owns_ring_busy = 0;
  __atomic_store_n(&hs->tid, uint64_t{0}, __ATOMIC_RELEASE);
}

struct LockScope {
  bool taken;
  LockScope() {
    if (__atomic_load_n(&s_lock_poisoned, __ATOMIC_ACQUIRE)) {
      taken = false;
      return;
    }
    const int64_t st = lock(s_gate_invoke, s_lock_wait, &s_lock);
    if (st == init::SCHED_OWNER_DEAD) {
      __atomic_store_n(&s_lock_poisoned, true, __ATOMIC_RELEASE);
      unlock(s_gate_invoke, s_lock_wake, &s_lock);
      out("[net]      ERROR: a thread ended holding the net lock; refusing calls\n");
      taken = false;
      return;
    }
    taken = st == init::SCHED_OK;
  }
  ~LockScope() {
    if (taken) unlock(s_gate_invoke, s_lock_wake, &s_lock);
  }
};

struct SockLockScope {
  uint64_t* word;
  HeldSlot* hs;
  bool taken;
  explicit SockLockScope(uint64_t* w, HeldSlot* slot = nullptr)
      : word(w), hs(slot), taken(false) {
    const int64_t st = lock(s_gate_invoke, s_lock_wait, word);
    taken = st == init::SCHED_OK || st == init::SCHED_OWNER_DEAD;
    if (taken && hs != nullptr) hs->sock_lock = word;
  }
  ~SockLockScope() {
    if (taken) {
      if (hs != nullptr) hs->sock_lock = nullptr;
      unlock(s_gate_invoke, s_lock_wake, word);
    }
  }
};

struct QuotaLockScope {
  uint64_t* word;
  bool taken;
  explicit QuotaLockScope(QuotaNode* q) : word(&q->lock), taken(false) {
    const int64_t st = lock(s_gate_invoke, s_lock_wait, word);
    taken = st == init::SCHED_OK || st == init::SCHED_OWNER_DEAD;
  }
  ~QuotaLockScope() {
    if (taken) unlock(s_gate_invoke, s_lock_wake, word);
  }
};

int64_t sleep_unlocked_word(SockLockScope& sl, uint64_t us) {
  if (sl.hs != nullptr) sl.hs->sock_lock = nullptr;
  sl.taken = false;
  unlock(s_gate_invoke, s_lock_wake, sl.word);
  const int64_t st = invoke<int64_t>(s_gate_invoke, s_sched_block, us);
  const int64_t lst = lock(s_gate_invoke, s_lock_wait, sl.word);
  if (lst == init::SCHED_OK || lst == init::SCHED_OWNER_DEAD) {
    sl.taken = true;
    if (sl.hs != nullptr) sl.hs->sock_lock = sl.word;
    return st;
  }
  return init::SCHED_KILLED;
}

void wake(uint64_t tid) {
  if (tid != 0) invoke<int64_t>(s_gate_invoke, s_sched_wake, tid);
}

Capability vm_alloc_bytes(Capability funding, size_t bytes) {
  if (!mem_quota_ok(funding)) return nullptr;
  using FnAlloc = decltype(&sys_vm_allocate);
  return syscall::call<FnAlloc>(s_gate_invoke, s_gate_alloc, s_self_comp,
                                funding, bytes, 0);
}

void vm_free_bytes(Capability funding, Capability page) {
  if (!capability_is_valid(page)) return;
  using FnDealloc = decltype(&sys_vm_deallocate);
  syscall::call<FnDealloc>(s_gate_invoke, s_gate_dealloc, s_self_comp, funding,
                           page);
}

// --- Quotas (budget ONLY) ---------------------------------------------------

inline uint64_t avail_tx_locked(const QuotaNode* q) {
  return (q->closed || q->tx_used >= q->tx_limit) ? 0 : q->tx_limit - q->tx_used;
}
inline uint64_t avail_rx_locked(const QuotaNode* q) {
  return (q->closed || q->rx_used >= q->rx_limit) ? 0 : q->rx_limit - q->rx_used;
}
inline uint32_t avail_sockets_locked(const QuotaNode* q) {
  return (q->closed || q->sock_used >= q->sock_limit) ? 0 : q->sock_limit - q->sock_used;
}

bool try_charge_tx(QuotaNode* q, uint64_t cost) {
  QuotaLockScope ql(q);
  if (!ql.taken || cost > avail_tx_locked(q)) return false;
  q->tx_used += cost;
  return true;
}

bool try_charge_rx(QuotaNode* q, uint64_t cost) {
  QuotaLockScope ql(q);
  if (!ql.taken || cost > avail_rx_locked(q)) return false;
  q->rx_used += cost;
  return true;
}

// Must be called with s_lock held.
void reap_quota_if_empty(QuotaNode* q) {
  while (q != nullptr && q->closed && q->live_sockets == 0 && q->child_nodes == 0) {
    QuotaNode* parent = q->parent;
    if (parent != nullptr) parent->child_nodes -= 1;
    Capability page = q->page;
    Capability funding = q->funding;
    zero_bytes(q, sizeof(QuotaNode));
    vm_free_bytes(funding, page);
    q = parent;
  }
}

// Must be called with s_lock held.
void close_quota_node(QuotaNode* q) {
  uint64_t unused_tx = 0, unused_rx = 0;
  uint32_t unused_sock = 0;
  {
    QuotaLockScope ql(q);
    if (q->closed) return;
    q->closed = 1;
    unused_tx = q->tx_limit - q->tx_used;
    unused_rx = q->rx_limit - q->rx_used;
    unused_sock = q->sock_limit - q->sock_used;
    q->tx_limit = q->tx_used;
    q->rx_limit = q->rx_used;
    q->sock_limit = q->sock_used;
  }
  for (QuotaNode* a = q->parent; a != nullptr; a = a->parent) {
    QuotaLockScope al(a);
    a->tx_used = a->tx_used >= unused_tx ? a->tx_used - unused_tx : 0;
    a->rx_used = a->rx_used >= unused_rx ? a->rx_used - unused_rx : 0;
    a->sock_used = a->sock_used >= unused_sock ? a->sock_used - unused_sock : 0;
    if (!a->closed) break;
    a->tx_limit = a->tx_used;
    a->rx_limit = a->rx_used;
    a->sock_limit = a->sock_used;
  }
  reap_quota_if_empty(q);
}

// Must be called with s_lock held.
void release_quota_socket(QuotaNode* q) {
  {
    QuotaLockScope ql(q);
    if (q->live_sockets > 0) q->live_sockets -= 1;
  }
  for (QuotaNode* a = q; a != nullptr; a = a->parent) {
    QuotaLockScope al(a);
    if (a->sock_used > 0) a->sock_used -= 1;
    if (!a->closed) break;
    if (a->sock_limit > 0) a->sock_limit -= 1;
  }
  reap_quota_if_empty(q);
}

// --- Handles & Socket Lifecycle ---------------------------------------------

void attach_handle(Handle* h, Handle* parent) {
  h->parent = parent;
  h->first_child = nullptr;
  h->next_sibling = parent != nullptr ? parent->first_child : nullptr;
  if (parent != nullptr) parent->first_child = h;
}

void detach_handle(Handle* h) {
  if (h->parent == nullptr) return;
  Handle** link = &h->parent->first_child;
  while (*link != nullptr && *link != h) link = &(*link)->next_sibling;
  if (*link == h) *link = h->next_sibling;
  h->parent = nullptr;
  h->next_sibling = nullptr;
}

Capability seal_handle(Handle* h) {
  Capability auth = h->kind == init::NET_KIND_QUOTA  ? s_seal_quota
                  : h->kind == init::NET_KIND_REACH  ? s_seal_reach
                                                     : s_seal_socket;
  Capability raw = capability_set_bounds(reinterpret_cast<Capability>(h), sizeof(Handle));
  return sealing::seal_with(auth, raw);
}

// Must be called with s_lock held.
int64_t open_handle(Capability cap, uint32_t expected_kind, uint32_t needed,
                    Handle** out) {
  uint32_t kind = 0;
  Capability auth = nullptr;
  if (is_global_sealed(OType::NetQuota, cap)) {
    kind = init::NET_KIND_QUOTA;
    auth = s_seal_quota;
  } else if (is_global_sealed(OType::NetReach, cap)) {
    kind = init::NET_KIND_REACH;
    auth = s_seal_reach;
  } else if (is_global_sealed(OType::NetSocket, cap)) {
    kind = init::NET_KIND_SOCKET;
    auth = s_seal_socket;
  } else {
    return init::NET_INVALID;
  }
  if (expected_kind != 0 && kind != expected_kind) return init::NET_INVALID;
  Capability raw = sealing::unseal_with(auth, cap);
  if (!capability_is_valid(raw) || capability_get_length(raw) < sizeof(Handle)) {
    return init::NET_INVALID;
  }
  auto* h = static_cast<Handle*>(raw);
  if (h->is_open == 0 || h->kind != kind) return init::NET_INVALID;
  if ((h->rights & needed) != needed) return init::NET_PERMISSION;
  *out = h;
  return init::NET_OK;
}

void tcp_send_fin_async(Socket* s);

// Must be called with s_lock held and s->refcount == 0 (exclusive ownership).
void destroy_socket_now(Socket* s) {
  if (s->proto == init::NET_PROTO_TCP &&
      (s->state == TCP_ESTABLISHED || s->state == TCP_CLOSE_WAIT)) {
    tcp_send_fin_async(s);
  }
  QuotaNode* payer = s->payer;
  Capability page = s->page;
  Capability funding = s->funding;
  Capability buf_page = s->buf_page;
  Capability buf_funding = s->buf_funding;
  Capability ring_page = s->primary.ring_page;
  Capability ring_funding = s->primary.ring_funding;
  zero_bytes(s, sizeof(Handle));
  s->page = nullptr;
  s->funding = nullptr;
  s->buf_page = nullptr;
  s->buf_funding = nullptr;
  s->payer = nullptr;
  if (capability_is_valid(ring_page)) vm_free_bytes(ring_funding, ring_page);
  if (capability_is_valid(buf_page)) vm_free_bytes(buf_funding, buf_page);
  vm_free_bytes(funding, page);
  if (payer != nullptr) release_quota_socket(payer);
}

// Must be called with s_lock held.
void destroy_handle_now(Handle* h) {
  Capability ring_page = h->ring_page;
  Capability ring_funding = h->ring_funding;
  Capability page = h->self;
  Capability funding = h->funding;
  zero_bytes(h, sizeof(Handle));
  if (capability_is_valid(ring_page)) vm_free_bytes(ring_funding, ring_page);
  vm_free_bytes(funding, page);
}

// Must be called with s_lock held.
void link_conn_socket(Socket* s) {
  const uint32_t b = conn_bucket(s->local_port, s->remote_ip, s->remote_port);
  s->hash_next = s_conn_buckets[b];
  s_conn_buckets[b] = s;
  s->in_conn_table = 1;
}

// Must be called with s_lock held.
void unlink_socket(Socket* s) {
  for (Socket** link = &s_sockets; *link != nullptr; link = &(*link)->next_sock) {
    if (*link == s) { *link = s->next_sock; break; }
  }
  Socket** b = s->in_conn_table
                   ? &s_conn_buckets[conn_bucket(s->local_port, s->remote_ip, s->remote_port)]
                   : &s_buckets[port_bucket(s->local_port)];
  for (; *b != nullptr; b = &(*b)->hash_next) {
    if (*b == s) { *b = s->hash_next; break; }
  }
  s->next_sock = nullptr;
  s->hash_next = nullptr;
}

void release_socket_ref(Socket* s) {
  if (s == nullptr) return;
  LockScope locked;
  if (!locked.taken) return;
  if (s->refcount > 0) s->refcount -= 1;
  if (s->refcount == 0 && s->closed != 0) destroy_socket_now(s);
}

void release_handle_ref(Handle* h) {
  if (h == nullptr) return;
  LockScope locked;
  if (!locked.taken) return;
  if (h->refs > 0) h->refs -= 1;
  if (h->refs == 0 && h->is_open == 0 && h->embedded == 0) {
    destroy_handle_now(h);
  }
}

// Must be called with s_lock held.
void close_one_handle(Handle* h) {
  __atomic_store_n(&h->is_open, uint32_t{0}, __ATOMIC_RELEASE);
  h->rights = 0;
  if (h->kind == init::NET_KIND_REACH) {
    if (h->refs == 0) destroy_handle_now(h);
  } else if (h->kind == init::NET_KIND_SOCKET) {
    Socket* s = h->socket;
    wake(s->rx_waiter_tid);
    wake(s->tx_waiter_tid);
    if (h->embedded != 0) {
      __atomic_store_n(&s->closed, uint32_t{1}, __ATOMIC_RELEASE);
      unlink_socket(s);
      if (s->refcount > 0) s->refcount -= 1;
      if (s->refcount == 0) destroy_socket_now(s);
    } else if (h->refs == 0) {
      destroy_handle_now(h);
    }
  } else if (h->kind == init::NET_KIND_QUOTA) {
    QuotaNode* q = h->quota;
    if (h->embedded != 0) {
      close_quota_node(q);
    } else if (h->refs == 0) {
      destroy_handle_now(h);
    }
  }
}

// Must be called with s_lock held.
void close_with_children(Handle* top) {
  for (Handle* h = top;;) {
    if (h->first_child != nullptr) {
      h = h->first_child;
      continue;
    }
    Handle* const parent = h->parent;
    const bool is_top = (h == top);
    detach_handle(h);
    close_one_handle(h);
    if (is_top) return;
    h = parent;
  }
}

// --- Socket hash lookups (s_lock held) --------------------------------------

Socket* socket_on_port(uint16_t port) {
  for (Socket* s = s_buckets[port_bucket(port)]; s != nullptr; s = s->hash_next) {
    if (s->local_port == port && s->child == 0) return s;
  }
  for (Socket* s = s_sockets; s != nullptr; s = s->next_sock) {
    if (s->in_conn_table && s->local_port == port && s->child == 0) return s;
  }
  return nullptr;
}

Socket* tcp_socket_for(uint16_t port, uint32_t remote_ip, uint16_t remote_port) {
  for (Socket* s = s_conn_buckets[conn_bucket(port, remote_ip, remote_port)];
       s != nullptr; s = s->hash_next) {
    if (s->local_port == port && s->remote_ip == remote_ip &&
        s->remote_port == remote_port && s->state != TCP_CLOSED) {
      return s;
    }
  }
  for (Socket* s = s_buckets[port_bucket(port)]; s != nullptr; s = s->hash_next) {
    if (s->proto == init::NET_PROTO_TCP && s->local_port == port &&
        s->state == TCP_LISTEN) {
      return s;
    }
  }
  return nullptr;
}

uint16_t ephemeral_port(const init::NetReach& r) {
  uint16_t lo = r.lport_lo, hi = r.lport_hi;
  if (hi >= EPHEMERAL_FIRST && lo < EPHEMERAL_FIRST) lo = EPHEMERAL_FIRST;
  const uint32_t span = static_cast<uint32_t>(hi) - lo + 1;
  const uint32_t start = static_cast<uint32_t>(
      mix64(s_net_secret ^ read_time() ^ ++s_port_nonce) % span);
  for (uint32_t k = 0; k < span; ++k) {
    const uint32_t p = lo + ((start + k) % span);
    if (p != 0 && socket_on_port(static_cast<uint16_t>(p)) == nullptr) {
      return static_cast<uint16_t>(p);
    }
  }
  return 0;
}

// Must be called with s_lock held.
Socket* alloc_socket(Handle* parent_handle, QuotaNode* payer,
                     const init::NetReach& reach, uint32_t rights,
                     uint16_t port, uint32_t proto, SockBufKind bkind,
                     Capability mem_quota) {
  {
    QuotaLockScope ql(payer);
    if (avail_sockets_locked(payer) == 0) return nullptr;
    payer->sock_used += 1;
    payer->live_sockets += 1;
  }
  Capability page = vm_alloc_bytes(mem_quota, vm::PAGE_SIZE);
  Capability buf_page = nullptr;
  if (capability_is_valid(page)) {
    const size_t buf_bytes = bkind == BUF_TCP    ? sizeof(TcpBuf)
                           : bkind == BUF_LISTEN ? 64 * 1024
                                                 : 16 * 1024;
    buf_page = vm_alloc_bytes(mem_quota, buf_bytes);
    if (!capability_is_valid(buf_page)) {
      vm_free_bytes(mem_quota, page);
      page = nullptr;
    }
  }
  if (!capability_is_valid(page)) {
    release_quota_socket(payer);
    return nullptr;
  }

  auto* s = static_cast<Socket*>(page);
  s->primary.self = page;
  s->primary.funding = mem_quota;
  s->primary.kind = init::NET_KIND_SOCKET;
  s->primary.rights = rights;
  s->primary.is_open = 1;
  s->primary.embedded = 1;
  s->primary.socket = s;
  init::reach_set(&s->primary.reach, reach);
  attach_handle(&s->primary, parent_handle);

  s->payer = payer;
  s->refcount = 1;
  s->proto = proto;
  s->state = TCP_CLOSED;
  s->local_port = port;
  s->cwnd = 4 * init::NET_TCP_MSS;
  s->ssthresh = init::NET_TCP_TX_RING;
  s->snd_wnd = init::NET_TCP_RX_RING;
  s->rto_us = TCP_INIT_RTO_US;
  s->page = page;
  s->funding = mem_quota;
  s->buf_page = buf_page;
  s->buf_funding = mem_quota;
  if (bkind == BUF_TCP) s->buf.tcp = static_cast<TcpBuf*>(buf_page);
  else if (bkind == BUF_LISTEN) s->buf.listen = static_cast<ListenBuf*>(buf_page);
  else s->buf.udp = static_cast<UdpBuf*>(buf_page);

  s->next_sock = s_sockets;
  s_sockets = s;
  if (bkind != BUF_TCP) {
    const uint32_t b = port_bucket(port);
    s->hash_next = s_buckets[b];
    s_buckets[b] = s;
  }
  return s;
}

// --- Frame TX, ARP, TCP helpers ---------------------------------------------

int64_t nic_send_batch(uint32_t queue, const init::NicPktDesc* descs,
                       const uint8_t* data, size_t data_len, uint32_t count) {
  if (!capability_is_valid(s_nic_send) || count == 0) return init::NET_NO_DEVICE;
  const Capability dcap = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(const_cast<init::NicPktDesc*>(descs)),
                            count * sizeof(init::NicPktDesc)),
      perms::Load);
  const Capability bcap = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(const_cast<uint8_t*>(data)), data_len),
      perms::Load);
  uint32_t offset = 0;
  for (int tries = 0; offset < count;) {
    const Capability sub = capability_and_perms(
        capability_set_bounds(reinterpret_cast<Capability>(const_cast<init::NicPktDesc*>(descs + offset)),
                              (count - offset) * sizeof(init::NicPktDesc)),
        perms::Load);
    const int64_t st = invoke<int64_t>(s_gate_invoke, s_nic_send, uint64_t{queue},
                                       sub, bcap, uint64_t{count - offset});
    if (st > 0) {
      offset += static_cast<uint32_t>(st);
      continue;
    }
    if (st != init::NIC_BUSY || ++tries >= SEND_TRIES) {
      if (offset > 0) return static_cast<int64_t>(offset);
      return st == init::NIC_NO_DEVICE ? init::NET_NO_DEVICE : init::NET_BUSY;
    }
    invoke<int64_t>(s_gate_invoke, s_sched_block, 1'000ULL);
  }
  (void)dcap;
  return static_cast<int64_t>(offset);
}

int64_t transmit_one(uint32_t queue, const uint8_t* frame, size_t len, uint32_t flags) {
  alignas(16) init::NicPktDesc d{0, static_cast<uint32_t>(len), flags, 0};
  const int64_t st = nic_send_batch(queue, &d, frame, len, 1);
  return st > 0 ? init::NET_OK : st;
}

void eth_header(uint8_t* f, const uint8_t* dst, uint16_t type) {
  copy_mac(f, dst);
  copy_mac(f + 6, s_mac);
  wr16(f + 12, type);
}

void ip_header(uint8_t* p, uint8_t proto, uint32_t dst, size_t payload) {
  p[0] = 0x45; p[1] = 0;
  wr16(p + 2, static_cast<uint16_t>(IP_HDR + payload));
  wr16(p + 4, 0);
  wr16(p + 6, 0x4000);
  p[8] = IP_TTL; p[9] = proto;
  wr16(p + 10, 0);
  wr32(p + 12, s_ip);
  wr32(p + 16, dst);
  wr16(p + 10, checksum(p, IP_HDR));
}

int64_t send_arp(uint16_t op, const uint8_t* target_mac, uint32_t target_ip) {
  alignas(16) uint8_t f[ETH_HDR + ARP_BYTES];
  eth_header(f, op == ARP_REQUEST ? BROADCAST_MAC : target_mac, ETH_P_ARP);
  uint8_t* a = f + ETH_HDR;
  wr16(a, 1); wr16(a + 2, ETH_P_IP);
  a[4] = 6; a[5] = 4;
  wr16(a + 6, op);
  copy_mac(a + 8, s_mac);
  wr32(a + 14, s_ip);
  if (op == ARP_REQUEST) zero_bytes(a + 18, 6); else copy_mac(a + 18, target_mac);
  wr32(a + 24, target_ip);
  return transmit_one(0, f, sizeof(f), 0);
}

bool arp_lookup(uint32_t ip, uint8_t* mac) {
  LockScope locked;
  if (!locked.taken) return false;
  for (const ArpEntry& e : s_arp) {
    if (e.valid != 0 && e.ip == ip) { copy_mac(mac, e.mac); return true; }
  }
  return false;
}

void arp_learn(uint32_t ip, const uint8_t* mac) {
  LockScope locked;
  if (!locked.taken) return;
  for (ArpEntry& e : s_arp) {
    if (e.valid != 0 && e.ip == ip) {
      // Pin the first learned gateway MAC so unsolicited LAN frames cannot spoof it.
      if (ip != s_gateway) copy_mac(e.mac, mac);
      return;
    }
  }
  for (size_t i = 0; i < ARP_ENTRIES; ++i) {
    const size_t idx = (s_arp_next + i) % ARP_ENTRIES;
    if (s_arp[idx].valid != 0 && s_arp[idx].ip == s_gateway) continue;
    s_arp_next = (idx + 1) % ARP_ENTRIES;
    s_arp[idx].ip = ip;
    copy_mac(s_arp[idx].mac, mac);
    s_arp[idx].valid = 1;
    return;
  }
}

// Called with NO locks held.
int64_t resolve(uint32_t ip, uint8_t* mac) {
  if (ip == 0xffffffffu || ip == (s_ip | ~s_mask)) {
    copy_mac(mac, BROADCAST_MAC);
    return init::NET_OK;
  }
  const uint32_t next = ((ip ^ s_ip) & s_mask) == 0 ? ip : s_gateway;
  for (int tries = 0; tries < ARP_TRIES; ++tries) {
    if (arp_lookup(next, mac)) return init::NET_OK;
    const int64_t st = send_arp(ARP_REQUEST, nullptr, next);
    if (st != init::NET_OK) return st;
    __atomic_store_n(&s_arp_waiter, self_tid(), __ATOMIC_RELEASE);
    const int64_t slept = invoke<int64_t>(s_gate_invoke, s_sched_block, ARP_WAIT_US);
    uint64_t me = self_tid();
    __atomic_compare_exchange_n(&s_arp_waiter, &me, uint64_t{0}, false,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (slept == init::SCHED_KILLED) return init::NET_KILLED;
  }
  return arp_lookup(next, mac) ? init::NET_OK : init::NET_UNREACHABLE;
}

size_t build_tcp_frame(uint8_t* f, const uint8_t* dst_mac, uint32_t dst_ip,
                       uint16_t src_port, uint16_t dst_port, uint32_t seq,
                       uint32_t ack, uint8_t flags, uint16_t win,
                       const uint8_t* data, size_t len, bool is_tso,
                       uint32_t* out_pkt_flags) {
  const size_t opt = (flags & TCP_SYN) != 0 ? 4 : 0;
  const size_t hdr = TCP_HDR + opt;
  eth_header(f, dst_mac, ETH_P_IP);
  ip_header(f + ETH_HDR, IPPROTO_TCP, dst_ip, hdr + len);
  uint8_t* t = f + ETH_HDR + IP_HDR;
  wr16(t, src_port);
  wr16(t + 2, dst_port);
  wr32(t + 4, seq);
  wr32(t + 8, (flags & TCP_ACK) != 0 ? ack : 0);
  t[12] = static_cast<uint8_t>((hdr / 4) << 4);
  t[13] = flags;
  wr16(t + 14, win);
  wr16(t + 16, 0);
  wr16(t + 18, 0);
  if (opt != 0) { t[20] = 2; t[21] = 4; wr16(t + 22, init::NET_TCP_MSS); }
  if (len > 0 && data != nullptr) copy_bytes(t + hdr, data, len);

  if (is_tso) {
    wr16(t + 16, pseudo_sum_raw(s_ip, dst_ip, IPPROTO_TCP, 0));
    *out_pkt_flags = init::NIC_PKT_TSO4;
  } else if ((s_features & init::NIC_FEAT_CSUM) != 0) {
    wr16(t + 16, pseudo_sum_raw(s_ip, dst_ip, IPPROTO_TCP,
                                static_cast<uint32_t>(hdr + len)));
    *out_pkt_flags = init::NIC_PKT_CSUM_TCP;
  } else {
    wr16(t + 16, tcp_checksum(s_ip, dst_ip, t, hdr + len));
    *out_pkt_flags = 0;
  }
  return ETH_HDR + IP_HDR + hdr + len;
}

uint16_t tcp_rx_window(const Socket* s) {
  const uint32_t free_bytes = init::NET_TCP_RX_RING - s->rx_count;
  return free_bytes > 65535 ? 65535 : static_cast<uint16_t>(free_bytes);
}

int64_t tcp_emit_ctrl(Socket* s, uint8_t flags, uint32_t seq) {
  alignas(16) uint8_t f[ETH_HDR + IP_HDR + TCP_HDR + 4];
  uint32_t pflags = 0;
  const size_t flen = build_tcp_frame(f, s->remote_mac, s->remote_ip, s->local_port,
                                      s->remote_port, seq, s->rcv_nxt, flags,
                                      tcp_rx_window(s), nullptr, 0, false, &pflags);
  const int64_t st = transmit_one(tx_queue_for(s->local_port), f, flen, pflags);
  if (st == init::NET_OK) __atomic_fetch_add(&s_segs_out, uint64_t{1}, __ATOMIC_RELAXED);
  return st;
}

void tcp_send_fin_async(Socket* s) {
  tcp_emit_ctrl(s, TCP_FIN | TCP_ACK, s->snd_nxt);
}

void copy_from_tx_ring(const Socket* s, uint32_t offset, uint8_t* dst, size_t len) {
  const uint32_t mask = init::NET_TCP_TX_RING - 1;
  const uint32_t start = (s->tx_head + offset) & mask;
  const size_t first = init::NET_TCP_TX_RING - start;
  if (len <= first) {
    copy_bytes(dst, s->buf.tcp->tx_ring + start, len);
  } else {
    copy_bytes(dst, s->buf.tcp->tx_ring + start, first);
    copy_bytes(dst + first, s->buf.tcp->tx_ring, len - first);
  }
}

// Emits a single segment from tx_ring starting at `offset` from snd_una.
int64_t tcp_emit_from_ring(Socket* s, uint32_t offset, size_t len) {
  alignas(16) uint8_t f[init::NIC_FRAME_MAX];
  uint32_t pflags = 0;
  const size_t flen = build_tcp_frame(f, s->remote_mac, s->remote_ip, s->local_port,
                                      s->remote_port, s->snd_una + offset, s->rcv_nxt,
                                      TCP_ACK | TCP_PSH, tcp_rx_window(s), nullptr,
                                      len, false, &pflags);
  copy_from_tx_ring(s, offset, f + ETH_HDR + IP_HDR + TCP_HDR, len);
  if (pflags == 0) {
    uint8_t* t = f + ETH_HDR + IP_HDR;
    wr16(t + 16, 0);
    wr16(t + 16, tcp_checksum(s_ip, s->remote_ip, t, TCP_HDR + len));
  }
  const int64_t st = transmit_one(tx_queue_for(s->local_port), f, flen, pflags);
  if (st == init::NET_OK) __atomic_fetch_add(&s_segs_out, uint64_t{1}, __ATOMIC_RELAXED);
  return st;
}

// Emits a 4-MSS TSO burst from tx_ring starting at `offset` from snd_una.
__attribute__((noinline)) int64_t tcp_emit_tso_from_ring(Socket* s, uint32_t offset) {
  constexpr size_t PAYLOAD = init::NIC_TSO_SEGMENTS * init::NET_TCP_MSS;
  TxScratchScope ts;
  if (ts.p == nullptr) return init::NET_BUSY;
  uint32_t pflags = 0;
  const size_t flen = build_tcp_frame(ts.p->buf, s->remote_mac, s->remote_ip, s->local_port,
                                      s->remote_port, s->snd_una + offset, s->rcv_nxt,
                                      TCP_ACK | TCP_PSH, tcp_rx_window(s), nullptr,
                                      PAYLOAD, true, &pflags);
  copy_from_tx_ring(s, offset, ts.p->buf + ETH_HDR + IP_HDR + TCP_HDR, PAYLOAD);
  const int64_t st = transmit_one(tx_queue_for(s->local_port), ts.p->buf, flen, pflags);
  if (st == init::NET_OK) {
    __atomic_fetch_add(&s_segs_out, uint64_t{init::NIC_TSO_SEGMENTS}, __ATOMIC_RELAXED);
  }
  return st;
}

// Sends all unsent TCP data permitted by cwnd, snd_wnd and quota.
// Must be called with s->lock held.
__attribute__((noinline)) int64_t tcp_flush(Socket* s) {
  if (s->state != TCP_ESTABLISHED && s->state != TCP_CLOSE_WAIT) return init::NET_OK;
  const uint32_t win = s->cwnd < s->snd_wnd ? s->cwnd : s->snd_wnd;
  const uint64_t now = now_us();

  constexpr uint32_t TSO_BYTES = init::NIC_TSO_SEGMENTS * init::NET_TCP_MSS;
  constexpr uint64_t TSO_COST = init::NIC_TSO_SEGMENTS * (init::NET_TCP_MSS + init::NET_TCP_OVERHEAD);
  while ((s_features & init::NIC_FEAT_TSO4) != 0) {
    const uint32_t in_flight = s->snd_nxt - s->snd_una;
    const uint32_t unsent = s->tx_len - in_flight;
    if (unsent < TSO_BYTES || in_flight + TSO_BYTES > win) break;
    if (!try_charge_tx(s->payer, TSO_COST)) return init::NET_QUOTA;
    const uint32_t prev_in_flight = in_flight;
    s->snd_nxt += TSO_BYTES;
    if (prev_in_flight == 0) {
      s->rto_deadline_us = now + s->rto_us;
      s->retries = 0;
    }
    if (!s->rtt_active) {
      s->rtt_active = 1;
      s->rtt_seq = s->snd_nxt;
      s->rtt_start_us = now;
    }
    if (tcp_emit_tso_from_ring(s, prev_in_flight) != init::NET_OK) break;
  }

  TxScratchScope ts;
  if (ts.p == nullptr) {
    // Fallback: send one segment at a time without a batch buffer.
    const uint32_t in_flight = s->snd_nxt - s->snd_una;
    const uint32_t unsent = s->tx_len - in_flight;
    if (unsent == 0 || in_flight >= win) return init::NET_OK;
    uint32_t chunk = unsent;
    if (chunk > win - in_flight) chunk = win - in_flight;
    if (chunk > init::NET_TCP_MSS) chunk = init::NET_TCP_MSS;
    if (!try_charge_tx(s->payer, chunk + init::NET_TCP_OVERHEAD)) return init::NET_QUOTA;
    if (in_flight == 0) { s->rto_deadline_us = now + s->rto_us; s->retries = 0; }
    s->snd_nxt += chunk;
    return tcp_emit_from_ring(s, in_flight, chunk);
  }

  uint32_t batch = 0;
  size_t off = 0;
  while (batch < TX_BATCH_MAX) {
    const uint32_t in_flight = s->snd_nxt - s->snd_una;
    const uint32_t unsent = s->tx_len - in_flight;
    if (unsent == 0 || in_flight >= win) break;
    uint32_t chunk = unsent;
    if (chunk > win - in_flight) chunk = win - in_flight;
    if (chunk > init::NET_TCP_MSS) chunk = init::NET_TCP_MSS;
    const uint64_t cost = chunk + init::NET_TCP_OVERHEAD;
    if (!try_charge_tx(s->payer, cost)) {
      if (batch > 0) break;
      return init::NET_QUOTA;
    }

    uint32_t pflags = 0;
    uint8_t* dst = ts.p->buf + off;
    const size_t flen = build_tcp_frame(dst, s->remote_mac, s->remote_ip, s->local_port,
                                        s->remote_port, s->snd_nxt, s->rcv_nxt,
                                        TCP_ACK | TCP_PSH, tcp_rx_window(s), nullptr,
                                        chunk, false, &pflags);
    copy_from_tx_ring(s, in_flight, dst + ETH_HDR + IP_HDR + TCP_HDR, chunk);
    if (pflags == 0) {
      uint8_t* t = dst + ETH_HDR + IP_HDR;
      wr16(t + 16, 0);
      wr16(t + 16, tcp_checksum(s_ip, s->remote_ip, t, TCP_HDR + chunk));
    }
    ts.p->descs[batch] = {static_cast<uint32_t>(off), static_cast<uint32_t>(flen), pflags, 0};
    off = (off + flen + 15) & ~size_t{15};
    batch += 1;

    if (in_flight == 0) {
      s->rto_deadline_us = now + s->rto_us;
      s->retries = 0;
    }
    s->snd_nxt += chunk;
    if (!s->rtt_active) {
      s->rtt_active = 1;
      s->rtt_seq = s->snd_nxt;
      s->rtt_start_us = now;
    }
  }
  if (batch > 0) {
    const int64_t sent = nic_send_batch(tx_queue_for(s->local_port), ts.p->descs,
                                        ts.p->buf, off, batch);
    if (sent > 0) {
      __atomic_fetch_add(&s_segs_out, static_cast<uint64_t>(sent), __ATOMIC_RELAXED);
    }
  }
  return init::NET_OK;
}

void update_rtt(Socket* s, uint64_t sample_us) {
  if (s->srtt_us == 0) {
    s->srtt_us = sample_us;
    s->rttvar_us = sample_us / 2;
  } else {
    const uint64_t diff = sample_us > s->srtt_us ? sample_us - s->srtt_us
                                                 : s->srtt_us - sample_us;
    s->rttvar_us = (3 * s->rttvar_us + diff) / 4;
    s->srtt_us = (7 * s->srtt_us + sample_us) / 8;
  }
  const uint64_t k = 4 * s->rttvar_us > TCP_CLOCK_GRAN_US ? 4 * s->rttvar_us
                                                          : TCP_CLOCK_GRAN_US;
  uint64_t rto = s->srtt_us + k;
  if (rto < TCP_MIN_RTO_US) rto = TCP_MIN_RTO_US;
  if (rto > TCP_MAX_RTO_US) rto = TCP_MAX_RTO_US;
  s->rto_us = rto;
}

void tcp_timers() {
  const uint64_t now = now_us();
  size_t skip = 0;
  for (size_t batch = 0; batch < 16; ++batch) {
    size_t count = 0;
    bool more = false;
    {
      LockScope locked;
      if (!locked.taken) return;
      size_t seen = 0;
      for (Socket* s = s_sockets; s != nullptr; s = s->next_sock) {
        if (s->proto != init::NET_PROTO_TCP || s->closed != 0) continue;
        if (seen++ < skip) continue;
        if (count == 256) {
          more = true;
          break;
        }
        s->refcount += 1;
        s_timer_list[count++] = s;
      }
    }
    skip += count;
    for (size_t i = 0; i < count; ++i) {
      Socket* s = s_timer_list[i];
      {
        SockLockScope sl(&s->lock);
        if (sl.taken && s->closed == 0) {
          if (s->state == TCP_LISTEN) {
            for (PendingConn& pc : s->buf.listen->backlog) {
              if (pc.state != 1 || now - pc.sent_at < TCP_INIT_RTO_US) continue;
              if (pc.retries >= TCP_MAX_RETRIES) {
                pc.state = 0;
                if (s->backlog_count > 0) s->backlog_count -= 1;
                continue;
              }
              pc.retries += 1;
              pc.sent_at = now;
              alignas(16) uint8_t f[ETH_HDR + IP_HDR + TCP_HDR + 4];
              uint32_t pflags = 0;
              const size_t flen = build_tcp_frame(
                  f, pc.remote_mac, pc.remote_ip, s->local_port, pc.remote_port,
                  pc.snd_una, pc.rcv_nxt, TCP_SYN | TCP_ACK,
                  static_cast<uint16_t>(PENDING_EARLY_MAX), nullptr, 0, false, &pflags);
              transmit_one(tx_queue_for(s->local_port), f, flen, pflags);
            }
          } else if (s->syn_unacked != 0 && now >= s->rto_deadline_us) {
            if (s->retries >= TCP_MAX_RETRIES) {
              s->state = TCP_RESET;
              s->syn_unacked = 0;
              wake(s->tx_waiter_tid);
              wake(s->rx_waiter_tid);
            } else {
              s->retries += 1;
              s->rto_us = s->rto_us * 2 < TCP_MAX_RTO_US ? s->rto_us * 2 : TCP_MAX_RTO_US;
              s->rto_deadline_us = now + s->rto_us;
              tcp_emit_ctrl(s, TCP_SYN, s->snd_una);
            }
          } else if ((s->state == TCP_ESTABLISHED || s->state == TCP_CLOSE_WAIT) &&
                     s->snd_nxt != s->snd_una && now >= s->rto_deadline_us) {
            if (s->retries >= TCP_MAX_RETRIES) {
              s->state = TCP_RESET;
              wake(s->tx_waiter_tid);
              wake(s->rx_waiter_tid);
            } else {
              s->retries += 1;
              const uint32_t in_flight = s->snd_nxt - s->snd_una;
              s->ssthresh = in_flight / 2;
              if (s->ssthresh < 2 * init::NET_TCP_MSS) s->ssthresh = 2 * init::NET_TCP_MSS;
              s->cwnd = init::NET_TCP_MSS;
              s->rtt_active = 0;
              s->rto_us = s->rto_us * 2 < TCP_MAX_RTO_US ? s->rto_us * 2 : TCP_MAX_RTO_US;
              s->rto_deadline_us = now + s->rto_us;
              const uint32_t len = in_flight > init::NET_TCP_MSS ? init::NET_TCP_MSS : in_flight;
              tcp_emit_from_ring(s, 0, len);
            }
          }
        }
      }
      release_socket_ref(s);
    }
    if (!more) break;
  }
}

// --- Frames in --------------------------------------------------------------

void handle_arp(const uint8_t* a, size_t n) {
  if (n < ARP_BYTES || rd16(a) != 1 || rd16(a + 2) != ETH_P_IP || a[4] != 6 || a[5] != 4) return;
  const uint16_t op = rd16(a + 6);
  const uint32_t sender_ip = rd32(a + 14);
  const uint32_t target_ip = rd32(a + 24);
  if (sender_ip != 0) {
    arp_learn(sender_ip, a + 8);
    const uint64_t w = __atomic_exchange_n(&s_arp_waiter, uint64_t{0}, __ATOMIC_ACQ_REL);
    wake(w);
  }
  if (op == ARP_REQUEST && target_ip == s_ip) send_arp(ARP_REPLY, a + 8, sender_ip);
}

void echo_reply(const uint8_t* f, const uint8_t* ip, size_t ihl, size_t ip_len) {
  const uint64_t second = now_us() / 1'000'000;
  {
    LockScope locked;
    if (!locked.taken) return;
    if (second != s_echo_second) { s_echo_second = second; s_echo_in_second = 0; }
    if (s_echo_in_second >= init::NET_ECHO_PER_SECOND) return;
    s_echo_in_second += 1;
  }
  const size_t icmp_len = ip_len - ihl;
  if (icmp_len < ICMP_HDR || ETH_HDR + IP_HDR + icmp_len > init::NIC_FRAME_MAX) return;
  alignas(16) uint8_t o[init::NIC_FRAME_MAX];
  eth_header(o, f + 6, ETH_P_IP);
  ip_header(o + ETH_HDR, IPPROTO_ICMP, rd32(ip + 12), icmp_len);
  uint8_t* m = o + ETH_HDR + IP_HDR;
  copy_bytes(m, ip + ihl, icmp_len);
  m[0] = ICMP_ECHO_REPLY; m[1] = 0; wr16(m + 2, 0);
  wr16(m + 2, checksum(m, icmp_len));
  if (transmit_one(0, o, ETH_HDR + IP_HDR + icmp_len, 0) == init::NET_OK) {
    __atomic_fetch_add(&s_echo_replies, uint64_t{1}, __ATOMIC_RELAXED);
  }
}

void deliver_udp(uint32_t src_ip, const uint8_t* u, size_t n, uint32_t pkt_flags) {
  if (n < UDP_HDR) return;
  const uint16_t src_port = rd16(u);
  const uint16_t dst_port = rd16(u + 2);
  const size_t udp_len = rd16(u + 4);
  if (udp_len < UDP_HDR || udp_len > n) return;
  if (rd16(u + 6) != 0 && (pkt_flags & init::NIC_PKT_CSUM_OK) == 0 &&
      udp_checksum(src_ip, s_ip, u, udp_len) != 0) {
    return;
  }
  const size_t len = udp_len - UDP_HDR;
  if (len > init::NET_DATAGRAM_MAX) return;

  Socket* s = nullptr;
  init::NetReach reach{};
  uint32_t rights = 0;
  {
    LockScope locked;
    if (!locked.taken) return;
    s = socket_on_port(dst_port);
    if (s == nullptr || s->proto != init::NET_PROTO_UDP || s->closed != 0) {
      __atomic_fetch_add(&s_drop_noport, uint64_t{1}, __ATOMIC_RELAXED);
      return;
    }
    rights = s->primary.rights;
    init::reach_set(&reach, s->primary.reach);
    s->refcount += 1;
  }

  if ((rights & init::NET_RIGHT_RECV) == 0 ||
      !init::reach_allows(reach, src_ip, src_port, init::NET_PROTO_UDP)) {
    __atomic_fetch_add(&s_drop_reach, uint64_t{1}, __ATOMIC_RELAXED);
    release_socket_ref(s);
    return;
  }

  {
    SockLockScope sl(&s->lock);
    if (sl.taken && s->closed == 0) {
      if (s->rx_count >= init::NET_SOCKET_RX_SLOTS) {
        __atomic_fetch_add(&s_drop_full, uint64_t{1}, __ATOMIC_RELAXED);
      } else if (!try_charge_rx(s->payer, len + init::NET_UDP_OVERHEAD)) {
        __atomic_fetch_add(&s_drop_quota, uint64_t{1}, __ATOMIC_RELAXED);
      } else {
        Datagram& d = s->buf.udp->dgram[(s->rx_head + s->rx_count) & (init::NET_SOCKET_RX_SLOTS - 1)];
        d.src_ip = src_ip;
        d.src_port = src_port;
        d.len = static_cast<uint16_t>(len);
        copy_bytes(d.data, u + UDP_HDR, len);
        s->rx_count += 1;
        __atomic_fetch_add(&s_dgrams_in, uint64_t{1}, __ATOMIC_RELAXED);
        wake(s->rx_waiter_tid);
      }
    }
  }
  release_socket_ref(s);
}

void write_to_rx_ring(Socket* s, uint32_t delta, const uint8_t* payload, size_t len) {
  const uint32_t mask = init::NET_TCP_RX_RING - 1;
  const uint32_t start = (s->rx_head + s->rx_count + delta) & mask;
  const size_t first = init::NET_TCP_RX_RING - start;
  if (len <= first) {
    copy_bytes(s->buf.tcp->rx_ring + start, payload, len);
  } else {
    copy_bytes(s->buf.tcp->rx_ring + start, payload, first);
    copy_bytes(s->buf.tcp->rx_ring, payload + first, len - first);
  }
}

void merge_ooo(Socket* s) {
  bool progress = true;
  while (progress) {
    progress = false;
    for (uint32_t i = 0; i < s->ooo_count;) {
      const uint32_t end = s->ooo[i].seq + s->ooo[i].len;
      if (seq_ge(s->rcv_nxt, s->ooo[i].seq)) {
        if (seq_gt(end, s->rcv_nxt)) {
          const uint32_t adv = end - s->rcv_nxt;
          s->rx_count += adv;
          s->rcv_nxt = end;
        }
        s->ooo[i] = s->ooo[s->ooo_count - 1];
        s->ooo_count -= 1;
        progress = true;
      } else {
        ++i;
      }
    }
  }
}

void handle_tcp_listener(Socket* s, const init::NetReach& reach, uint32_t src_ip,
                         const uint8_t* src_mac, uint16_t src_port, uint32_t seq,
                         uint32_t ack, uint8_t flags, uint16_t peer_win,
                         const uint8_t* payload, size_t plen) {
  if ((flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN) {
    if (!init::reach_allows(reach, src_ip, src_port, init::NET_PROTO_TCP)) {
      __atomic_fetch_add(&s_drop_reach, uint64_t{1}, __ATOMIC_RELAXED);
      return;
    }
    PendingConn* slot = nullptr;
    for (PendingConn& pc : s->buf.listen->backlog) {
      if (pc.state != 0 && pc.remote_ip == src_ip && pc.remote_port == src_port) {
        if (pc.state == 1) {
          alignas(16) uint8_t f[ETH_HDR + IP_HDR + TCP_HDR + 4];
          uint32_t pflags = 0;
          const size_t flen = build_tcp_frame(
              f, pc.remote_mac, pc.remote_ip, s->local_port, pc.remote_port,
              pc.snd_una, pc.rcv_nxt, TCP_SYN | TCP_ACK,
              static_cast<uint16_t>(PENDING_EARLY_MAX), nullptr, 0, false, &pflags);
          transmit_one(tx_queue_for(s->local_port), f, flen, pflags);
        }
        return;
      }
      if (pc.state == 0 && slot == nullptr) slot = &pc;
    }
    if (slot == nullptr) {
      __atomic_fetch_add(&s_drop_full, uint64_t{1}, __ATOMIC_RELAXED);
      return;
    }
    if (!try_charge_tx(s->payer, init::NET_TCP_SYN_COST)) {
      __atomic_fetch_add(&s_drop_quota, uint64_t{1}, __ATOMIC_RELAXED);
      return;
    }
    __atomic_fetch_add(&s_segs_in, uint64_t{1}, __ATOMIC_RELAXED);
    const uint32_t isn = tcp_isn(src_ip, s->local_port, src_port);
    slot->remote_ip = src_ip;
    slot->remote_port = src_port;
    slot->snd_wnd = peer_win;
    copy_mac(slot->remote_mac, src_mac);
    slot->rcv_nxt = seq + 1;
    slot->snd_una = isn;
    slot->snd_nxt = isn + 1;
    slot->sent_at = now_us();
    slot->retries = 0;
    slot->early_len = 0;
    slot->eof = 0;
    slot->state = 1;
    s->backlog_count += 1;

    alignas(16) uint8_t f[ETH_HDR + IP_HDR + TCP_HDR + 4];
    uint32_t pflags = 0;
    const size_t flen = build_tcp_frame(
        f, slot->remote_mac, slot->remote_ip, s->local_port, slot->remote_port,
        isn, slot->rcv_nxt, TCP_SYN | TCP_ACK,
        static_cast<uint16_t>(PENDING_EARLY_MAX), nullptr, 0, false, &pflags);
    if (transmit_one(tx_queue_for(s->local_port), f, flen, pflags) == init::NET_OK) {
      __atomic_fetch_add(&s_segs_out, uint64_t{1}, __ATOMIC_RELAXED);
    }
    return;
  }

  for (PendingConn& pc : s->buf.listen->backlog) {
    if (pc.state == 0 || pc.remote_ip != src_ip || pc.remote_port != src_port) continue;
    __atomic_fetch_add(&s_segs_in, uint64_t{1}, __ATOMIC_RELAXED);
    if ((flags & TCP_RST) != 0) {
      const uint32_t w = PENDING_EARLY_MAX - pc.early_len;
      const bool rst_ok = (pc.state == 1)
                              ? (seq == pc.rcv_nxt)
                              : (w == 0 ? seq == pc.rcv_nxt
                                        : (seq_ge(seq, pc.rcv_nxt) &&
                                           seq_lt(seq, pc.rcv_nxt + w)));
      if (rst_ok) {
        pc.state = 0;
        if (s->backlog_count > 0) s->backlog_count -= 1;
      }
      return;
    }
    if (pc.state == 1) {
      if ((flags & TCP_ACK) == 0 || ack != pc.snd_nxt) return;
      pc.snd_una = ack;
      pc.snd_wnd = peer_win;
      pc.state = 2;
      wake(s->rx_waiter_tid);
    }
    if (pc.state == 2 && (plen > 0 || (flags & TCP_FIN) != 0) && seq == pc.rcv_nxt) {
      bool payload_ok = (plen == 0);
      if (plen > 0 && pc.early_len + plen <= PENDING_EARLY_MAX &&
          try_charge_rx(s->payer, plen + init::NET_TCP_OVERHEAD)) {
        copy_bytes(pc.early + pc.early_len, payload, plen);
        pc.early_len = static_cast<uint16_t>(pc.early_len + plen);
        pc.rcv_nxt += static_cast<uint32_t>(plen);
        payload_ok = true;
      }
      if (payload_ok && (flags & TCP_FIN) != 0) {
        pc.rcv_nxt += 1;
        pc.eof = 1;
      }
      alignas(16) uint8_t f[ETH_HDR + IP_HDR + TCP_HDR];
      uint32_t pflags = 0;
      const size_t flen = build_tcp_frame(
          f, pc.remote_mac, pc.remote_ip, s->local_port, pc.remote_port,
          pc.snd_nxt, pc.rcv_nxt, TCP_ACK,
          static_cast<uint16_t>(PENDING_EARLY_MAX - pc.early_len), nullptr, 0, false, &pflags);
      transmit_one(tx_queue_for(s->local_port), f, flen, pflags);
    }
    return;
  }
}

void deliver_tcp(uint32_t src_ip, const uint8_t* src_mac, const uint8_t* t,
                 size_t n, uint32_t pkt_flags) {
  if (n < TCP_HDR) return;
  if ((pkt_flags & init::NIC_PKT_CSUM_OK) == 0 &&
      tcp_checksum(src_ip, s_ip, t, n) != 0) {
    return;
  }
  const uint16_t src_port = rd16(t);
  const uint16_t dst_port = rd16(t + 2);
  const uint32_t seq = rd32(t + 4);
  const uint32_t ack = rd32(t + 8);
  const size_t doff = static_cast<size_t>(t[12] >> 4) * 4;
  const uint8_t flags = t[13];
  const uint16_t peer_win = rd16(t + 14);
  if (doff < TCP_HDR || doff > n) return;
  const uint8_t* payload = t + doff;
  const size_t plen = n - doff;

  Socket* s = nullptr;
  init::NetReach reach{};
  uint32_t rights = 0;
  {
    LockScope locked;
    if (!locked.taken) return;
    s = tcp_socket_for(dst_port, src_ip, src_port);
    if (s == nullptr || s->closed != 0) {
      __atomic_fetch_add(&s_drop_noport, uint64_t{1}, __ATOMIC_RELAXED);
      return;
    }
    rights = s->primary.rights;
    init::reach_set(&reach, s->primary.reach);
    s->refcount += 1;
  }

  struct SockRefGuard {
    Socket* sock;
    ~SockRefGuard() { release_socket_ref(sock); }
  } ref_guard{s};

  {
    SockLockScope sl(&s->lock);
    if (!sl.taken || s->closed != 0) return;
    if (s->state == TCP_LISTEN) {
      handle_tcp_listener(s, reach, src_ip, src_mac, src_port, seq, ack, flags,
                          peer_win, payload, plen);
      return;
    }

    __atomic_fetch_add(&s_segs_in, uint64_t{1}, __ATOMIC_RELAXED);
    if ((flags & TCP_RST) != 0) {
      bool rst_ok = false;
      if (s->state == TCP_SYN_SENT) {
        rst_ok = (flags & TCP_ACK) != 0 && ack == s->snd_nxt;
      } else if (s->state == TCP_ESTABLISHED || s->state == TCP_CLOSE_WAIT) {
        const uint32_t w = init::NET_TCP_RX_RING - s->rx_count;
        rst_ok = (w == 0) ? (seq == s->rcv_nxt)
                          : (seq_ge(seq, s->rcv_nxt) && seq_lt(seq, s->rcv_nxt + w));
      }
      if (rst_ok) {
        s->state = TCP_RESET;
        s->syn_unacked = 0;
        wake(s->tx_waiter_tid);
        wake(s->rx_waiter_tid);
      }
      return;
    }

    if (s->state == TCP_SYN_SENT) {
      if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && ack == s->snd_nxt) {
        s->rcv_nxt = seq + 1;
        s->snd_una = ack;
        s->snd_wnd = peer_win;
        s->syn_unacked = 0;
        s->state = TCP_ESTABLISHED;
        if (s->rtt_active) {
          update_rtt(s, now_us() - s->rtt_start_us);
          s->rtt_active = 0;
        }
        tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
        wake(s->tx_waiter_tid);
      }
      return;
    }

    if (s->state != TCP_ESTABLISHED && s->state != TCP_CLOSE_WAIT) return;

    if ((flags & TCP_ACK) != 0) {
      const uint32_t w = init::NET_TCP_RX_RING - s->rx_count;
      const bool seq_in_win = seq_ge(seq, s->rcv_nxt) && seq_ge(s->rcv_nxt + w, seq);
      if (seq_gt(ack, s->snd_una) && seq_ge(s->snd_nxt, ack)) {
        s->snd_wnd = peer_win;
        const uint32_t acked = ack - s->snd_una;
        s->snd_una = ack;
        s->tx_head = (s->tx_head + acked) & (init::NET_TCP_TX_RING - 1);
        s->tx_len = s->tx_len >= acked ? s->tx_len - acked : 0;
        s->dup_acks = 0;
        s->retries = 0;
        if (s->rtt_active && seq_ge(ack, s->rtt_seq)) {
          update_rtt(s, now_us() - s->rtt_start_us);
          s->rtt_active = 0;
        }
        // Reno congestion window growth.
        if (s->cwnd < s->ssthresh) {
          const uint32_t inc = acked < init::NET_TCP_MSS ? acked : init::NET_TCP_MSS;
          s->cwnd += inc;
        } else {
          uint32_t inc = static_cast<uint32_t>((uint64_t{init::NET_TCP_MSS} * acked) / s->cwnd);
          if (inc == 0) inc = 1;
          s->cwnd += inc;
        }
        if (s->cwnd > init::NET_TCP_TX_RING) s->cwnd = init::NET_TCP_TX_RING;
        if (s->snd_una != s->snd_nxt) s->rto_deadline_us = now_us() + s->rto_us;
        tcp_flush(s);
        wake(s->tx_waiter_tid);
      } else if (ack == s->snd_una && seq_in_win) {
        const uint16_t old_win = s->snd_wnd;
        s->snd_wnd = peer_win;
        if (peer_win == old_win && s->snd_nxt != s->snd_una && plen == 0) {
          s->dup_acks += 1;
          if (s->dup_acks == 3) {
            const uint32_t in_flight = s->snd_nxt - s->snd_una;
            s->ssthresh = in_flight / 2;
            if (s->ssthresh < 2 * init::NET_TCP_MSS) s->ssthresh = 2 * init::NET_TCP_MSS;
            s->cwnd = s->ssthresh;
            s->rtt_active = 0;
            const uint32_t len = in_flight > init::NET_TCP_MSS ? init::NET_TCP_MSS : in_flight;
            tcp_emit_from_ring(s, 0, len);
          }
        } else if (s->tx_len > s->snd_nxt - s->snd_una && peer_win > 0) {
          tcp_flush(s);
        }
      }
    }

    if (plen == 0 && (flags & TCP_FIN) == 0) return;

    const uint32_t rx_free = init::NET_TCP_RX_RING - s->rx_count;
    if (seq == s->rcv_nxt) {
      if (plen > rx_free) {
        __atomic_fetch_add(&s_drop_full, uint64_t{1}, __ATOMIC_RELAXED);
        tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
        return;
      }
      if (plen > 0) {
        if ((rights & init::NET_RIGHT_RECV) == 0) {
          __atomic_fetch_add(&s_drop_reach, uint64_t{1}, __ATOMIC_RELAXED);
          return;
        }
        if (!try_charge_rx(s->payer, plen + init::NET_TCP_OVERHEAD)) {
          __atomic_fetch_add(&s_drop_quota, uint64_t{1}, __ATOMIC_RELAXED);
          return;
        }
        write_to_rx_ring(s, 0, payload, plen);
        s->rx_count += static_cast<uint32_t>(plen);
        s->rcv_nxt += static_cast<uint32_t>(plen);
        merge_ooo(s);
      }
      if ((flags & TCP_FIN) != 0) {
        s->rcv_nxt += 1;
        s->eof = 1;
        s->state = TCP_CLOSE_WAIT;
      }
      tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
      wake(s->rx_waiter_tid);
    } else if (plen > 0 && seq_gt(seq, s->rcv_nxt)) {
      // Out-of-order segment: store directly into the RX ring at its sequence offset.
      const uint32_t delta = seq - s->rcv_nxt;
      if (delta + plen <= rx_free && s->ooo_count < TCP_OOO_MAX &&
          (rights & init::NET_RIGHT_RECV) != 0) {
        bool overlap = false;
        for (uint32_t i = 0; i < s->ooo_count; ++i) {
          const uint32_t a0 = s->ooo[i].seq, a1 = a0 + s->ooo[i].len;
          const uint32_t b0 = seq, b1 = seq + static_cast<uint32_t>(plen);
          if (seq_lt(a0, b1) && seq_lt(b0, a1)) { overlap = true; break; }
        }
        if (!overlap && try_charge_rx(s->payer, plen + init::NET_TCP_OVERHEAD)) {
          write_to_rx_ring(s, delta, payload, plen);
          s->ooo[s->ooo_count++] = {seq, static_cast<uint32_t>(plen)};
        }
      }
      tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
    } else {
      tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
    }
  }
}

void handle_frame(const uint8_t* f, size_t n, uint32_t pkt_flags) {
  if (n < ETH_HDR || (!mac_is(f, s_mac) && !mac_is(f, BROADCAST_MAC))) return;
  const uint16_t type = rd16(f + 12);
  if (type == ETH_P_ARP) { handle_arp(f + ETH_HDR, n - ETH_HDR); return; }
  if (type != ETH_P_IP) return;
  const uint8_t* ip = f + ETH_HDR;
  const size_t ip_avail = n - ETH_HDR;
  if (ip_avail < IP_HDR || (ip[0] >> 4) != 4) return;
  const size_t ihl = static_cast<size_t>(ip[0] & 0xf) * 4;
  const size_t ip_len = rd16(ip + 2);
  if (ihl < IP_HDR || ip_len < ihl || ip_len > ip_avail ||
      checksum(ip, ihl) != 0 || (rd16(ip + 6) & 0x3fff) != 0 ||
      rd32(ip + 16) != s_ip) {
    return;
  }
  const uint32_t src_ip = rd32(ip + 12);
  if (((src_ip ^ s_ip) & s_mask) == 0) arp_learn(src_ip, f + 6);
  if (ip[9] == IPPROTO_ICMP && ip_len > ihl && ip[ihl] == ICMP_ECHO_REQUEST) {
    echo_reply(f, ip, ihl, ip_len);
  } else if (ip[9] == IPPROTO_UDP) {
    deliver_udp(src_ip, ip + ihl, ip_len - ihl, pkt_flags);
  } else if (ip[9] == IPPROTO_TCP) {
    deliver_tcp(src_ip, f + 6, ip + ihl, ip_len - ihl, pkt_flags);
  }
}

uint64_t wait_slice(uint64_t timeout_us, uint64_t start) {
  if (timeout_us == init::NET_WAIT_FOREVER) return WAIT_SLICE_US;
  const uint64_t elapsed = now_us() - start;
  if (elapsed >= timeout_us) return 0;
  const uint64_t left = timeout_us - elapsed;
  return left < WAIT_SLICE_US ? left : WAIT_SLICE_US;
}

// Acquires a ref to the socket behind `sock_cap` and copies handle reach/rights.
int64_t acquire_socket(Capability sock_cap, uint32_t needed_rights,
                       Socket** out_sock, init::NetReach* out_reach,
                       uint32_t* out_rights, Handle** out_handle = nullptr) {
  LockScope locked;
  if (!locked.taken) return init::NET_BUSY;
  Handle* sh = nullptr;
  const int64_t st = open_handle(sock_cap, init::NET_KIND_SOCKET, needed_rights, &sh);
  if (st != init::NET_OK) return st;
  if (sh->socket->closed != 0) return init::NET_INVALID;
  sh->socket->refcount += 1;
  if (out_handle != nullptr) {
    sh->refs += 1;
    *out_handle = sh;
  }
  *out_sock = sh->socket;
  if (out_reach != nullptr) init::reach_set(out_reach, sh->reach);
  if (out_rights != nullptr) *out_rights = sh->rights;
  return init::NET_OK;
}

inline bool handle_alive(const Socket* s, const Handle* h) {
  return __atomic_load_n(&s->closed, __ATOMIC_ACQUIRE) == 0 &&
         __atomic_load_n(&h->is_open, __ATOMIC_ACQUIRE) != 0;
}

}  // namespace

SIGNETOS_FAULT_HANDLER compartment_error_handler(
    ::signetos::fault::ErrorState* state) {
  const Capability* t = rw_table();
  const uint64_t me = self_tid();
  bool released = false;
  for (size_t i = 0; i < TX_POOL_SLOTS; ++i) {
    uint64_t expected = me != 0 ? me : 1;
    if (__atomic_compare_exchange_n(&s_tx_pool[i].owner_tid, &expected, uint64_t{0},
                                    false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      released = true;
    }
  }
  for (size_t i = 0; i < HELD_MAX; ++i) {
    if (__atomic_load_n(&s_held[i].tid, __ATOMIC_ACQUIRE) != me) continue;
    if (s_held[i].quota_lock != nullptr) {
      unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, s_held[i].quota_lock);
      s_held[i].quota_lock = nullptr;
      released = true;
    }
    if (s_held[i].sock_lock != nullptr) {
      unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, s_held[i].sock_lock);
      s_held[i].sock_lock = nullptr;
      released = true;
    }
    Socket* sr = s_held[i].sock_ref;
    Handle* hr = s_held[i].handle_ref;
    const bool owns_ring = s_held[i].owns_ring_busy != 0;
    s_held[i].sock_ref = nullptr;
    s_held[i].handle_ref = nullptr;
    s_held[i].owns_ring_busy = 0;
    __atomic_store_n(&s_held[i].tid, uint64_t{0}, __ATOMIC_RELEASE);
    if ((__atomic_load_n(&s_lock, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS) == me) {
      unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_lock);
      released = true;
    }
    if (hr != nullptr) {
      LockScope locked;
      if (locked.taken) {
        if (owns_ring) hr->ring_busy = 0;
        if (hr->refs > 0) hr->refs -= 1;
        if (hr->refs == 0 && hr->is_open == 0 && hr->embedded == 0) destroy_handle_now(hr);
      }
    }
    if (sr != nullptr) release_socket_ref(sr);
  }
  if ((__atomic_load_n(&s_lock, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS) == me) {
    unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_lock);
    released = true;
  }
  const uint64_t action = report_fault_and_unwind(
      "net", *state, t[SLOT_SYS_COMP_INVOKE], t[SLOT_UART_SENTRY]);
  if (released) {
    print(t[SLOT_SYS_COMP_INVOKE], t[SLOT_UART_SENTRY],
          "[net]      released locks held by the faulting call\n");
  }
  return action;
}

// --- Handle & Quota entry points --------------------------------------------

extern "C" int64_t net_close_entry(Capability cap) {
  LockScope locked;
  if (!locked.taken) return init::NET_BUSY;
  Handle* h = nullptr;
  const int64_t st = open_handle(cap, 0, 0, &h);
  if (st != init::NET_OK) return st;
  if (h == &s_root_quota->primary || h == s_root_reach) return init::NET_PERMISSION;
  close_with_children(h);
  return init::NET_OK;
}

extern "C" Capability net_quota_entry(Capability parent_cap, Capability spec_cap,
                                      Capability mem_quota) {
  const auto* in = open_struct<const init::NetQuotaSpec>(spec_cap, perms::Load);
  if (in == nullptr || !mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  const uint64_t tx = in->tx_bytes;
  const uint64_t rx = in->rx_bytes;
  const uint32_t socks = in->sockets;
  const uint32_t req_rights = in->rights;

  LockScope locked;
  if (!locked.taken) return init::status_cap(init::NET_BUSY);
  Handle* ph = nullptr;
  const int64_t st = open_handle(parent_cap, init::NET_KIND_QUOTA,
                                 init::NET_RIGHT_DERIVE, &ph);
  if (st != init::NET_OK) return init::status_cap(st);
  QuotaNode* pq = ph->quota;

  {
    QuotaLockScope ql(pq);
    if (!ql.taken) return init::status_cap(init::NET_BUSY);
    if (tx > avail_tx_locked(pq) || rx > avail_rx_locked(pq) ||
        socks > avail_sockets_locked(pq)) {
      return init::status_cap(init::NET_QUOTA);
    }
    pq->tx_used += tx;
    pq->rx_used += rx;
    pq->sock_used += socks;
  }

  Capability page = vm_alloc_bytes(mem_quota, vm::PAGE_SIZE);
  if (!capability_is_valid(page)) {
    QuotaLockScope ql(pq);
    pq->tx_used -= tx;
    pq->rx_used -= rx;
    pq->sock_used -= socks;
    return init::status_cap(init::NET_NO_MEMORY);
  }

  auto* q = static_cast<QuotaNode*>(page);
  q->primary.self = page;
  q->primary.funding = mem_quota;
  q->primary.kind = init::NET_KIND_QUOTA;
  q->primary.rights = ph->rights & req_rights & init::NET_RIGHT_QUOTA_ALL;
  q->primary.is_open = 1;
  q->primary.embedded = 1;
  q->primary.quota = q;
  attach_handle(&q->primary, ph);

  q->parent = pq;
  q->tx_limit = tx;
  q->rx_limit = rx;
  q->sock_limit = socks;
  q->page = page;
  q->funding = mem_quota;
  pq->child_nodes += 1;
  return seal_handle(&q->primary);
}

extern "C" Capability net_derive_entry(Capability from_cap, Capability reach_cap,
                                       uint32_t rights, Capability mem_quota) {
  if (!mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  const bool has_reach = capability_is_valid(reach_cap);
  init::NetReach nr{};
  if (has_reach) {
    const auto* r = open_struct<const init::NetReach>(reach_cap, perms::Load);
    if (r == nullptr) {
      return init::status_cap(init::NET_BAD_REQUEST);
    }
    init::reach_set(&nr, *r);
    nr.addr &= init::reach_mask(nr.bits);
  }

  LockScope locked;
  if (!locked.taken) return init::status_cap(init::NET_BUSY);
  Handle* from = nullptr;
  const int64_t st = open_handle(from_cap, 0, init::NET_RIGHT_DERIVE, &from);
  if (st != init::NET_OK) return init::status_cap(st);

  uint32_t mask = init::NET_RIGHT_REACH_ALL;
  if (from->kind == init::NET_KIND_QUOTA) {
    if (has_reach) return init::status_cap(init::NET_BAD_REQUEST);
    mask = init::NET_RIGHT_QUOTA_ALL;
  } else if (from->kind == init::NET_KIND_SOCKET) {
    if (has_reach && from->socket->proto == init::NET_PROTO_TCP &&
        from->socket->state != TCP_LISTEN) {
      return init::status_cap(init::NET_BAD_REQUEST);
    }
    mask = init::NET_RIGHT_SOCK_ALL;
  }
  if (has_reach && !init::reach_within(nr, from->reach)) {
    return init::status_cap(init::NET_REACH);
  }

  Capability page = vm_alloc_bytes(mem_quota, vm::PAGE_SIZE);
  if (!capability_is_valid(page)) return init::status_cap(init::NET_NO_MEMORY);
  auto* h = static_cast<Handle*>(page);
  h->self = page;
  h->funding = mem_quota;
  h->kind = from->kind;
  h->rights = from->rights & rights & mask;
  h->is_open = 1;
  h->embedded = 0;
  if (from->kind == init::NET_KIND_QUOTA) {
    h->quota = from->quota;
  } else {
    if (from->kind == init::NET_KIND_SOCKET) h->socket = from->socket;
    init::reach_set(&h->reach, has_reach ? nr : from->reach);
  }
  attach_handle(h, from);
  return seal_handle(h);
}

extern "C" int64_t net_stat_entry(Capability cap, Capability out_cap) {
  if (!buffer_ok(out_cap, perms::Store, sizeof(init::NetStat))) {
    return init::NET_BAD_REQUEST;
  }
  init::NetStat info{};
  zero_bytes(&info, sizeof(info));
  {
    LockScope locked;
    if (!locked.taken) return init::NET_BUSY;
    Handle* h = nullptr;
    const int64_t st = open_handle(cap, 0, 0, &h);
    if (st != init::NET_OK) return st;
    info.kind = h->kind;
    info.rights = h->rights;
    if (h->kind == init::NET_KIND_QUOTA) {
      QuotaNode* q = h->quota;
      QuotaLockScope ql(q);
      if (!ql.taken) return init::NET_BUSY;
      info.tx_limit = q->tx_limit;
      info.tx_used = q->tx_used;
      info.rx_limit = q->rx_limit;
      info.rx_used = q->rx_used;
      info.sock_limit = q->sock_limit;
      info.sock_used = q->sock_used;
    } else if (h->kind == init::NET_KIND_REACH) {
      init::reach_set(&info.reach, h->reach);
    } else {
      const Socket* s = h->socket;
      init::reach_set(&info.reach, h->reach);
      info.proto = s->proto;
      info.state = s->state;
      info.local_port = s->local_port;
      info.remote_ip = s->remote_ip;
      info.remote_port = s->remote_port;
    }
  }
  copy_bytes(static_cast<uint8_t*>(out_cap), reinterpret_cast<const uint8_t*>(&info),
             sizeof(info));
  return init::NET_OK;
}

// --- UDP entry points -------------------------------------------------------

extern "C" Capability net_open_entry(Capability reach_cap, Capability payer_cap,
                                     uint64_t local_port, Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NET_NO_DEVICE);
  if (local_port > 65535 || !mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  LockScope locked;
  if (!locked.taken) return init::status_cap(init::NET_BUSY);
  Handle* rh = nullptr;
  Handle* qh = nullptr;
  const uint32_t need = local_port == 0 ? init::NET_RIGHT_CONNECT : init::NET_RIGHT_LISTEN;
  int64_t st = open_handle(reach_cap, init::NET_KIND_REACH, need, &rh);
  if (st != init::NET_OK) return init::status_cap(st);
  st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
  if (st != init::NET_OK) return init::status_cap(st);
  if ((rh->reach.protos & init::NET_PROTO_UDP) == 0) {
    return init::status_cap(init::NET_REACH);
  }
  {
    QuotaLockScope ql(qh->quota);
    if (!ql.taken) return init::status_cap(init::NET_BUSY);
    if (avail_sockets_locked(qh->quota) == 0) return init::status_cap(init::NET_QUOTA);
  }

  uint16_t port = static_cast<uint16_t>(local_port);
  if (port == 0) {
    port = ephemeral_port(rh->reach);
    if (port == 0) return init::status_cap(init::NET_PORT_IN_USE);
  } else {
    if (port < rh->reach.lport_lo || port > rh->reach.lport_hi) {
      return init::status_cap(init::NET_REACH);
    }
    if (socket_on_port(port) != nullptr) return init::status_cap(init::NET_PORT_IN_USE);
  }
  init::NetReach sock_reach;
  init::reach_set(&sock_reach, rh->reach);
  sock_reach.protos = init::NET_PROTO_UDP;
  sock_reach.lport_lo = sock_reach.lport_hi = port;
  const uint32_t srights = rh->rights & (init::NET_RIGHT_IO | init::NET_RIGHT_DERIVE);
  Socket* s = alloc_socket(rh, qh->quota, sock_reach, srights, port,
                           init::NET_PROTO_UDP, BUF_UDP, mem_quota);
  if (s == nullptr) return init::status_cap(init::NET_NO_MEMORY);
  return seal_handle(&s->primary);
}

int64_t udp_send_payload(Socket* s, const uint8_t* payload, size_t len,
                         uint32_t dst_ip, uint16_t dst_port) {
  uint8_t dst_mac[6];
  int64_t st = resolve(dst_ip, dst_mac);
  if (st != init::NET_OK) return st;
  if (s->closed != 0) return init::NET_INVALID;
  const uint64_t cost = len + init::NET_UDP_OVERHEAD;
  if (!try_charge_tx(s->payer, cost)) return init::NET_QUOTA;

  alignas(16) uint8_t f[init::NIC_FRAME_MAX];
  eth_header(f, dst_mac, ETH_P_IP);
  ip_header(f + ETH_HDR, IPPROTO_UDP, dst_ip, UDP_HDR + len);
  uint8_t* u = f + ETH_HDR + IP_HDR;
  wr16(u, s->local_port);
  wr16(u + 2, dst_port);
  wr16(u + 4, static_cast<uint16_t>(UDP_HDR + len));
  wr16(u + 6, 0);
  copy_bytes(u + UDP_HDR, payload, len);
  st = transmit_one(tx_queue_for(s->local_port), f, ETH_HDR + IP_HDR + UDP_HDR + len, 0);
  if (st != init::NET_OK) return st;
  __atomic_fetch_add(&s_dgrams_out, uint64_t{1}, __ATOMIC_RELAXED);
  return static_cast<int64_t>(len);
}

extern "C" int64_t net_sendto_entry(Capability sock_cap, Capability buf,
                                    uint64_t len, uint64_t ip, uint64_t port) {
  if (!s_present) return init::NET_NO_DEVICE;
  if (len > init::NET_DATAGRAM_MAX) return init::NET_TOO_LARGE;
  if (!buffer_ok(buf, perms::Load, len) || ip > 0xffffffffu || port > 65535) {
    return init::NET_BAD_REQUEST;
  }
  // Copy caller payload before taking locks or validating against reach/quota.
  alignas(16) uint8_t payload[init::NET_DATAGRAM_MAX];
  copy_bytes(payload, static_cast<const uint8_t*>(buf), len);

  const uint32_t dst_ip = static_cast<uint32_t>(ip);
  const uint16_t dst_port = static_cast<uint16_t>(port);

  Socket* s = nullptr;
  init::NetReach reach{};
  int64_t st = acquire_socket(sock_cap, init::NET_RIGHT_SEND, &s, &reach, nullptr);
  if (st != init::NET_OK) return st;

  if (s->proto != init::NET_PROTO_UDP) {
    release_socket_ref(s);
    return init::NET_WRONG_PROTO;
  }
  if (!init::reach_allows(reach, dst_ip, dst_port, init::NET_PROTO_UDP)) {
    release_socket_ref(s);
    return init::NET_REACH;
  }
  bool over_quota = false;
  {
    QuotaLockScope ql(s->payer);
    over_quota = !ql.taken || len + init::NET_UDP_OVERHEAD > avail_tx_locked(s->payer);
  }
  if (over_quota) {
    release_socket_ref(s);
    return init::NET_QUOTA;
  }
  st = udp_send_payload(s, payload, static_cast<size_t>(len), dst_ip, dst_port);
  release_socket_ref(s);
  return st;
}

bool pop_udp_datagram(Socket* s, const init::NetReach& reach, Datagram* out) {
  uint32_t offset = s->rx_count;
  for (uint32_t k = 0; k < s->rx_count; ++k) {
    const Datagram& cand = s->buf.udp->dgram[(s->rx_head + k) & (init::NET_SOCKET_RX_SLOTS - 1)];
    if (init::reach_allows(reach, cand.src_ip, cand.src_port, init::NET_PROTO_UDP)) {
      offset = k;
      break;
    }
  }
  if (offset >= s->rx_count) return false;
  const uint32_t mask = init::NET_SOCKET_RX_SLOTS - 1;
  const Datagram& d = s->buf.udp->dgram[(s->rx_head + offset) & mask];
  out->src_ip = d.src_ip;
  out->src_port = d.src_port;
  out->len = d.len;
  copy_bytes(out->data, d.data, d.len);
  // Compact queue in-order when a middle entry was matched.
  if (offset == 0) {
    s->rx_head = (s->rx_head + 1) & mask;
  } else {
    for (uint32_t k = offset; k + 1 < s->rx_count; ++k) {
      Datagram& dst_d = s->buf.udp->dgram[(s->rx_head + k) & mask];
      const Datagram& src_d = s->buf.udp->dgram[(s->rx_head + k + 1) & mask];
      dst_d.src_ip = src_d.src_ip;
      dst_d.src_port = src_d.src_port;
      dst_d.len = src_d.len;
      copy_bytes(dst_d.data, src_d.data, src_d.len);
    }
  }
  s->rx_count -= 1;
  return true;
}

extern "C" int64_t net_recvfrom_entry(Capability sock_cap, Capability buf,
                                      uint64_t cap, Capability from,
                                      uint64_t timeout_us) {
  if (!s_present) return init::NET_NO_DEVICE;
  init::NetAddr* from_out = nullptr;
  if (capability_is_valid(from)) {
    from_out = open_struct<init::NetAddr>(from, perms::Store);
    if (from_out == nullptr) return init::NET_BAD_REQUEST;
  }
  if (!buffer_ok(buf, perms::Store, cap)) {
    return init::NET_BAD_REQUEST;
  }
  const uint64_t start = now_us();
  Socket* s = nullptr;
  Handle* sh = nullptr;
  init::NetReach reach{};
  int64_t st = acquire_socket(sock_cap, init::NET_RIGHT_RECV, &s, &reach, nullptr, &sh);
  if (st != init::NET_OK) return st;
  if (s->proto != init::NET_PROTO_UDP) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_WRONG_PROTO;
  }

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_BUSY;
  }
  hs->sock_ref = s;
  hs->handle_ref = sh;
  Datagram got;
  int64_t res = init::NET_TIMED_OUT;

  {
    SockLockScope sl(&s->lock, hs);
    if (!sl.taken) {
      res = init::NET_BUSY;
    } else {
      for (;;) {
        if (!handle_alive(s, sh)) {
          res = init::NET_INVALID;
          break;
        }
        if (pop_udp_datagram(s, reach, &got)) {
          if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
          res = static_cast<int64_t>(got.len < cap ? got.len : cap);
          break;
        }
        const uint64_t slice = wait_slice(timeout_us, start);
        if (slice == 0) {
          if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
          res = init::NET_TIMED_OUT;
          break;
        }
        s->rx_waiter_tid = self_tid();
        const int64_t wst = sleep_unlocked_word(sl, slice);
        if (!sl.taken) { res = init::NET_BUSY; break; }
        if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
        if (wst == init::SCHED_KILLED) { res = init::NET_KILLED; break; }
        if (wst == init::SCHED_INVALID_THREAD) { res = init::NET_TIMED_OUT; break; }
      }
    }
  }

  held_release(hs);
  release_handle_ref(sh);
  release_socket_ref(s);

  if (res >= 0) {
    copy_bytes(static_cast<uint8_t*>(buf), got.data, static_cast<size_t>(res));
    if (from_out != nullptr) {
      from_out->ip = got.src_ip;
      from_out->port = got.src_port;
    }
  }
  return res;
}

// --- TCP entry points -------------------------------------------------------

extern "C" Capability net_connect_entry(Capability reach_cap, Capability payer_cap,
                                        uint64_t ip, uint64_t port,
                                        Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NET_NO_DEVICE);
  if (ip > 0xffffffffu || port == 0 || port > 65535 ||
      !mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  const uint32_t dst_ip = static_cast<uint32_t>(ip);
  const uint16_t dst_port = static_cast<uint16_t>(port);

  // Pre-check reach & quota before ARP sleep.
  {
    LockScope locked;
    if (!locked.taken) return init::status_cap(init::NET_BUSY);
    Handle* rh = nullptr;
    Handle* qh = nullptr;
    int64_t st = open_handle(reach_cap, init::NET_KIND_REACH, init::NET_RIGHT_CONNECT, &rh);
    if (st != init::NET_OK) return init::status_cap(st);
    st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
    if (st != init::NET_OK) return init::status_cap(st);
    if (!init::reach_allows(rh->reach, dst_ip, dst_port, init::NET_PROTO_TCP)) {
      return init::status_cap(init::NET_REACH);
    }
    QuotaLockScope ql(qh->quota);
    if (avail_sockets_locked(qh->quota) == 0 ||
        init::NET_TCP_SYN_COST > avail_tx_locked(qh->quota)) {
      return init::status_cap(init::NET_QUOTA);
    }
  }

  uint8_t mac[6];
  int64_t st = resolve(dst_ip, mac);
  if (st != init::NET_OK) return init::status_cap(st);

  Socket* s = nullptr;
  {
    LockScope locked;
    if (!locked.taken) return init::status_cap(init::NET_BUSY);
    Handle* rh = nullptr;
    Handle* qh = nullptr;
    st = open_handle(reach_cap, init::NET_KIND_REACH, init::NET_RIGHT_CONNECT, &rh);
    if (st != init::NET_OK) return init::status_cap(st);
    st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
    if (st != init::NET_OK) return init::status_cap(st);
    if (!init::reach_allows(rh->reach, dst_ip, dst_port, init::NET_PROTO_TCP)) {
      return init::status_cap(init::NET_REACH);
    }
    {
      QuotaLockScope ql(qh->quota);
      if (avail_sockets_locked(qh->quota) == 0 ||
          init::NET_TCP_SYN_COST > avail_tx_locked(qh->quota)) {
        return init::status_cap(init::NET_QUOTA);
      }
    }
    const uint16_t local = ephemeral_port(rh->reach);
    if (local == 0) return init::status_cap(init::NET_PORT_IN_USE);

    init::NetReach pinned{};
    pinned.addr = dst_ip; pinned.bits = 32; pinned.protos = init::NET_PROTO_TCP;
    pinned.port_lo = pinned.port_hi = dst_port;
    pinned.lport_lo = pinned.lport_hi = local;
    const uint32_t srights = rh->rights & (init::NET_RIGHT_IO | init::NET_RIGHT_DERIVE);
    s = alloc_socket(rh, qh->quota, pinned, srights, local, init::NET_PROTO_TCP,
                     BUF_TCP, mem_quota);
    if (s == nullptr) return init::status_cap(init::NET_NO_MEMORY);
    s->remote_ip = dst_ip;
    s->remote_port = dst_port;
    link_conn_socket(s);
    if (!try_charge_tx(qh->quota, init::NET_TCP_SYN_COST)) {
      close_with_children(&s->primary);
      return init::status_cap(init::NET_QUOTA);
    }
    copy_mac(s->remote_mac, mac);
    const uint32_t isn = tcp_isn(dst_ip, local, dst_port);
    s->snd_una = isn;
    s->snd_nxt = isn + 1;
    s->syn_unacked = 1;
    s->rto_deadline_us = now_us() + s->rto_us;
    s->rtt_active = 1;
    s->rtt_seq = isn + 1;
    s->rtt_start_us = now_us();
    s->state = TCP_SYN_SENT;
    s->refcount += 1;  // hold ref during handshake
  }

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    {
      LockScope locked;
      if (locked.taken && s->closed == 0) close_with_children(&s->primary);
    }
    release_socket_ref(s);
    return init::status_cap(init::NET_BUSY);
  }
  hs->sock_ref = s;
  int64_t why = init::NET_OK;

  {
    SockLockScope sl(&s->lock, hs);
    if (!sl.taken) {
      why = init::NET_BUSY;
    } else if (tcp_emit_ctrl(s, TCP_SYN, s->snd_una) != init::NET_OK) {
      why = init::NET_NO_DEVICE;
    } else {
      const uint64_t start = now_us();
      while (s->state == TCP_SYN_SENT && s->closed == 0) {
        const uint64_t slice = wait_slice(TCP_CONNECT_TIMEOUT_US, start);
        if (slice == 0) break;
        s->tx_waiter_tid = self_tid();
        const int64_t wst = sleep_unlocked_word(sl, slice);
        if (!sl.taken) { why = init::NET_BUSY; break; }
        if (s->tx_waiter_tid == self_tid()) s->tx_waiter_tid = 0;
        if (wst == init::SCHED_KILLED || wst == init::SCHED_INVALID_THREAD) break;
      }
      if (!sl.taken) {
        why = init::NET_BUSY;
      } else if (s->closed != 0) why = init::NET_INVALID;
      else if (s->state != TCP_ESTABLISHED) {
        why = s->state == TCP_RESET ? init::NET_RESET : init::NET_TIMED_OUT;
      }
    }
  }

  held_release(hs);
  if (why != init::NET_OK) {
    {
      LockScope locked;
      if (locked.taken && s->closed == 0) close_with_children(&s->primary);
    }
    release_socket_ref(s);
    return init::status_cap(why);
  }
  Capability ret = seal_handle(&s->primary);
  release_socket_ref(s);
  return ret;
}

extern "C" Capability net_listen_entry(Capability reach_cap, Capability payer_cap,
                                       uint64_t port, Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NET_NO_DEVICE);
  if (port == 0 || port > 65535 || !mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  LockScope locked;
  if (!locked.taken) return init::status_cap(init::NET_BUSY);
  Handle* rh = nullptr;
  Handle* qh = nullptr;
  int64_t st = open_handle(reach_cap, init::NET_KIND_REACH, init::NET_RIGHT_LISTEN, &rh);
  if (st != init::NET_OK) return init::status_cap(st);
  st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
  if (st != init::NET_OK) return init::status_cap(st);
  const uint16_t lport = static_cast<uint16_t>(port);
  if ((rh->reach.protos & init::NET_PROTO_TCP) == 0 ||
      lport < rh->reach.lport_lo || lport > rh->reach.lport_hi) {
    return init::status_cap(init::NET_REACH);
  }
  {
    QuotaLockScope ql(qh->quota);
    if (!ql.taken) return init::status_cap(init::NET_BUSY);
    if (avail_sockets_locked(qh->quota) == 0) return init::status_cap(init::NET_QUOTA);
  }
  if (socket_on_port(lport) != nullptr) return init::status_cap(init::NET_PORT_IN_USE);

  init::NetReach lreach;
  init::reach_set(&lreach, rh->reach);
  lreach.protos = init::NET_PROTO_TCP;
  lreach.lport_lo = lreach.lport_hi = lport;
  Socket* s = alloc_socket(rh, qh->quota, lreach, rh->rights & init::NET_RIGHT_SOCK_ALL,
                           lport, init::NET_PROTO_TCP, BUF_LISTEN, mem_quota);
  if (s == nullptr) return init::status_cap(init::NET_NO_MEMORY);
  s->state = TCP_LISTEN;
  return seal_handle(&s->primary);
}

extern "C" Capability net_accept_entry(Capability listener_cap, Capability payer_cap,
                                       uint64_t timeout_us, Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NET_NO_DEVICE);
  if (!mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  const uint64_t start = now_us();

  Socket* l = nullptr;
  Handle* lh_ref = nullptr;
  init::NetReach lreach{};
  uint32_t lrights = 0;
  {
    LockScope locked;
    if (!locked.taken) return init::status_cap(init::NET_BUSY);
    Handle* lh = nullptr;
    Handle* qh = nullptr;
    int64_t st = open_handle(listener_cap, init::NET_KIND_SOCKET, init::NET_RIGHT_LISTEN, &lh);
    if (st != init::NET_OK) return init::status_cap(st);
    st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
    if (st != init::NET_OK) return init::status_cap(st);
    l = lh->socket;
    if (l->closed != 0) return init::status_cap(init::NET_INVALID);
    if (l->proto != init::NET_PROTO_TCP || l->state != TCP_LISTEN) {
      return init::status_cap(init::NET_NOT_CONNECTED);
    }
    QuotaLockScope ql(qh->quota);
    if (avail_sockets_locked(qh->quota) == 0) return init::status_cap(init::NET_QUOTA);
    init::reach_set(&lreach, lh->reach);
    lrights = lh->rights;
    l->refcount += 1;
    lh->refs += 1;
    lh_ref = lh;
  }

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    release_handle_ref(lh_ref);
    release_socket_ref(l);
    return init::status_cap(init::NET_BUSY);
  }
  hs->sock_ref = l;
  hs->handle_ref = lh_ref;
  int64_t why = init::NET_TIMED_OUT;

  {
    SockLockScope sl(&l->lock, hs);
    if (!sl.taken) {
      why = init::NET_BUSY;
    } else {
      for (;;) {
        if (!handle_alive(l, lh_ref)) {
          why = init::NET_INVALID;
          break;
        }
        bool found = false;
        for (const PendingConn& pc : l->buf.listen->backlog) {
          if (pc.state == 2 &&
              init::reach_allows(lreach, pc.remote_ip, pc.remote_port, init::NET_PROTO_TCP)) {
            found = true;
            break;
          }
        }
        if (found) {
          if (l->rx_waiter_tid == self_tid()) l->rx_waiter_tid = 0;
          why = init::NET_OK;
          break;
        }
        const uint64_t slice = wait_slice(timeout_us, start);
        if (slice == 0) {
          if (l->rx_waiter_tid == self_tid()) l->rx_waiter_tid = 0;
          why = init::NET_TIMED_OUT;
          break;
        }
        l->rx_waiter_tid = self_tid();
        const int64_t wst = sleep_unlocked_word(sl, slice);
        if (!sl.taken) { why = init::NET_BUSY; break; }
        if (l->rx_waiter_tid == self_tid()) l->rx_waiter_tid = 0;
        if (wst == init::SCHED_KILLED) { why = init::NET_KILLED; break; }
        if (wst == init::SCHED_INVALID_THREAD) { why = init::NET_TIMED_OUT; break; }
      }
    }
  }

  held_release(hs);
  release_handle_ref(lh_ref);
  if (why != init::NET_OK) {
    release_socket_ref(l);
    return init::status_cap(why);
  }

  // Atomic handoff from listener backlog to connected hash table (s_lock -> l->lock).
  Capability ret = nullptr;
  Socket* accepted = nullptr;
  {
    LockScope locked;
    if (!locked.taken) {
      ret = init::status_cap(init::NET_BUSY);
    } else {
      Handle* lh = nullptr;
      Handle* qh = nullptr;
      int64_t st = open_handle(listener_cap, init::NET_KIND_SOCKET, init::NET_RIGHT_LISTEN, &lh);
      if (st == init::NET_OK) {
        st = open_handle(payer_cap, init::NET_KIND_QUOTA, init::NET_RIGHT_PAY, &qh);
      }
      if (st != init::NET_OK) {
        ret = init::status_cap(st);
      } else {
        SockLockScope sl(&l->lock);
        PendingConn* found_pc = nullptr;
        if (sl.taken && l->closed == 0) {
          for (PendingConn& pc : l->buf.listen->backlog) {
            if (pc.state == 2 &&
                init::reach_allows(lh->reach, pc.remote_ip, pc.remote_port, init::NET_PROTO_TCP)) {
              found_pc = &pc;
              break;
            }
          }
        }
        if (found_pc == nullptr) {
          ret = init::status_cap(init::NET_TIMED_OUT);
        } else {
          init::NetReach pinned{};
          pinned.addr = found_pc->remote_ip; pinned.bits = 32; pinned.protos = init::NET_PROTO_TCP;
          pinned.port_lo = pinned.port_hi = found_pc->remote_port;
          pinned.lport_lo = pinned.lport_hi = l->local_port;
          const uint32_t crights = lrights & (init::NET_RIGHT_IO | init::NET_RIGHT_DERIVE);
          Socket* c = alloc_socket(lh, qh->quota, pinned, crights, l->local_port,
                                   init::NET_PROTO_TCP, BUF_TCP, mem_quota);
          if (c == nullptr) {
            ret = init::status_cap(init::NET_NO_MEMORY);
          } else {
            c->child = 1;
            c->remote_ip = found_pc->remote_ip;
            c->remote_port = found_pc->remote_port;
            copy_mac(c->remote_mac, found_pc->remote_mac);
            c->rcv_nxt = found_pc->rcv_nxt;
            c->snd_una = found_pc->snd_una;
            c->snd_nxt = found_pc->snd_nxt;
            c->snd_wnd = found_pc->snd_wnd != 0 ? found_pc->snd_wnd : init::NET_TCP_RX_RING;
            c->eof = found_pc->eof;
            c->state = found_pc->eof ? TCP_CLOSE_WAIT : TCP_ESTABLISHED;
            if (found_pc->early_len > 0) {
              copy_bytes(c->buf.tcp->rx_ring, found_pc->early, found_pc->early_len);
              c->rx_count = found_pc->early_len;
            }
            found_pc->state = 0;
            if (l->backlog_count > 0) l->backlog_count -= 1;
            link_conn_socket(c);
            c->refcount += 1;
            accepted = c;
            ret = seal_handle(&c->primary);
          }
        }
      }
    }
  }
  if (accepted != nullptr) {
    {
      SockLockScope cl(&accepted->lock);
      if (cl.taken && accepted->closed == 0) {
        tcp_emit_ctrl(accepted, TCP_ACK, accepted->snd_nxt);
      }
    }
    release_socket_ref(accepted);
  }
  release_socket_ref(l);
  return ret;
}

extern "C" int64_t net_send_entry(Capability sock_cap, Capability buf, uint64_t len) {
  if (!s_present) return init::NET_NO_DEVICE;
  if (!buffer_ok(buf, perms::Load, len)) return init::NET_BAD_REQUEST;
  if (len == 0) return 0;

  Socket* s = nullptr;
  Handle* sh = nullptr;
  int64_t st = acquire_socket(sock_cap, init::NET_RIGHT_SEND, &s, nullptr, nullptr, &sh);
  if (st != init::NET_OK) return st;
  if (s->proto != init::NET_PROTO_TCP) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_WRONG_PROTO;
  }

  const auto* src = static_cast<const uint8_t*>(buf);
  const uint64_t start = now_us();
  uint64_t done = 0;
  int64_t err = init::NET_OK;

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_BUSY;
  }
  hs->sock_ref = s;
  hs->handle_ref = sh;

  {
    SockLockScope sl(&s->lock, hs);
    if (!sl.taken) {
      err = init::NET_BUSY;
    } else {
      while (done < len) {
        if (!handle_alive(s, sh)) {
          err = init::NET_INVALID;
          break;
        }
        if (s->state == TCP_RESET) { err = init::NET_RESET; break; }
        if (s->state != TCP_ESTABLISHED && s->state != TCP_CLOSE_WAIT) {
          err = init::NET_NOT_CONNECTED;
          break;
        }
        const uint32_t space = init::NET_TCP_TX_RING - s->tx_len;
        if (space == 0) {
          const uint64_t slice = wait_slice(TCP_SEND_TIMEOUT_US, start);
          if (slice == 0) { err = init::NET_TIMED_OUT; break; }
          s->tx_waiter_tid = self_tid();
          const int64_t wst = sleep_unlocked_word(sl, slice);
          if (!sl.taken) { err = init::NET_BUSY; break; }
          if (s->tx_waiter_tid == self_tid()) s->tx_waiter_tid = 0;
          if (wst == init::SCHED_KILLED) { err = init::NET_KILLED; break; }
          continue;
        }
        uint64_t take = len - done;
        if (take > space) take = space;
        const uint32_t prev_tx_len = s->tx_len;
        const uint32_t mask = init::NET_TCP_TX_RING - 1;
        const uint32_t pos = (s->tx_head + s->tx_len) & mask;
        const size_t first = init::NET_TCP_TX_RING - pos;
        if (take <= first) {
          copy_bytes(s->buf.tcp->tx_ring + pos, src + done, static_cast<size_t>(take));
        } else {
          copy_bytes(s->buf.tcp->tx_ring + pos, src + done, first);
          copy_bytes(s->buf.tcp->tx_ring, src + done + first, static_cast<size_t>(take - first));
        }
        s->tx_len += static_cast<uint32_t>(take);
        done += take;
        const int64_t fst = tcp_flush(s);
        if (fst == init::NET_QUOTA) {
          const uint32_t in_flight = s->snd_nxt - s->snd_una;
          const uint32_t keep = prev_tx_len > in_flight ? prev_tx_len : in_flight;
          const uint32_t dropped = s->tx_len > keep ? s->tx_len - keep : 0;
          s->tx_len = keep;
          done = done >= dropped ? done - dropped : 0;
          err = init::NET_QUOTA;
          break;
        }
      }
    }
  }

  held_release(hs);
  release_handle_ref(sh);
  release_socket_ref(s);
  return done > 0 ? static_cast<int64_t>(done) : err;
}

uint32_t pop_tcp_bytes(Socket* s, uint8_t* dst, uint32_t max_bytes) {
  const uint32_t before = init::NET_TCP_RX_RING - s->rx_count;
  const uint32_t n = s->rx_count < max_bytes ? s->rx_count : max_bytes;
  if (n == 0) return 0;
  const uint32_t mask = init::NET_TCP_RX_RING - 1;
  const uint32_t first = init::NET_TCP_RX_RING - s->rx_head;
  if (n <= first) {
    copy_bytes(dst, s->buf.tcp->rx_ring + s->rx_head, n);
  } else {
    copy_bytes(dst, s->buf.tcp->rx_ring + s->rx_head, first);
    copy_bytes(dst + first, s->buf.tcp->rx_ring, n - first);
  }
  s->rx_head = (s->rx_head + n) & mask;
  s->rx_count -= n;
  if (before < 2 * init::NET_TCP_MSS &&
      (s->state == TCP_ESTABLISHED || s->state == TCP_CLOSE_WAIT)) {
    tcp_emit_ctrl(s, TCP_ACK, s->snd_nxt);
  }
  return n;
}

extern "C" int64_t net_recv_entry(Capability sock_cap, Capability buf,
                                  uint64_t cap, uint64_t timeout_us) {
  if (!s_present) return init::NET_NO_DEVICE;
  if (!buffer_ok(buf, perms::Store, cap) || cap == 0) return init::NET_BAD_REQUEST;

  const uint64_t start = now_us();
  Socket* s = nullptr;
  Handle* sh = nullptr;
  int64_t st = acquire_socket(sock_cap, init::NET_RIGHT_RECV, &s, nullptr, nullptr, &sh);
  if (st != init::NET_OK) return st;
  if (s->proto != init::NET_PROTO_TCP) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_WRONG_PROTO;
  }

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    release_handle_ref(sh);
    release_socket_ref(s);
    return init::NET_BUSY;
  }
  hs->sock_ref = s;
  hs->handle_ref = sh;
  int64_t res = init::NET_TIMED_OUT;

  {
    SockLockScope sl(&s->lock, hs);
    if (!sl.taken) {
      res = init::NET_BUSY;
    } else {
      for (;;) {
        if (!handle_alive(s, sh)) {
          res = init::NET_INVALID;
          break;
        }
        if (s->rx_count > 0) {
          const uint32_t want = cap > init::NET_TCP_RX_RING ? init::NET_TCP_RX_RING
                                                            : static_cast<uint32_t>(cap);
          const uint32_t n = pop_tcp_bytes(s, static_cast<uint8_t*>(buf), want);
          if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
          res = static_cast<int64_t>(n);
          break;
        }
        if (s->eof != 0) { res = 0; break; }
        if (s->state == TCP_RESET) { res = init::NET_RESET; break; }
        if (s->state != TCP_ESTABLISHED) { res = init::NET_NOT_CONNECTED; break; }
        const uint64_t slice = wait_slice(timeout_us, start);
        if (slice == 0) {
          if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
          res = init::NET_TIMED_OUT;
          break;
        }
        s->rx_waiter_tid = self_tid();
        const int64_t wst = sleep_unlocked_word(sl, slice);
        if (!sl.taken) { res = init::NET_BUSY; break; }
        if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
        if (wst == init::SCHED_KILLED) { res = init::NET_KILLED; break; }
        if (wst == init::SCHED_INVALID_THREAD) { res = init::NET_TIMED_OUT; break; }
      }
    }
  }

  held_release(hs);
  release_handle_ref(sh);
  release_socket_ref(s);
  return res;
}

// --- Shared app ring entry points -------------------------------------------

extern "C" Capability net_ring_entry(Capability sock_cap, Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NET_NO_DEVICE);
  if (!mem_quota_ok(mem_quota)) {
    return init::status_cap(init::NET_BAD_REQUEST);
  }
  LockScope locked;
  if (!locked.taken) return init::status_cap(init::NET_BUSY);
  Handle* sh = nullptr;
  const int64_t st = open_handle(sock_cap, init::NET_KIND_SOCKET, 0, &sh);
  if (st != init::NET_OK) return init::status_cap(st);
  if (sh->socket->closed != 0) return init::status_cap(init::NET_INVALID);
  if (sh->socket->state == TCP_LISTEN) return init::status_cap(init::NET_BAD_REQUEST);
  if (capability_is_valid(sh->ring_page)) return init::status_cap(init::NET_BUSY);

  Capability page = vm_alloc_bytes(mem_quota, 64 * 1024);
  if (!capability_is_valid(page)) return init::status_cap(init::NET_NO_MEMORY);
  sh->ring_page = page;
  sh->ring_funding = mem_quota;
  sh->ring_tx_cons = 0;
  sh->ring_rx_prod = 0;
  sh->ring_busy = 0;

  // Return strictly data-only view (no LoadCap / StoreCap).
  Capability view = capability_set_bounds(page, sizeof(init::NetRing));
  return capability_and_perms(view, perms::Load | perms::Store);
}

extern "C" int64_t net_ring_sync_entry(Capability sock_cap, uint64_t timeout_us) {
  if (!s_present) return init::NET_NO_DEVICE;
  const uint64_t start = now_us();

  Socket* s = nullptr;
  Handle* sh = nullptr;
  init::NetReach reach{};
  uint32_t rights = 0;
  init::NetRing* ring = nullptr;
  uint32_t tx_cons = 0;
  uint32_t rx_prod = 0;
  {
    LockScope locked;
    if (!locked.taken) return init::NET_BUSY;
    const int64_t st = open_handle(sock_cap, init::NET_KIND_SOCKET, 0, &sh);
    if (st != init::NET_OK) return st;
    if (sh->socket->closed != 0) return init::NET_INVALID;
    if (!capability_is_valid(sh->ring_page)) return init::NET_BAD_REQUEST;
    if (sh->ring_busy != 0) return init::NET_BUSY;
    sh->ring_busy = 1;
    sh->refs += 1;
    sh->socket->refcount += 1;
    s = sh->socket;
    ring = static_cast<init::NetRing*>(sh->ring_page);
    init::reach_set(&reach, sh->reach);
    rights = sh->rights;
    tx_cons = sh->ring_tx_cons;
    rx_prod = sh->ring_rx_prod;
  }

  HeldSlot* hs = held_acquire();
  if (hs == nullptr) {
    {
      LockScope locked;
      if (locked.taken) {
        sh->ring_busy = 0;
        if (sh->refs > 0) sh->refs -= 1;
        if (sh->refs == 0 && sh->is_open == 0 && sh->embedded == 0) destroy_handle_now(sh);
      }
    }
    release_socket_ref(s);
    return init::NET_BUSY;
  }
  hs->sock_ref = s;
  hs->handle_ref = sh;
  hs->owns_ring_busy = 1;

  int64_t total_done = 0;
  int64_t err = init::NET_OK;

  // 1. Drain TX slots from shared ring (copy-once before validation).
  const uint32_t tx_prod = __atomic_load_n(&ring->tx_prod, __ATOMIC_ACQUIRE);
  uint32_t pending_tx = tx_prod - tx_cons;
  if (pending_tx > init::NET_RING_SLOTS) pending_tx = init::NET_RING_SLOTS;

  if (pending_tx > 0) {
    if (s->proto == init::NET_PROTO_UDP) {
      TxScratchScope ts;
      uint32_t bcount = 0;
      size_t boff = 0;

      auto flush_udp_batch = [&]() {
        if (ts.p == nullptr || bcount == 0) return;
        const int64_t sent = nic_send_batch(tx_queue_for(s->local_port), ts.p->descs,
                                            ts.p->buf, boff, bcount);
        if (sent > 0) {
          __atomic_fetch_add(&s_dgrams_out, static_cast<uint64_t>(sent), __ATOMIC_RELAXED);
        }
        bcount = 0;
        boff = 0;
      };

      for (uint32_t i = 0; i < pending_tx; ++i) {
        if (!handle_alive(s, sh)) { err = init::NET_INVALID; break; }
        init::NetRingSlot& slot = ring->tx[tx_cons & (init::NET_RING_SLOTS - 1)];
        const uint32_t ip = __atomic_load_n(&slot.ip, __ATOMIC_RELAXED);
        const uint16_t port = __atomic_load_n(&slot.port, __ATOMIC_RELAXED);
        const uint16_t len = __atomic_load_n(&slot.len, __ATOMIC_RELAXED);
        int64_t sst = init::NET_OK;
        if ((rights & init::NET_RIGHT_SEND) == 0) {
          sst = init::NET_PERMISSION;
        } else if (len > init::NET_RING_DATA_MAX) {
          sst = init::NET_TOO_LARGE;
        } else {
          alignas(16) uint8_t local[init::NET_RING_DATA_MAX];
          copy_bytes(local, slot.data, len);
          if (!init::reach_allows(reach, ip, port, init::NET_PROTO_UDP)) {
            sst = init::NET_REACH;
          } else if (ts.p == nullptr) {
            const int64_t sent = udp_send_payload(s, local, len, ip, port);
            sst = sent >= 0 ? init::NET_OK : sent;
          } else {
            if (!try_charge_tx(s->payer, len + init::NET_UDP_OVERHEAD)) {
              sst = init::NET_QUOTA;
            } else {
              uint8_t dst_mac[6];
              sst = resolve(ip, dst_mac);
              if (sst == init::NET_OK && !handle_alive(s, sh)) {
                sst = init::NET_INVALID;
              }
              if (sst == init::NET_OK) {
                if (bcount == TX_BATCH_MAX) flush_udp_batch();
                uint8_t* f = ts.p->buf + boff;
                eth_header(f, dst_mac, ETH_P_IP);
                ip_header(f + ETH_HDR, IPPROTO_UDP, ip, UDP_HDR + len);
                uint8_t* u = f + ETH_HDR + IP_HDR;
                wr16(u, s->local_port);
                wr16(u + 2, port);
                wr16(u + 4, static_cast<uint16_t>(UDP_HDR + len));
                wr16(u + 6, 0);
                copy_bytes(u + UDP_HDR, local, len);
                const size_t flen = ETH_HDR + IP_HDR + UDP_HDR + len;
                ts.p->descs[bcount++] = {static_cast<uint32_t>(boff), static_cast<uint32_t>(flen), 0, 0};
                boff = (boff + flen + 15) & ~size_t{15};
              }
            }
          }
        }
        __atomic_store_n(&slot.status, static_cast<int32_t>(sst), __ATOMIC_RELEASE);
        tx_cons += 1;
        total_done += 1;
      }
      flush_udp_batch();
      __atomic_store_n(&ring->tx_cons, tx_cons, __ATOMIC_RELEASE);
    } else if (s->proto == init::NET_PROTO_TCP) {
      SockLockScope sl(&s->lock, hs);
      if (!sl.taken) {
        err = init::NET_BUSY;
      } else {
        const uint32_t prev_tx_len = s->tx_len;
        for (uint32_t i = 0; i < pending_tx; ++i) {
          if (s->closed != 0 || sh->is_open == 0) { err = init::NET_INVALID; break; }
          init::NetRingSlot& slot = ring->tx[tx_cons & (init::NET_RING_SLOTS - 1)];
          const uint16_t len = __atomic_load_n(&slot.len, __ATOMIC_RELAXED);
          int64_t sst = init::NET_OK;
          if ((rights & init::NET_RIGHT_SEND) == 0) {
            sst = init::NET_PERMISSION;
          } else if (s->state == TCP_RESET) {
            sst = init::NET_RESET;
          } else if (s->state != TCP_ESTABLISHED && s->state != TCP_CLOSE_WAIT) {
            sst = init::NET_NOT_CONNECTED;
          } else if (len > init::NET_RING_DATA_MAX) {
            sst = init::NET_TOO_LARGE;
          } else if (init::NET_TCP_TX_RING - s->tx_len < len) {
            break;  // leave remaining TX slots for next sync
          } else {
            alignas(16) uint8_t local[init::NET_RING_DATA_MAX];
            copy_bytes(local, slot.data, len);
            const uint32_t mask = init::NET_TCP_TX_RING - 1;
            const uint32_t pos = (s->tx_head + s->tx_len) & mask;
            const size_t first = init::NET_TCP_TX_RING - pos;
            if (len <= first) {
              copy_bytes(s->buf.tcp->tx_ring + pos, local, len);
            } else {
              copy_bytes(s->buf.tcp->tx_ring + pos, local, first);
              copy_bytes(s->buf.tcp->tx_ring, local + first, len - first);
            }
            s->tx_len += len;
          }
          __atomic_store_n(&slot.status, static_cast<int32_t>(sst), __ATOMIC_RELEASE);
          tx_cons += 1;
          total_done += 1;
        }
        const int64_t fst = tcp_flush(s);
        if (fst == init::NET_QUOTA && total_done > 0) {
          // Only drop bytes newly queued in this sync call; preserve earlier buffered data.
          const uint32_t in_flight = s->snd_nxt - s->snd_una;
          const uint32_t keep = prev_tx_len > in_flight ? prev_tx_len : in_flight;
          if (s->tx_len > keep) {
            s->tx_len = keep;
            init::NetRingSlot& last = ring->tx[(tx_cons - 1) & (init::NET_RING_SLOTS - 1)];
            __atomic_store_n(&last.status, static_cast<int32_t>(init::NET_QUOTA),
                             __ATOMIC_RELEASE);
          }
        }
        __atomic_store_n(&ring->tx_cons, tx_cons, __ATOMIC_RELEASE);
      }
    }
  }

  // 2. Fill RX slots in shared ring (waiting up to timeout_us if nothing done yet).
  if (err == init::NET_OK && (rights & init::NET_RIGHT_RECV) != 0) {
    SockLockScope sl(&s->lock, hs);
    if (!sl.taken) {
      err = init::NET_BUSY;
    } else {
      for (;;) {
        if (s->closed != 0 || sh->is_open == 0) { err = init::NET_INVALID; break; }
        const uint32_t rx_cons = __atomic_load_n(&ring->rx_cons, __ATOMIC_ACQUIRE);
        const uint32_t used_rx = rx_prod - rx_cons;
        const uint32_t free_rx = used_rx <= init::NET_RING_SLOTS
                                     ? init::NET_RING_SLOTS - used_rx
                                     : 0;
        uint32_t filled = 0;
        if (s->proto == init::NET_PROTO_UDP) {
          Datagram d;
          while (filled < free_rx && pop_udp_datagram(s, reach, &d)) {
            init::NetRingSlot& slot = ring->rx[rx_prod & (init::NET_RING_SLOTS - 1)];
            slot.ip = d.src_ip;
            slot.port = d.src_port;
            slot.len = d.len;
            slot.flags = 0;
            copy_bytes(slot.data, d.data, d.len);
            __atomic_store_n(&slot.status, static_cast<int32_t>(init::NET_OK), __ATOMIC_RELEASE);
            rx_prod += 1;
            filled += 1;
          }
        } else if (s->proto == init::NET_PROTO_TCP) {
          while (filled < free_rx && s->rx_count > 0) {
            init::NetRingSlot& slot = ring->rx[rx_prod & (init::NET_RING_SLOTS - 1)];
            const uint32_t n = pop_tcp_bytes(s, slot.data, init::NET_RING_DATA_MAX);
            slot.ip = s->remote_ip;
            slot.port = s->remote_port;
            slot.len = static_cast<uint16_t>(n);
            slot.flags = 0;
            __atomic_store_n(&slot.status, static_cast<int32_t>(init::NET_OK), __ATOMIC_RELEASE);
            rx_prod += 1;
            filled += 1;
          }
        }
        if (filled > 0) {
          __atomic_store_n(&ring->rx_prod, rx_prod, __ATOMIC_RELEASE);
          total_done += filled;
          break;
        }
        if (total_done > 0 || free_rx == 0) break;
        if (s->proto == init::NET_PROTO_TCP) {
          if (s->state == TCP_RESET) { err = init::NET_RESET; break; }
          if (s->eof != 0) { err = init::NET_NOT_CONNECTED; break; }
        }
        const uint64_t slice = wait_slice(timeout_us, start);
        if (slice == 0) break;
        s->rx_waiter_tid = self_tid();
        const int64_t wst = sleep_unlocked_word(sl, slice);
        if (!sl.taken) { err = init::NET_BUSY; break; }
        if (s->rx_waiter_tid == self_tid()) s->rx_waiter_tid = 0;
        if (wst == init::SCHED_KILLED) { err = init::NET_KILLED; break; }
        if (wst == init::SCHED_INVALID_THREAD) break;
      }
    }
  }

  held_release(hs);
  {
    LockScope locked;
    if (locked.taken) {
      sh->ring_tx_cons = tx_cons;
      sh->ring_rx_prod = rx_prod;
      sh->ring_busy = 0;
      if (sh->refs > 0) sh->refs -= 1;
      if (sh->refs == 0 && sh->is_open == 0 && sh->embedded == 0) destroy_handle_now(sh);
    }
  }
  release_socket_ref(s);
  return total_done > 0 ? total_done : err;
}

// --- RX thread & shutdown ---------------------------------------------------

extern "C" uint64_t net_rx_entry(Capability) {
  if (!s_present) return 0;
  const uint32_t q = __atomic_fetch_add(&s_rx_q_claim, uint32_t{1}, __ATOMIC_ACQ_REL);
  if (q >= s_queues) return 0;
  const Capability descs_cap = capability_set_bounds(
      reinterpret_cast<Capability>(s_rx_descs[q]), sizeof(s_rx_descs[q]));
  const Capability data_cap = capability_set_bounds(
      reinterpret_cast<Capability>(s_rx_buf[q]), sizeof(s_rx_buf[q]));
  uint64_t last_timer = now_us();

  while (!__atomic_load_n(&s_stop, __ATOMIC_ACQUIRE)) {
    const int64_t n = invoke<int64_t>(s_gate_invoke, s_nic_recv, uint64_t{q},
                                      descs_cap, data_cap,
                                      uint64_t{init::NIC_BATCH_MAX}, RX_WAIT_US);
    if (n > 0) {
      const size_t count = static_cast<size_t>(n) > init::NIC_BATCH_MAX
                               ? init::NIC_BATCH_MAX
                               : static_cast<size_t>(n);
      for (size_t i = 0; i < count; ++i) {
        const init::NicPktDesc& d = s_rx_descs[q][i];
        if (d.offset > sizeof(s_rx_buf[q]) ||
            d.len > sizeof(s_rx_buf[q]) - d.offset) {
          continue;
        }
        handle_frame(s_rx_buf[q] + d.offset, d.len, d.flags);
      }
    }
    if (q == 0) {
      const uint64_t now = now_us();
      if (now - last_timer >= TIMER_INTERVAL_US) {
        last_timer = now;
        tcp_timers();
      }
    }
    if (n > 0) continue;
    if (n < 0 && n != init::NIC_BUSY) {
      out("[net]      NIC refused recv; RX thread stopping\n");
      return 0;
    }
    if (invoke<int64_t>(s_gate_invoke, s_sched_block, RX_POLL_US) ==
        init::SCHED_KILLED) {
      return 0;
    }
  }
  return 0;
}

extern "C" int64_t net_stop_entry() {
  __atomic_store_n(&s_stop, true, __ATOMIC_RELEASE);
  return init::NET_OK;
}

// --- Handshake --------------------------------------------------------------

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];

  if (s_first_call_done) {
    if (!s_present) { out("[net]      no device\n"); return init::NET_NO_DEVICE; }
    out_dec("[net]      dgrams: ", s_dgrams_in, " in, ");
    out_dec("", s_dgrams_out, " out; segs: ");
    out_dec("", s_segs_in, " in, ");
    out_dec("", s_segs_out, " out; drops: ");
    out_dec("", s_drop_reach, " reach, ");
    out_dec("", s_drop_quota, " quota, ");
    out_dec("", s_drop_full, " full, ");
    out_dec("", s_drop_noport, " noport; ");
    out_dec("", s_echo_replies, " echo\n");
    return init::NET_OK;
  }
  s_first_call_done = true;

  s_self_comp    = rw[compartment::SLOT_SELF];
  s_seal_quota   = rw[SLOT_SEAL_QUOTA];
  s_seal_reach   = rw[SLOT_SEAL_REACH];
  s_seal_socket  = rw[SLOT_SEAL_SOCKET];
  s_gate_alloc   = rw[SLOT_SYS_VM_ALLOC];
  s_gate_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  s_nic_send     = rw[SLOT_NIC_SEND];
  s_nic_recv     = rw[SLOT_NIC_RECV];
  s_sched_block  = rw[SLOT_SCHED_BLOCK];
  s_sched_wake   = rw[SLOT_SCHED_WAKE];
  s_lock_wait    = rw[SLOT_LOCK_WAIT];
  s_lock_wake    = rw[SLOT_LOCK_WAKE];
  Capability gate_sentry = rw[SLOT_SYS_SENTRY];

  if (!sealing::is_sealed_as(OType::Compartment, s_self_comp) ||
      !authority_ok(s_seal_quota, OType::NetQuota) ||
      !authority_ok(s_seal_reach, OType::NetReach) ||
      !authority_ok(s_seal_socket, OType::NetSocket) ||
      !is_global_sealed(OType::EntryPoint, s_sched_block) ||
      !is_global_sealed(OType::EntryPoint, s_sched_wake) ||
      !is_global_sealed(OType::EntryPoint, s_lock_wait) ||
      !is_global_sealed(OType::EntryPoint, s_lock_wake)) {
    out("[net]      missing seeds; network service disabled\n");
    return init::NET_BAD_REQUEST;
  }
  auto* iface = open_struct<init::NetInterface>(
      arg, perms::Load | perms::Store | perms::LoadCapability |
               perms::StoreCapability);
  if (iface == nullptr ||
      capability_get_address(arg) != capability_get_base(arg) ||
      capability_get_length(arg) != sizeof(init::NetInterface)) {
    out("[net]      no NetInterface handshake; network service disabled\n");
    return init::NET_BAD_REQUEST;
  }
  iface->root_reach = nullptr;
  iface->root_quota = nullptr;
  iface->rx_thread = nullptr;
  iface->stop = nullptr;
  iface->status = init::NET_NO_DEVICE;

  s_ip = iface->ip;
  s_mask = iface->netmask;
  s_gateway = iface->gateway;
  s_features = iface->features;
  s_queues = (iface->queues >= 1 && iface->queues <= init::NET_MAX_QUEUES) ? iface->queues : 1;
  copy_mac(s_mac, iface->mac);
  if (iface->timebase_hz >= 1'000'000) s_ticks_per_us = iface->timebase_hz / 1'000'000;

  const void* const entries[init::NET_CALLS] = {
      reinterpret_cast<const void*>(&net_close_entry),
      reinterpret_cast<const void*>(&net_quota_entry),
      reinterpret_cast<const void*>(&net_derive_entry),
      reinterpret_cast<const void*>(&net_stat_entry),
      reinterpret_cast<const void*>(&net_open_entry),
      reinterpret_cast<const void*>(&net_sendto_entry),
      reinterpret_cast<const void*>(&net_recvfrom_entry),
      reinterpret_cast<const void*>(&net_connect_entry),
      reinterpret_cast<const void*>(&net_listen_entry),
      reinterpret_cast<const void*>(&net_accept_entry),
      reinterpret_cast<const void*>(&net_send_entry),
      reinterpret_cast<const void*>(&net_recv_entry),
      reinterpret_cast<const void*>(&net_ring_entry),
      reinterpret_cast<const void*>(&net_ring_sync_entry)};
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    iface->call[i] = mint_entry(s_gate_invoke, gate_sentry, s_self_comp, entries[i]);
  }
  iface->rx_thread = mint_entry(s_gate_invoke, gate_sentry, s_self_comp,
                                reinterpret_cast<const void*>(&net_rx_entry));
  iface->stop = mint_entry(s_gate_invoke, gate_sentry, s_self_comp,
                           reinterpret_cast<const void*>(&net_stop_entry));
  rw[SLOT_SYS_SENTRY] = nullptr;

  Capability qpage = vm_alloc_bytes(iface->memory_quota, vm::PAGE_SIZE);
  Capability rpage = vm_alloc_bytes(iface->memory_quota, vm::PAGE_SIZE);
  if (!capability_is_valid(qpage) || !capability_is_valid(rpage)) {
    vm_free_bytes(iface->memory_quota, qpage);
    vm_free_bytes(iface->memory_quota, rpage);
    out("[net]      could not allocate root handles\n");
    iface->status = init::NET_NO_MEMORY;
    return iface->status;
  }
  s_root_quota = static_cast<QuotaNode*>(qpage);
  s_root_quota->primary.self = qpage;
  s_root_quota->primary.funding = iface->memory_quota;
  s_root_quota->primary.kind = init::NET_KIND_QUOTA;
  s_root_quota->primary.rights = init::NET_RIGHT_QUOTA_ALL;
  s_root_quota->primary.is_open = 1;
  s_root_quota->primary.embedded = 1;
  s_root_quota->primary.quota = s_root_quota;
  s_root_quota->tx_limit = ~0ULL >> 1;
  s_root_quota->rx_limit = ~0ULL >> 1;
  s_root_quota->sock_limit = 1024;
  s_root_quota->page = qpage;
  s_root_quota->funding = iface->memory_quota;

  s_root_reach = static_cast<Handle*>(rpage);
  s_root_reach->self = rpage;
  s_root_reach->funding = iface->memory_quota;
  s_root_reach->kind = init::NET_KIND_REACH;
  s_root_reach->rights = init::NET_RIGHT_REACH_ALL;
  s_root_reach->is_open = 1;
  s_root_reach->embedded = 0;
  init::reach_set(&s_root_reach->reach, init::reach_any());

  iface->root_quota = seal_handle(&s_root_quota->primary);
  iface->root_reach = seal_handle(s_root_reach);

  uint64_t mac_bits = 0;
  for (size_t i = 0; i < 6; ++i) mac_bits = (mac_bits << 8) | s_mac[i];
  s_net_secret = mix64(read_time() ^ mac_bits);
  s_net_secret = mix64(s_net_secret ^ (uint64_t{s_ip} << 32) ^ s_gateway);
  s_net_secret = mix64(s_net_secret ^ capability_get_address(qpage) ^
                       capability_get_address(rpage));

  if (!is_global_sealed(OType::EntryPoint, s_nic_send) ||
      !is_global_sealed(OType::EntryPoint, s_nic_recv) || s_ip == 0) {
    out("[net]      no network device; sockets disabled\n");
    return iface->status;
  }
  s_present = true;
  iface->status = init::NET_OK;

  char ip[16];
  init::format_ip(s_ip, ip);
  out("[net]      online at ");
  out(ip);
  init::format_ip(s_gateway, ip);
  out(", gateway ");
  out(ip);
  out("; UDP, TCP, ARP and ICMP echo\n");
  return iface->status;
}

}  // namespace signetos::user
