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
 * nic.cpp - SignetOS PoC virtio-net Driver Compartment
 *
 * Drives one virtio-net device configured by `dma` (boot/dma.cpp): per-queue
 * 64-slot RX/TX rings (48 standard + 16 TSO TX slots), batched send/recv,
 * checksum/TSO offloads, and no access to physical addresses or descriptor
 * tables. Only `net` holds `nic.send` and `nic.recv`.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

#define NIC_MANIFEST(X)                                  \
  M_SYSCALL(X, SYS_SENTRY, sentry)                       \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)      \
  M_SERVICE(X, UART_SENTRY, "uart")                      \
  M_SERVICE_OPT(X, LOCK_WAIT, "sched.lock_wait")         \
  M_SERVICE_OPT(X, LOCK_WAKE, "sched.lock_wake")
SIGNETOS_MANIFEST(NIC_MANIFEST, 64 * 1024)

constexpr size_t R_QUEUE_NOTIFY     = init::DMA_NOTIFY_QUEUE;
constexpr size_t R_INTERRUPT_STATUS = init::DMA_NOTIFY_IRQ_STATUS;
constexpr size_t R_INTERRUPT_ACK    = init::DMA_NOTIFY_IRQ_ACK;

constexpr uint16_t QUEUE_SIZE = init::NET_QUEUE_SIZE;
static_assert(QUEUE_SIZE == 64);
constexpr uint16_t AVAIL_F_NO_INTERRUPT = 1;

constexpr uint8_t VHDR_F_NEEDS_CSUM = 1;
constexpr uint8_t VHDR_F_DATA_VALID = 2;
constexpr uint8_t VHDR_GSO_NONE     = 0;
constexpr uint8_t VHDR_GSO_TCPV4    = 1;

struct VirtqAvail {
  uint16_t flags, idx, ring[QUEUE_SIZE], used_event;
};
struct VirtqUsedElem {
  uint32_t id, len;
};
struct VirtqUsed {
  uint16_t flags, idx;
  VirtqUsedElem ring[QUEUE_SIZE];
  uint16_t avail_event;
};
static_assert(init::NET_QP_RX_AVAIL + sizeof(VirtqAvail) <= init::NET_QP_RX_USED);
static_assert(init::NET_QP_RX_USED + sizeof(VirtqUsed) <= init::NET_QP_TX_AVAIL);
static_assert(init::NET_QP_TX_AVAIL + sizeof(VirtqAvail) <= init::NET_QP_TX_USED);
static_assert(init::NET_QP_TX_USED + sizeof(VirtqUsed) <= init::NET_QP_RX_SLOTS);

constexpr size_t HDR = init::NET_HDR_BYTES;
constexpr uint64_t STD_MASK = (1ULL << init::NET_TX_STD_SLOTS) - 1;
constexpr uint64_t TSO_MASK = ~STD_MASK;

struct QueueState {
  uint64_t rx_lock;
  uint64_t tx_lock;
  uint16_t rx_last_used;
  uint16_t tx_last_used;
  uint64_t tx_free;
  uint16_t tx_prev_len[QUEUE_SIZE];
};

Capability s_gate_invoke = nullptr;
Capability s_uart = nullptr;
Capability s_lock_wait = nullptr;
Capability s_lock_wake = nullptr;
Capability s_irq_wait = nullptr;

volatile uint32_t* s_notify = nullptr;
uint8_t* s_buf = nullptr;
uint8_t s_mac[6];
uint32_t s_slot = 0;
uint32_t s_features = 0;
uint32_t s_queues = 0;
bool s_present = false;
bool s_first_call_done = false;
QueueState s_q[init::NET_MAX_QUEUES];
uint64_t s_rx_frames = 0, s_tx_frames = 0, s_rx_bad = 0;

inline void fence() { __asm__ volatile("fence rw, rw" ::: "memory"); }
inline uint32_t reg_read(size_t off) { return s_notify[off / 4]; }
inline void reg_write(size_t off, uint32_t v) { s_notify[off / 4] = v; }

void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_gate_invoke, s_uart, p, v, s);
}

inline uint8_t* qp_base(uint32_t q) { return s_buf + q * init::NET_QP_BYTES; }
inline volatile VirtqAvail* rx_avail(uint32_t q) {
  return reinterpret_cast<volatile VirtqAvail*>(qp_base(q) + init::NET_QP_RX_AVAIL);
}
inline volatile VirtqUsed* rx_used(uint32_t q) {
  return reinterpret_cast<volatile VirtqUsed*>(qp_base(q) + init::NET_QP_RX_USED);
}
inline volatile VirtqAvail* tx_avail(uint32_t q) {
  return reinterpret_cast<volatile VirtqAvail*>(qp_base(q) + init::NET_QP_TX_AVAIL);
}
inline volatile VirtqUsed* tx_used(uint32_t q) {
  return reinterpret_cast<volatile VirtqUsed*>(qp_base(q) + init::NET_QP_TX_USED);
}
inline uint8_t* rx_slot(uint32_t q, uint16_t i) {
  return qp_base(q) + init::NET_QP_RX_SLOTS + i * init::NET_SLOT_BYTES;
}
inline uint8_t* tx_slot(uint32_t q, uint16_t i) {
  if (i < init::NET_TX_STD_SLOTS) {
    return qp_base(q) + init::NET_QP_TX_STD_SLOTS + i * init::NET_SLOT_BYTES;
  }
  return qp_base(q) + init::NET_QP_TX_TSO_SLOTS +
         (i - init::NET_TX_STD_SLOTS) * init::NET_TSO_SLOT_BYTES;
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

void zero_bytes_fast(uint8_t* dst, size_t n) {
  size_t i = 0;
  if ((capability_get_address(reinterpret_cast<Capability>(dst)) & 7) == 0) {
    for (; i + 8 <= n; i += 8) *reinterpret_cast<uint64_t*>(dst + i) = 0;
  }
  for (; i < n; ++i) dst[i] = 0;
}

uint64_t room(Capability cap) {
  const uint64_t base = capability_get_base(cap);
  const uint64_t end = base + capability_get_length(cap);
  const uint64_t addr = capability_get_address(cap);
  return (addr < base || addr > end) ? 0 : end - addr;
}

bool buffer_ok(Capability buf, uint64_t need, uint64_t bytes) {
  return capability_is_valid(buf) && !sealing::is_sealed(buf) &&
         capability_has_perms(buf, need) && room(buf) >= bytes;
}

void post_rx(uint32_t q, uint16_t slot) {
  volatile VirtqAvail* av = rx_avail(q);
  av->ring[av->idx & (QUEUE_SIZE - 1)] = slot;
  fence();
  av->idx = static_cast<uint16_t>(av->idx + 1);
}

void reap_tx(uint32_t q) {
  QueueState& st = s_q[q];
  volatile VirtqUsed* us = tx_used(q);
  fence();
  while (st.tx_last_used != us->idx) {
    const uint32_t id = us->ring[st.tx_last_used & (QUEUE_SIZE - 1)].id;
    if (id < QUEUE_SIZE) st.tx_free |= (1ULL << id);
    st.tx_last_used = static_cast<uint16_t>(st.tx_last_used + 1);
  }
}

void write_vhdr(uint8_t* h, uint32_t flags) {
  for (size_t i = 0; i < HDR; ++i) h[i] = 0;
  if ((flags & init::NIC_PKT_TSO4) != 0 && (s_features & init::NIC_FEAT_TSO4) != 0) {
    h[0] = VHDR_F_NEEDS_CSUM;
    h[1] = VHDR_GSO_TCPV4;
    h[2] = 54;  h[3] = 0;                         // hdr_len = 14 + 20 + 20
    h[4] = init::NET_TCP_MSS & 0xff;
    h[5] = init::NET_TCP_MSS >> 8;                // gso_size = 1460
    h[6] = 34;  h[7] = 0;                         // csum_start = 14 + 20
    h[8] = 16;  h[9] = 0;                         // csum_offset = TCP csum
  } else if ((flags & init::NIC_PKT_CSUM_TCP) != 0 &&
             (s_features & init::NIC_FEAT_CSUM) != 0) {
    h[0] = VHDR_F_NEEDS_CSUM;
    h[1] = VHDR_GSO_NONE;
    h[6] = 34;  h[7] = 0;
    h[8] = 16;  h[9] = 0;
  } else if ((flags & init::NIC_PKT_CSUM_UDP) != 0 &&
             (s_features & init::NIC_FEAT_CSUM) != 0) {
    h[0] = VHDR_F_NEEDS_CSUM;
    h[1] = VHDR_GSO_NONE;
    h[6] = 34;  h[7] = 0;
    h[8] = 6;   h[9] = 0;
  }
}

uint32_t pull_rx_batch(uint32_t q, init::NicPktDesc* descs, uint8_t* dst,
                       uint64_t data_room, uint32_t max_count) {
  QueueState& st = s_q[q];
  volatile VirtqUsed* us = rx_used(q);
  volatile VirtqAvail* av = rx_avail(q);
  uint32_t got = 0;
  uint64_t off = 0;
  uint16_t av_idx = av->idx;
  uint32_t reposted = 0;

  fence();
  while (got < max_count && st.rx_last_used != us->idx &&
         off + init::NIC_FRAME_MAX <= data_room) {
    const VirtqUsedElem e = {us->ring[st.rx_last_used & (QUEUE_SIZE - 1)].id,
                             us->ring[st.rx_last_used & (QUEUE_SIZE - 1)].len};
    st.rx_last_used = static_cast<uint16_t>(st.rx_last_used + 1);
    fence();
    if (e.id >= QUEUE_SIZE) {
      __atomic_fetch_add(&s_rx_bad, uint64_t{1}, __ATOMIC_RELAXED);
      continue;
    }
    const uint16_t slot = static_cast<uint16_t>(e.id);
    const uint8_t* src = rx_slot(q, slot);
    const uint8_t vflags = src[0];
    uint64_t n = e.len > HDR ? e.len - HDR : 0;
    if (n > init::NET_SLOT_BYTES - HDR) n = 0;
    if (n >= init::NIC_FRAME_MIN) {
      if (n > init::NIC_FRAME_MAX) n = init::NIC_FRAME_MAX;
      copy_bytes(dst + off, src + HDR, n);
      descs[got].offset = static_cast<uint32_t>(off);
      descs[got].len = static_cast<uint32_t>(n);
      descs[got].flags = ((s_features & init::NIC_FEAT_GUEST_CSUM) != 0 &&
                          (vflags & (VHDR_F_NEEDS_CSUM | VHDR_F_DATA_VALID)) != 0)
                             ? init::NIC_PKT_CSUM_OK
                             : 0;
      descs[got].pad_ = 0;
      got += 1;
      off = (off + n + 15) & ~uint64_t{15};
    } else {
      __atomic_fetch_add(&s_rx_bad, uint64_t{1}, __ATOMIC_RELAXED);
    }
    av->ring[av_idx & (QUEUE_SIZE - 1)] = slot;
    av_idx = static_cast<uint16_t>(av_idx + 1);
    reposted += 1;
  }
  if (reposted > 0) {
    fence();
    av->idx = av_idx;
    fence();
    reg_write(R_QUEUE_NOTIFY, 2 * q);
  }
  if (got > 0) __atomic_fetch_add(&s_rx_frames, uint64_t{got}, __ATOMIC_RELAXED);
  return got;
}

void ack_device() {
  const uint32_t pending = reg_read(R_INTERRUPT_STATUS);
  if (pending != 0) reg_write(R_INTERRUPT_ACK, pending);
}

}  // namespace

SIGNETOS_FAULT_HANDLER compartment_error_handler(
    ::signetos::fault::ErrorState* state) {
  const Capability* t = rw_table();
  const uint64_t me = self_tid();
  for (uint32_t q = 0; q < init::NET_MAX_QUEUES; ++q) {
    if ((__atomic_load_n(&s_q[q].rx_lock, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS) == me) {
      unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_q[q].rx_lock);
    }
    if ((__atomic_load_n(&s_q[q].tx_lock, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS) == me) {
      unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_q[q].tx_lock);
    }
  }
  return report_fault_and_unwind("nic", *state, t[SLOT_SYS_COMP_INVOKE],
                                 t[SLOT_UART_SENTRY]);
}

extern "C" int64_t nic_send_entry(uint64_t queue, Capability descs_cap,
                                  Capability data_cap, uint64_t count) {
  if (!s_present) return init::NIC_NO_DEVICE;
  if (queue >= s_queues || count == 0 || count > init::NIC_BATCH_MAX) {
    return init::NIC_BAD_REQUEST;
  }
  if (!buffer_ok(descs_cap, perms::Load, count * sizeof(init::NicPktDesc)) ||
      !buffer_ok(data_cap, perms::Load, init::NIC_FRAME_MIN)) {
    return init::NIC_BAD_REQUEST;
  }
  const uint64_t data_room = room(data_cap);
  const auto* in_descs = static_cast<const init::NicPktDesc*>(descs_cap);
  init::NicPktDesc local[init::NIC_BATCH_MAX];
  for (uint64_t i = 0; i < count; ++i) {
    local[i] = in_descs[i];
    const bool tso = (local[i].flags & init::NIC_PKT_TSO4) != 0;
    if (tso) {
      if ((s_features & init::NIC_FEAT_TSO4) == 0 ||
          local[i].len != init::NIC_FRAME_TSO_MAX) {
        return init::NIC_BAD_REQUEST;
      }
    } else if (local[i].len > init::NIC_FRAME_MAX) {
      return init::NIC_TOO_LARGE;
    } else if (local[i].len < init::NIC_FRAME_MIN) {
      return init::NIC_BAD_REQUEST;
    }
    if (uint64_t{local[i].offset} + local[i].len > data_room) {
      return init::NIC_BAD_REQUEST;
    }
  }

  const uint32_t q = static_cast<uint32_t>(queue);
  QueueState& st = s_q[q];
  const int64_t taken = lock(s_gate_invoke, s_lock_wait, &st.tx_lock);
  if (taken != init::SCHED_OK && taken != init::SCHED_OWNER_DEAD) {
    return init::NIC_BUSY;
  }
  reap_tx(q);
  volatile VirtqAvail* av = tx_avail(q);
  uint16_t av_idx = av->idx;
  const auto* src_base = static_cast<const uint8_t*>(data_cap);
  uint32_t sent = 0;

  for (uint64_t i = 0; i < count; ++i) {
    const bool tso = (local[i].flags & init::NIC_PKT_TSO4) != 0;
    const uint64_t pool = st.tx_free & (tso ? TSO_MASK : STD_MASK);
    if (pool == 0) break;
    const uint16_t slot = static_cast<uint16_t>(__builtin_ctzll(pool));
    st.tx_free &= ~(1ULL << slot);
    uint8_t* dst = tx_slot(q, slot);
    write_vhdr(dst, local[i].flags);
    copy_bytes(dst + HDR, src_base + local[i].offset, local[i].len);
    if (!tso && local[i].len < st.tx_prev_len[slot]) {
      zero_bytes_fast(dst + HDR + local[i].len, st.tx_prev_len[slot] - local[i].len);
    }
    st.tx_prev_len[slot] = static_cast<uint16_t>(local[i].len);
    av->ring[av_idx & (QUEUE_SIZE - 1)] = slot;
    av_idx = static_cast<uint16_t>(av_idx + 1);
    sent += 1;
  }
  if (sent > 0) {
    fence();
    av->idx = av_idx;
    fence();
    reg_write(R_QUEUE_NOTIFY, 2 * q + 1);
    __atomic_fetch_add(&s_tx_frames, uint64_t{sent}, __ATOMIC_RELAXED);
  }
  unlock(s_gate_invoke, s_lock_wake, &st.tx_lock);
  return sent > 0 ? static_cast<int64_t>(sent) : init::NIC_BUSY;
}

extern "C" int64_t nic_recv_entry(uint64_t queue, Capability descs_cap,
                                  Capability data_cap, uint64_t max_count,
                                  uint64_t timeout_us) {
  if (!s_present) return init::NIC_NO_DEVICE;
  if (queue >= s_queues || max_count == 0 || max_count > init::NIC_BATCH_MAX) {
    return init::NIC_BAD_REQUEST;
  }
  if (!buffer_ok(descs_cap, perms::Store, max_count * sizeof(init::NicPktDesc)) ||
      !buffer_ok(data_cap, perms::Store, init::NIC_FRAME_MAX)) {
    return init::NIC_BAD_REQUEST;
  }
  const uint32_t q = static_cast<uint32_t>(queue);
  auto* descs = static_cast<init::NicPktDesc*>(descs_cap);
  auto* dst = static_cast<uint8_t*>(data_cap);
  const uint64_t data_room = room(data_cap);
  const bool sleep = capability_is_valid(s_irq_wait);

  for (;;) {
    const int64_t taken = lock(s_gate_invoke, s_lock_wait, &s_q[q].rx_lock);
    if (taken != init::SCHED_OK && taken != init::SCHED_OWNER_DEAD) {
      return init::NIC_BUSY;
    }
    const uint32_t got = pull_rx_batch(q, descs, dst, data_room,
                                       static_cast<uint32_t>(max_count));
    unlock(s_gate_invoke, s_lock_wake, &s_q[q].rx_lock);
    if (got > 0) return static_cast<int64_t>(got);
    if (!sleep || timeout_us == 0) return 0;
    const int64_t st = invoke<int64_t>(s_gate_invoke, s_irq_wait, timeout_us);
    ack_device();
    if (st != init::SCHED_OK) return 0;
  }
}

extern "C" int64_t compartment_main(Capability arg0) {
  Capability* rw = rw_table();
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];

  if (s_first_call_done) {
    if (!s_present) { out("[nic]      no device\n"); return init::NIC_NO_DEVICE; }
    out_dec("[nic]      frames: ", s_rx_frames, " in, ");
    out_dec("", s_tx_frames, " out, ");
    out_dec("", s_rx_bad, " unusable\n");
    return init::NIC_OK;
  }
  s_first_call_done = true;
  if (!capability_is_valid(arg0) || sealing::is_sealed(arg0) ||
      !capability_has_perms(arg0, perms::Load | perms::Store) ||
      capability_get_length(arg0) != sizeof(init::NicInterface)) {
    return init::NIC_BAD_REQUEST;
  }
  auto* iface = reinterpret_cast<init::NicInterface*>(arg0);
  iface->send = nullptr;
  iface->recv = nullptr;
  iface->status = init::NIC_NO_DEVICE;

  s_lock_wait = rw[SLOT_LOCK_WAIT];
  s_lock_wake = rw[SLOT_LOCK_WAKE];
  Capability buf = iface->buf;
  Capability notify = iface->notify;
  if (!capability_is_valid(buf) || !capability_has_perms(buf, perms::Load | perms::Store) ||
      capability_get_length(buf) < init::NET_BUF_BYTES ||
      !capability_is_valid(notify) || !capability_has_perms(notify, perms::Load | perms::Store) ||
      capability_get_length(notify) < init::DMA_NOTIFY_BYTES) {
    out("[nic]      no device from `dma`; network device disabled\n");
    return iface->status;
  }
  s_buf = reinterpret_cast<uint8_t*>(capability_set_address(buf, capability_get_base(buf)));
  s_notify = reinterpret_cast<volatile uint32_t*>(capability_set_address(notify, capability_get_base(notify)));
  for (size_t i = 0; i < 6; ++i) s_mac[i] = iface->mac[i];
  s_slot = iface->slot;
  s_features = iface->features;
  s_queues = (iface->queues >= 1 && iface->queues <= init::NET_MAX_QUEUES) ? iface->queues : 1;
  if (sealing::is_sealed_as(OType::EntryPoint, iface->irq_wait)) {
    s_irq_wait = iface->irq_wait;
  }

  for (uint32_t q = 0; q < s_queues; ++q) {
    s_q[q].rx_lock = 0;
    s_q[q].tx_lock = 0;
    s_q[q].rx_last_used = 0;
    s_q[q].tx_last_used = 0;
    s_q[q].tx_free = ~0ULL;
    for (uint16_t i = 0; i < QUEUE_SIZE; ++i) s_q[q].tx_prev_len[i] = 0;
    tx_avail(q)->flags = AVAIL_F_NO_INTERRUPT;
    for (uint16_t i = 0; i < QUEUE_SIZE; ++i) post_rx(q, i);
    fence();
    reg_write(R_QUEUE_NOTIFY, 2 * q);
  }
  s_present = true;

  Capability self = rw[compartment::SLOT_SELF];
  Capability gate_sentry = rw[SLOT_SYS_SENTRY];
  iface->send = mint_entry(s_gate_invoke, gate_sentry, self,
                           reinterpret_cast<const void*>(&nic_send_entry));
  iface->recv = mint_entry(s_gate_invoke, gate_sentry, self,
                           reinterpret_cast<const void*>(&nic_recv_entry));
  iface->status = init::NIC_OK;

  LineBuffer line;
  line.str("[nic]      virtio-net online in slot ");
  line.dec(s_slot);
  line.str(", ");
  line.dec(s_queues);
  line.str(" queue(s), MAC ");
  const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < 6; ++i) {
    line.put(hex[s_mac[i] >> 4]);
    line.put(hex[s_mac[i] & 0xf]);
    if (i != 5) line.put(':');
  }
  if (s_features != 0) {
    line.str(", offloads:");
    if ((s_features & init::NIC_FEAT_CSUM) != 0) line.str(" csum");
    if ((s_features & init::NIC_FEAT_GUEST_CSUM) != 0) line.str(" rxcsum");
    if ((s_features & init::NIC_FEAT_TSO4) != 0) line.str(" tso4");
  }
  line.str(capability_is_valid(s_irq_wait) ? ", interrupt driven\n" : ", polled\n");
  out(line.buf);
  return iface->status;
}

}  // namespace signetos::user
