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
 * dma.cpp - SignetOS DMA Compartment
 *
 * The only compartment that knows physical addresses. Called once by `init`:
 * sets up virtio-blk (including the 256 KiB run-read chain) and virtio-net
 * descriptor tables and offloads, then returns bounded arena and notify views
 * to `blk` and `nic` with no access to descriptor tables or queue address
 * registers.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

#define DMA_MANIFEST(X)                                  \
  M_MMIO_OPT(X, VIRTIO_MMIO, "virtio")                   \
  M_DMA_OPT(X, DMA_ARENA, init::DMA_ARENA_BYTES)         \
  M_DMA_OPT(X, NET_ARENA, init::NET_ARENA_BYTES)         \
  M_DMA_OPT(X, NPU_ARENA, init::NPU_ARENA_BYTES)         \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)      \
  M_SERVICE(X, UART_SENTRY, "uart")
SIGNETOS_MANIFEST(DMA_MANIFEST, 64 * 1024)

// virtio-mmio (modern, version 2) registers.
constexpr size_t R_MAGIC               = 0x000;
constexpr size_t R_VERSION             = 0x004;
constexpr size_t R_DEVICE_ID           = 0x008;
constexpr size_t R_DEVICE_FEATURES     = 0x010;
constexpr size_t R_DEVICE_FEATURES_SEL = 0x014;
constexpr size_t R_DRIVER_FEATURES     = 0x020;
constexpr size_t R_DRIVER_FEATURES_SEL = 0x024;
constexpr size_t R_QUEUE_SEL           = 0x030;
constexpr size_t R_QUEUE_NUM_MAX       = 0x034;
constexpr size_t R_QUEUE_NUM           = 0x038;
constexpr size_t R_QUEUE_READY         = 0x044;
constexpr size_t R_QUEUE_NOTIFY        = 0x050;
constexpr size_t R_STATUS              = 0x070;
constexpr size_t R_QUEUE_DESC_LOW      = 0x080;
constexpr size_t R_QUEUE_DESC_HIGH     = 0x084;
constexpr size_t R_QUEUE_DRIVER_LOW    = 0x090;
constexpr size_t R_QUEUE_DRIVER_HIGH   = 0x094;
constexpr size_t R_QUEUE_DEVICE_LOW    = 0x0a0;
constexpr size_t R_QUEUE_DEVICE_HIGH   = 0x0a4;
constexpr size_t R_CONFIG              = 0x100;
constexpr size_t SLOT_MIN_BYTES        = R_CONFIG + 12;

constexpr uint32_t MAGIC_VIRT        = 0x74726976;
constexpr uint32_t VERSION_MODERN    = 2;
constexpr uint32_t DEVICE_ID_NET     = 1;
constexpr uint32_t DEVICE_ID_BLK     = 2;
constexpr uint32_t DEVICE_ID_CONSOLE = 3;

constexpr uint32_t STATUS_ACKNOWLEDGE = 1;
constexpr uint32_t STATUS_DRIVER      = 2;
constexpr uint32_t STATUS_DRIVER_OK   = 4;
constexpr uint32_t STATUS_FEATURES_OK = 8;
constexpr uint32_t STATUS_FAILED      = 128;

constexpr uint32_t FEATURE_HI_VERSION_1    = 1u << 0;
constexpr uint32_t FEATURE_LO_NET_CSUM     = 1u << 0;
constexpr uint32_t FEATURE_LO_NET_GCSUM    = 1u << 1;
constexpr uint32_t FEATURE_LO_NET_MAC      = 1u << 5;
constexpr uint32_t FEATURE_LO_NET_HOST_TSO = 1u << 11;
constexpr uint32_t FEATURE_LO_NET_CTRL_VQ  = 1u << 17;
constexpr uint32_t FEATURE_LO_NET_MQ       = 1u << 22;

struct VirtqDesc {
  uint64_t addr;
  uint32_t len;
  uint16_t flags;
  uint16_t next;
};
static_assert(sizeof(VirtqDesc) == 16);
constexpr uint16_t DESC_F_NEXT  = 1;
constexpr uint16_t DESC_F_WRITE = 2;

constexpr uint16_t CTRL_Q_SIZE = 8;
struct CtrlAvail { uint16_t flags, idx, ring[CTRL_Q_SIZE], used_event; };
struct CtrlUsedElem { uint32_t id, len; };
struct CtrlUsed { uint16_t flags, idx; CtrlUsedElem ring[CTRL_Q_SIZE]; uint16_t avail_event; };

constexpr size_t PAGE   = 4096;
constexpr size_t A_BUF  = PAGE;
constexpr size_t HEADER = A_BUF + init::DMA_BUF_HEADER;
constexpr size_t DATA   = A_BUF + init::DMA_BUF_DATA;
constexpr size_t STATUS = A_BUF + init::DMA_BUF_STATUS;
constexpr uint32_t HEADER_BYTES = 16;
static_assert(HEADER + HEADER_BYTES == DATA && DATA + init::BLK_XFER_BYTES == STATUS,
              "a request must be one run of bytes");
constexpr size_t RUN_HEADER = A_BUF + init::DMA_BUF_RUN_HEADER;
constexpr size_t RUN_DATA   = A_BUF + init::DMA_BUF_RUN_DATA;
constexpr size_t RUN_STATUS = A_BUF + init::DMA_BUF_RUN_STATUS;
static_assert(STATUS < RUN_HEADER && RUN_HEADER + HEADER_BYTES == RUN_DATA &&
                  RUN_DATA + init::BLK_RUN_BYTES == RUN_STATUS,
              "a long read must be one run of bytes too, past the short one");
static_assert(RUN_STATUS < init::DMA_ARENA_BYTES);
static_assert(init::DMA_CHAIN_READ == 0 && init::DMA_CHAIN_WRITE == 2 &&
              init::DMA_CHAIN_READ_RUN == 4);
static_assert(init::DMA_QUEUE_SIZE >= 6, "one slot per descriptor");

constexpr size_t NET_TABLE_BYTES = init::NET_QUEUE_SIZE * sizeof(VirtqDesc);
static_assert(2 * init::NET_MAX_QUEUES * NET_TABLE_BYTES <= PAGE);
static_assert(init::NET_DESC_BYTES == 2 * PAGE);
static_assert(init::NET_DESC_BYTES + init::NET_BUF_BYTES == init::NET_ARENA_BYTES);

// Page 1 of NET_DESC_BYTES holds the private virtio-net controlq.
constexpr size_t CTRL_DESC_OFF  = PAGE + 0x000;
constexpr size_t CTRL_AVAIL_OFF = PAGE + 0x100;
constexpr size_t CTRL_USED_OFF  = PAGE + 0x200;
constexpr size_t CTRL_CMD_OFF   = PAGE + 0x300;
constexpr size_t CTRL_DATA_OFF  = PAGE + 0x310;
constexpr size_t CTRL_ACK_OFF   = PAGE + 0x320;

Capability s_gate_invoke = nullptr;
Capability s_uart = nullptr;
bool s_called = false;

inline void fence() { __asm__ volatile("fence rw, rw" ::: "memory"); }
void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }

constexpr uint32_t RESET_SPIN_LIMIT = 1'000'000;

bool reset_device(volatile uint32_t* r) {
  r[R_STATUS / 4] = 0;
  for (uint32_t i = 0; i < RESET_SPIN_LIMIT; ++i) {
    if (r[R_STATUS / 4] == 0) return true;
  }
  return false;
}

Capability find_device(Capability window, uint64_t slot_bytes, uint32_t count,
                       uint32_t device_id, uint32_t* out_slot) {
  if (!capability_is_valid(window) || sealing::is_sealed(window) ||
      !capability_has_perms(window, perms::Load | perms::Store) ||
      slot_bytes < SLOT_MIN_BYTES) {
    return nullptr;
  }
  const uint64_t base = capability_get_base(window);
  const uint64_t len = capability_get_length(window);
  const uint64_t max_slots = len / slot_bytes;
  for (uint32_t slot = 0; slot < count && slot < max_slots; ++slot) {
    const uint64_t off = static_cast<uint64_t>(slot) * slot_bytes;
    Capability c = capability_set_bounds(
        capability_set_address(window, base + off), slot_bytes);
    if (!capability_is_valid(c) || capability_get_base(c) != base + off ||
        capability_get_length(c) != slot_bytes) {
      continue;
    }
    const auto* r = reinterpret_cast<const volatile uint32_t*>(c);
    if (r[R_MAGIC / 4] == MAGIC_VIRT && r[R_DEVICE_ID / 4] == device_id) {
      if (r[R_VERSION / 4] != VERSION_MODERN) {
        out("[dma]      virtio device has legacy transport only; pass -global virtio-mmio.force-legacy=false\n");
        continue;
      }
      *out_slot = slot;
      return c;
    }
  }
  return nullptr;
}

void set_desc(volatile VirtqDesc* d, uint64_t addr, uint64_t len,
              uint16_t flags, uint16_t next) {
  d->addr = addr;
  d->len = static_cast<uint32_t>(len);
  d->flags = flags;
  d->next = next;
}

bool negotiate(volatile uint32_t* r, uint32_t want_lo, uint32_t* got_lo) {
  if (!reset_device(r)) {
    return false;
  }
  r[R_STATUS / 4] = STATUS_ACKNOWLEDGE;
  r[R_STATUS / 4] = STATUS_ACKNOWLEDGE | STATUS_DRIVER;
  r[R_DEVICE_FEATURES_SEL / 4] = 1;
  if ((r[R_DEVICE_FEATURES / 4] & FEATURE_HI_VERSION_1) == 0) {
    r[R_STATUS / 4] = STATUS_FAILED;
    return false;
  }
  r[R_DEVICE_FEATURES_SEL / 4] = 0;
  uint32_t lo = r[R_DEVICE_FEATURES / 4] & want_lo;
  if ((lo & FEATURE_LO_NET_CSUM) == 0) lo &= ~FEATURE_LO_NET_HOST_TSO;
  if ((lo & FEATURE_LO_NET_CTRL_VQ) == 0) lo &= ~FEATURE_LO_NET_MQ;
  *got_lo = lo;
  r[R_DRIVER_FEATURES_SEL / 4] = 0;
  r[R_DRIVER_FEATURES / 4] = lo;
  r[R_DRIVER_FEATURES_SEL / 4] = 1;
  r[R_DRIVER_FEATURES / 4] = FEATURE_HI_VERSION_1;
  r[R_STATUS / 4] = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
  if ((r[R_STATUS / 4] & STATUS_FEATURES_OK) == 0) {
    r[R_STATUS / 4] = STATUS_FAILED;
    return false;
  }
  return true;
}

bool setup_queue(volatile uint32_t* r, uint16_t q, uint16_t size,
                 uint64_t desc, uint64_t avail, uint64_t used) {
  r[R_QUEUE_SEL / 4] = q;
  if (r[R_QUEUE_NUM_MAX / 4] < size || r[R_QUEUE_READY / 4] != 0) {
    r[R_STATUS / 4] = STATUS_FAILED;
    return false;
  }
  r[R_QUEUE_NUM / 4] = size;
  r[R_QUEUE_DESC_LOW / 4] = static_cast<uint32_t>(desc);
  r[R_QUEUE_DESC_HIGH / 4] = static_cast<uint32_t>(desc >> 32);
  r[R_QUEUE_DRIVER_LOW / 4] = static_cast<uint32_t>(avail);
  r[R_QUEUE_DRIVER_HIGH / 4] = static_cast<uint32_t>(avail >> 32);
  r[R_QUEUE_DEVICE_LOW / 4] = static_cast<uint32_t>(used);
  r[R_QUEUE_DEVICE_HIGH / 4] = static_cast<uint32_t>(used >> 32);
  fence();
  r[R_QUEUE_READY / 4] = 1;
  return true;
}

void driver_ok(volatile uint32_t* r) {
  r[R_STATUS / 4] = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK |
                    STATUS_DRIVER_OK;
}

uint64_t take_arena(Capability arena, size_t bytes, volatile uint8_t** out) {
  *out = nullptr;
  if (!capability_is_valid(arena) ||
      !capability_has_perms(arena, perms::Load | perms::Store) ||
      capability_get_length(arena) < bytes) {
    return 0;
  }
  auto* p = reinterpret_cast<volatile uint8_t*>(
      capability_set_address(arena, capability_get_base(arena)));
  const uint64_t pa = *reinterpret_cast<volatile uint64_t*>(p);
  if (pa == 0 || (pa & (PAGE - 1)) != 0 || bytes > ~0ULL - pa) return 0;
  auto* w = reinterpret_cast<volatile uint64_t*>(p);
  for (size_t i = 0; i < bytes / 8; ++i) w[i] = 0;
  *out = p;
  return pa;
}

bool driver_views(Capability arena, size_t desc_bytes, size_t arena_bytes,
                  Capability dev, Capability* out_buf, Capability* out_notify) {
  const uint64_t arena_base = capability_get_base(arena);
  const uint64_t dev_base = capability_get_base(dev);
  Capability buf = capability_set_bounds(
      capability_set_address(arena, arena_base + desc_bytes),
      arena_bytes - desc_bytes);
  Capability notify = capability_set_bounds(
      capability_set_address(dev, dev_base + init::DMA_NOTIFY_BASE),
      init::DMA_NOTIFY_BYTES);
  if (!capability_is_valid(buf) || !capability_is_valid(notify) ||
      capability_get_base(buf) != arena_base + desc_bytes ||
      capability_get_length(buf) != arena_bytes - desc_bytes ||
      capability_get_base(notify) != dev_base + init::DMA_NOTIFY_BASE ||
      capability_get_length(notify) != init::DMA_NOTIFY_BYTES) {
    return false;
  }
  *out_buf = capability_and_perms(buf, perms::Load | perms::Store);
  *out_notify = capability_and_perms(notify, perms::Load | perms::Store);
  return true;
}

void setup_blk(init::DmaInterface* iface, Capability window) {
  volatile uint8_t* bytes = nullptr;
  Capability arena = rw_table()[SLOT_DMA_ARENA];
  const uint64_t pa = take_arena(arena, init::DMA_ARENA_BYTES, &bytes);
  if (pa == 0) {
    out("[dma]      no DMA arena; block device disabled\n");
    return;
  }
  uint32_t slot = 0;
  Capability dev = find_device(window, iface->virtio_slot_bytes,
                               iface->virtio_count, DEVICE_ID_BLK, &slot);
  if (!capability_is_valid(dev)) {
    out("[dma]      no virtio-blk device found; block device disabled\n");
    return;
  }
  auto* regs = reinterpret_cast<volatile uint32_t*>(dev);
  uint32_t lo = 0;
  auto* table = reinterpret_cast<volatile VirtqDesc*>(bytes);
  if (!negotiate(regs, 0, &lo)) {
    out("[dma]      virtio-blk refused initialisation; block device disabled\n");
    return;
  }
  set_desc(&table[0], pa + HEADER, HEADER_BYTES, DESC_F_NEXT, 1);
  set_desc(&table[1], pa + DATA, init::BLK_XFER_BYTES + 1, DESC_F_WRITE, 0);
  set_desc(&table[2], pa + HEADER, HEADER_BYTES + init::BLK_XFER_BYTES, DESC_F_NEXT, 3);
  set_desc(&table[3], pa + STATUS, 1, DESC_F_WRITE, 0);
  set_desc(&table[4], pa + RUN_HEADER, HEADER_BYTES, DESC_F_NEXT, 5);
  set_desc(&table[5], pa + RUN_DATA, init::BLK_RUN_BYTES + 1, DESC_F_WRITE, 0);
  if (!setup_queue(regs, 0, init::DMA_QUEUE_SIZE, pa,
                   pa + A_BUF + init::DMA_BUF_AVAIL,
                   pa + A_BUF + init::DMA_BUF_USED)) {
    if (!reset_device(regs)) iface->status = init::BLK_BUSY;
    out("[dma]      virtio-blk queue setup failed; block device disabled\n");
    return;
  }
  driver_ok(regs);
  Capability buf = nullptr, notify = nullptr;
  if (!driver_views(arena, PAGE, init::DMA_ARENA_BYTES, dev, &buf, &notify)) {
    if (!reset_device(regs)) iface->status = init::BLK_BUSY;
    out("[dma]      could not bound views for blk; block device disabled\n");
    return;
  }
  iface->buf = buf;
  iface->notify = notify;
  iface->capacity_sectors = static_cast<uint64_t>(regs[R_CONFIG / 4]) |
                            (static_cast<uint64_t>(regs[R_CONFIG / 4 + 1]) << 32);
  iface->slot = slot;
  iface->status = init::BLK_OK;
  out("[dma]      virtio-blk queue fixed to the DMA arena\n");
}

bool set_mq_pairs(volatile uint32_t* regs, volatile uint8_t* bytes, uint64_t pa,
                  uint16_t ctrl_q, uint16_t pairs) {
  auto* desc = reinterpret_cast<volatile VirtqDesc*>(bytes + CTRL_DESC_OFF);
  auto* av = reinterpret_cast<volatile CtrlAvail*>(bytes + CTRL_AVAIL_OFF);
  auto* us = reinterpret_cast<volatile CtrlUsed*>(bytes + CTRL_USED_OFF);
  volatile uint8_t* cmd = bytes + CTRL_CMD_OFF;
  volatile uint16_t* data = reinterpret_cast<volatile uint16_t*>(bytes + CTRL_DATA_OFF);
  volatile uint8_t* ack = bytes + CTRL_ACK_OFF;

  cmd[0] = 4;  // VIRTIO_NET_CTRL_MQ
  cmd[1] = 0;  // VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET
  *data = pairs;
  *ack = 0xff;
  set_desc(&desc[0], pa + CTRL_CMD_OFF, 2, DESC_F_NEXT, 1);
  set_desc(&desc[1], pa + CTRL_DATA_OFF, 2, DESC_F_NEXT, 2);
  set_desc(&desc[2], pa + CTRL_ACK_OFF, 1, DESC_F_WRITE, 0);
  av->ring[0] = 0;
  fence();
  av->idx = 1;
  fence();
  regs[R_QUEUE_NOTIFY / 4] = ctrl_q;
  for (uint32_t spin = 0; spin < 1'000'000; ++spin) {
    fence();
    if (us->idx != 0) return *ack == 0;
  }
  return false;
}

void setup_net(init::DmaInterface* iface, Capability window) {
  volatile uint8_t* bytes = nullptr;
  Capability arena = rw_table()[SLOT_NET_ARENA];
  const uint64_t pa = take_arena(arena, init::NET_ARENA_BYTES, &bytes);
  if (pa == 0) {
    out("[dma]      no NIC arena; network device disabled\n");
    return;
  }
  uint32_t slot = 0;
  Capability dev = find_device(window, iface->virtio_slot_bytes,
                               iface->virtio_count, DEVICE_ID_NET, &slot);
  if (!capability_is_valid(dev)) {
    out("[dma]      no virtio-net device found; network device disabled\n");
    return;
  }
  auto* regs = reinterpret_cast<volatile uint32_t*>(dev);
  uint32_t lo = 0;
  const uint32_t want = FEATURE_LO_NET_MAC | FEATURE_LO_NET_CSUM |
                        FEATURE_LO_NET_GCSUM | FEATURE_LO_NET_HOST_TSO |
                        FEATURE_LO_NET_CTRL_VQ | FEATURE_LO_NET_MQ;
  if (!negotiate(regs, want, &lo)) {
    out("[dma]      virtio-net refused initialisation; network device disabled\n");
    return;
  }

  const auto* cfg = reinterpret_cast<const volatile uint8_t*>(regs) + R_CONFIG;
  uint16_t max_pairs = 1;
  if ((lo & FEATURE_LO_NET_MQ) != 0) {
    max_pairs = static_cast<uint16_t>(cfg[8] | (static_cast<uint16_t>(cfg[9]) << 8));
    if (max_pairs == 0) max_pairs = 1;
  }
  uint32_t queues = max_pairs;
  if (queues > init::NET_MAX_QUEUES) queues = init::NET_MAX_QUEUES;

  for (uint32_t q = 0; q < queues; ++q) {
    const size_t qp_off = init::NET_DESC_BYTES + q * init::NET_QP_BYTES;
    auto* rx_table = reinterpret_cast<volatile VirtqDesc*>(
        bytes + (2 * q) * NET_TABLE_BYTES);
    auto* tx_table = reinterpret_cast<volatile VirtqDesc*>(
        bytes + (2 * q + 1) * NET_TABLE_BYTES);
    for (uint16_t i = 0; i < init::NET_QUEUE_SIZE; ++i) {
      set_desc(&rx_table[i],
               pa + qp_off + init::NET_QP_RX_SLOTS + i * init::NET_SLOT_BYTES,
               init::NET_SLOT_BYTES, DESC_F_WRITE, 0);
      if (i < init::NET_TX_STD_SLOTS) {
        set_desc(&tx_table[i],
                 pa + qp_off + init::NET_QP_TX_STD_SLOTS + i * init::NET_SLOT_BYTES,
                 init::NET_HDR_BYTES + init::NIC_FRAME_MAX, 0, 0);
      } else {
        const uint16_t ti = static_cast<uint16_t>(i - init::NET_TX_STD_SLOTS);
        set_desc(&tx_table[i],
                 pa + qp_off + init::NET_QP_TX_TSO_SLOTS + ti * init::NET_TSO_SLOT_BYTES,
                 init::NET_HDR_BYTES + init::NIC_FRAME_TSO_MAX, 0, 0);
      }
    }
    if (!setup_queue(regs, static_cast<uint16_t>(2 * q), init::NET_QUEUE_SIZE,
                     pa + (2 * q) * NET_TABLE_BYTES,
                     pa + qp_off + init::NET_QP_RX_AVAIL,
                     pa + qp_off + init::NET_QP_RX_USED) ||
        !setup_queue(regs, static_cast<uint16_t>(2 * q + 1), init::NET_QUEUE_SIZE,
                     pa + (2 * q + 1) * NET_TABLE_BYTES,
                     pa + qp_off + init::NET_QP_TX_AVAIL,
                     pa + qp_off + init::NET_QP_TX_USED)) {
      if (!reset_device(regs)) iface->net_status = init::NIC_BUSY;
      out("[dma]      virtio-net queue setup failed; network device disabled\n");
      return;
    }
  }

  const bool ctrl_valid = max_pairs > 0 && max_pairs < 0x8000;
  const uint16_t ctrl_q = ctrl_valid ? static_cast<uint16_t>(2 * max_pairs) : 0;
  bool ctrl_ready = false;
  if (queues > 1 && ctrl_valid && (lo & FEATURE_LO_NET_CTRL_VQ) != 0) {
    ctrl_ready = setup_queue(regs, ctrl_q, CTRL_Q_SIZE, pa + CTRL_DESC_OFF,
                             pa + CTRL_AVAIL_OFF, pa + CTRL_USED_OFF);
    if (!ctrl_ready) {
      // `setup_queue` wrote STATUS_FAILED; do not proceed to DRIVER_OK with a
      // failed status bit.
      if (!reset_device(regs)) iface->net_status = init::NIC_BUSY;
      out("[dma]      virtio-net control queue setup failed; network device disabled\n");
      return;
    }
  } else if (queues > 1) {
    queues = 1;
  }

  const uint8_t fallback[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
  for (size_t i = 0; i < 6; ++i) {
    iface->mac[i] = (lo & FEATURE_LO_NET_MAC) != 0 ? cfg[i] : fallback[i];
  }
  driver_ok(regs);

  if (queues > 1 && (!ctrl_ready || !set_mq_pairs(regs, bytes, pa, ctrl_q,
                                                  static_cast<uint16_t>(queues)))) {
    queues = 1;
  }

  Capability buf = nullptr, notify = nullptr;
  if (!driver_views(arena, init::NET_DESC_BYTES, init::NET_ARENA_BYTES, dev,
                    &buf, &notify)) {
    if (!reset_device(regs)) iface->net_status = init::NIC_BUSY;
    out("[dma]      could not bound views for nic; network device disabled\n");
    return;
  }
  uint32_t feats = 0;
  if ((lo & FEATURE_LO_NET_CSUM) != 0) feats |= init::NIC_FEAT_CSUM;
  if ((lo & FEATURE_LO_NET_GCSUM) != 0) feats |= init::NIC_FEAT_GUEST_CSUM;
  if ((lo & FEATURE_LO_NET_HOST_TSO) != 0) feats |= init::NIC_FEAT_TSO4;

  iface->net_buf = buf;
  iface->net_notify = notify;
  iface->net_slot = slot;
  iface->net_features = feats;
  iface->net_queues = queues;
  iface->net_status = init::NIC_OK;
  out("[dma]      virtio-net queues fixed to the NIC arena\n");
}

void setup_npu(init::DmaInterface* iface, Capability window) {
  volatile uint8_t* bytes = nullptr;
  Capability arena = rw_table()[SLOT_NPU_ARENA];
  const uint64_t pa = take_arena(arena, init::NPU_ARENA_BYTES, &bytes);
  if (pa == 0) {
    return;
  }
  uint32_t slot = 0;
  Capability dev = find_device(window, iface->virtio_slot_bytes,
                               iface->virtio_count, DEVICE_ID_CONSOLE, &slot);
  if (!capability_is_valid(dev)) {
    return;
  }
  auto* regs = reinterpret_cast<volatile uint32_t*>(dev);
  uint32_t lo = 0;
  // Negotiate single-port mode (F_MULTIPORT = 0): queue 0 = RX, queue 1 = TX.
  if (!negotiate(regs, 0, &lo)) {
    out("[dma]      virtio-serial refused initialisation; NPU disabled\n");
    return;
  }
  constexpr size_t NPU_TABLE_BYTES = init::NPU_QUEUE_SIZE * sizeof(VirtqDesc);
  static_assert(2 * NPU_TABLE_BYTES <= init::NPU_DESC_BYTES);
  auto* rx_table = reinterpret_cast<volatile VirtqDesc*>(bytes);
  auto* tx_table = reinterpret_cast<volatile VirtqDesc*>(bytes + NPU_TABLE_BYTES);
  const size_t buf_off = init::NPU_DESC_BYTES;
  for (uint16_t i = 0; i < init::NPU_QUEUE_SIZE; ++i) {
    set_desc(&rx_table[i],
             pa + buf_off + init::NPU_RX_SLOTS + i * init::NPU_MSG_BYTES,
             init::NPU_MSG_BYTES, DESC_F_WRITE, 0);
    set_desc(&tx_table[i],
             pa + buf_off + init::NPU_TX_SLOTS + i * init::NPU_MSG_BYTES,
             init::NPU_MSG_BYTES, 0, 0);
  }
  if (!setup_queue(regs, 0, init::NPU_QUEUE_SIZE, pa,
                   pa + buf_off + init::NPU_RX_AVAIL,
                   pa + buf_off + init::NPU_RX_USED) ||
      !setup_queue(regs, 1, init::NPU_QUEUE_SIZE, pa + NPU_TABLE_BYTES,
                   pa + buf_off + init::NPU_TX_AVAIL,
                   pa + buf_off + init::NPU_TX_USED)) {
    if (!reset_device(regs)) iface->npu_status = init::NPU_BUSY;
    out("[dma]      virtio-serial queue setup failed; NPU disabled\n");
    return;
  }
  driver_ok(regs);
  Capability buf = nullptr, notify = nullptr;
  if (!driver_views(arena, init::NPU_DESC_BYTES, init::NPU_ARENA_BYTES, dev,
                    &buf, &notify)) {
    if (!reset_device(regs)) iface->npu_status = init::NPU_BUSY;
    out("[dma]      could not bound views for npu; NPU disabled\n");
    return;
  }
  iface->npu_buf = buf;
  iface->npu_notify = notify;
  iface->npu_slot = slot;
  iface->npu_status = init::NPU_OK;
  out("[dma]      virtio-serial queues fixed to the NPU arena\n");
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("dma")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];
  if (__atomic_exchange_n(&s_called, true, __ATOMIC_ACQ_REL)) {
    return init::BLK_BAD_REQUEST;
  }
  constexpr uint64_t kIfacePerms =
      perms::Load | perms::Store | perms::StoreCapability;
  if (!capability_is_valid(arg) || sealing::is_sealed(arg) ||
      !capability_has_perms(arg, kIfacePerms) ||
      capability_get_address(arg) != capability_get_base(arg) ||
      (capability_get_address(arg) & (alignof(init::DmaInterface) - 1)) != 0 ||
      capability_get_length(arg) != sizeof(init::DmaInterface)) {
    rw[SLOT_VIRTIO_MMIO] = nullptr;
    rw[SLOT_DMA_ARENA] = nullptr;
    rw[SLOT_NET_ARENA] = nullptr;
    rw[SLOT_NPU_ARENA] = nullptr;
    return init::BLK_BAD_REQUEST;
  }
  auto* iface = reinterpret_cast<init::DmaInterface*>(arg);
  iface->buf = nullptr;
  iface->notify = nullptr;
  iface->net_buf = nullptr;
  iface->net_notify = nullptr;
  iface->npu_buf = nullptr;
  iface->npu_notify = nullptr;
  iface->capacity_sectors = 0;
  iface->slot = 0;
  iface->status = init::BLK_NO_DEVICE;
  iface->net_slot = 0;
  iface->net_features = 0;
  iface->net_queues = 0;
  iface->net_status = init::NIC_NO_DEVICE;
  iface->npu_slot = 0;
  iface->npu_status = init::NPU_NO_DEVICE;
  for (uint8_t& b : iface->mac) b = 0;

  const Capability window = rw[SLOT_VIRTIO_MMIO];
  setup_blk(iface, window);
  setup_net(iface, window);
  setup_npu(iface, window);

  // Scrub raw MMIO and DMA arena capabilities now that descriptors are fixed.
  rw[SLOT_VIRTIO_MMIO] = nullptr;
  rw[SLOT_DMA_ARENA] = nullptr;
  rw[SLOT_NET_ARENA] = nullptr;
  rw[SLOT_NPU_ARENA] = nullptr;
  return iface->status;
}

}  // namespace signetos::user
