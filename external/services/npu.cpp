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
 * npu.cpp - SignetOS Paravirtualized NPU Driver Compartment (virtio-serial)
 *
 * Drives a single-port virtio-serial device configured by `dma` (boot/dma.cpp):
 * fixed 256-byte NpuFrame RPCs over RX queue 0 and TX queue 1, with no access
 * to physical addresses, descriptor tables, files, or network.
 *
 * PER-SESSION ISOLATION
 *   Each caller receives a hardware-sealed `NpuSession` handle (`OType::SealedObject`,
 *   minted via `npu.open(mem_quota)` and revoked/wiped via `npu.close(session)`).
 *   `npu.rpc(session, req, resp)` unseals the handle with `npu`'s private TypeKey
 *   and stamps `req.session_id` itself — callers cannot forge, guess, or cross-access
 *   another compartment's host KV state. Closing a session immediately invalidates
 *   its handle and zeroes its host KV buffers.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

#define NPU_MANIFEST(X)                                  \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)                \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)            \
  M_SYSCALL(X, SYS_SENTRY, sentry)                       \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)      \
  M_SERVICE(X, UART_SENTRY, "uart")                      \
  M_SERVICE(X, NAMING_LOOKUP, "naming.lookup")           \
  M_SERVICE_OPT(X, LOCK_WAIT, "sched.lock_wait")         \
  M_SERVICE_OPT(X, LOCK_WAKE, "sched.lock_wake")
SIGNETOS_MANIFEST(NPU_MANIFEST, 64 * 1024)

constexpr size_t R_QUEUE_NOTIFY     = init::DMA_NOTIFY_QUEUE;
constexpr size_t R_INTERRUPT_STATUS = init::DMA_NOTIFY_IRQ_STATUS;
constexpr size_t R_INTERRUPT_ACK    = init::DMA_NOTIFY_IRQ_ACK;

constexpr uint16_t QUEUE_SIZE = init::NPU_QUEUE_SIZE;
static_assert(QUEUE_SIZE == 16);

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
static_assert(init::NPU_RX_AVAIL + sizeof(VirtqAvail) <= init::NPU_RX_USED);
static_assert(init::NPU_RX_USED + sizeof(VirtqUsed) <= init::NPU_TX_AVAIL);
static_assert(init::NPU_TX_AVAIL + sizeof(VirtqAvail) <= init::NPU_TX_USED);
static_assert(init::NPU_TX_USED + sizeof(VirtqUsed) <= init::NPU_RX_SLOTS);

struct alignas(16) Session {
  Capability page;
  Capability mem_quota;
  uint32_t id;
  uint32_t is_open;
};

struct alignas(16) SessionPage {
  Capability seal_hdr;  // 16-byte header reserved for `sealer`
  Session sess;
};
static_assert(sizeof(SessionPage) <= vm::PAGE_SIZE);

Capability s_self = nullptr;
Capability s_gate_invoke = nullptr;
Capability s_vm_alloc = nullptr;
Capability s_vm_dealloc = nullptr;
Capability s_uart = nullptr;
Capability s_lock_wait = nullptr;
Capability s_lock_wake = nullptr;
Capability s_irq_wait = nullptr;

Capability s_seal_mint = nullptr;
Capability s_seal_seal = nullptr;
Capability s_seal_unseal = nullptr;
Capability s_type_key = nullptr;
alignas(16) uint8_t s_type_record[16];

volatile uint32_t* s_notify = nullptr;
uint8_t* s_buf = nullptr;
uint32_t s_slot = 0;
bool s_present = false;
bool s_inited = false;

uint64_t s_lock = 0;
uint32_t s_seq = 0;
uint16_t s_rx_last_used = 0;
uint16_t s_tx_last_used = 0;
uint16_t s_tx_next = 0;

uint8_t s_rx_ring[1024];
uint32_t s_rx_head = 0;
uint32_t s_rx_tail = 0;

inline void fence() { __asm__ volatile("fence rw, rw" ::: "memory"); }
inline uint32_t reg_read(size_t off) { return s_notify[off / 4]; }
inline void reg_write(size_t off, uint32_t v) { s_notify[off / 4] = v; }

inline volatile VirtqAvail* rx_avail() {
  return reinterpret_cast<volatile VirtqAvail*>(s_buf + init::NPU_RX_AVAIL);
}
inline volatile VirtqUsed* rx_used() {
  return reinterpret_cast<volatile VirtqUsed*>(s_buf + init::NPU_RX_USED);
}
inline volatile VirtqAvail* tx_avail() {
  return reinterpret_cast<volatile VirtqAvail*>(s_buf + init::NPU_TX_AVAIL);
}
inline volatile VirtqUsed* tx_used() {
  return reinterpret_cast<volatile VirtqUsed*>(s_buf + init::NPU_TX_USED);
}
inline uint8_t* rx_slot(uint16_t i) {
  return s_buf + init::NPU_RX_SLOTS + i * init::NPU_MSG_BYTES;
}
inline uint8_t* tx_slot(uint16_t i) {
  return s_buf + init::NPU_TX_SLOTS + i * init::NPU_MSG_BYTES;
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

void copy_bytes(uint8_t* dst, const uint8_t* src, size_t n) {
  for (size_t i = 0; i < n; ++i) dst[i] = src[i];
}

void zero_mem(void* dst, size_t n) {
  auto* volatile d = static_cast<volatile uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

Capability vm_alloc_page(Capability quota) {
  using FnAlloc = decltype(&sys_vm_allocate);
  return syscall::call<FnAlloc>(s_gate_invoke, s_vm_alloc, s_self, quota,
                                vm::PAGE_SIZE, 0);
}

void vm_free_page(Capability quota, Capability page) {
  using FnDealloc = decltype(&sys_vm_deallocate);
  syscall::call<FnDealloc>(s_gate_invoke, s_vm_dealloc, s_self, quota, page);
}

Capability seal_session(Session* sess) {
  return invoke<Capability>(s_gate_invoke, s_seal_seal, s_type_key, sess->page);
}

Session* unseal_session(Capability h) {
  if (!sealing::is_sealed_as(OType::SealedObject, h)) return nullptr;
  Capability raw = invoke<Capability>(s_gate_invoke, s_seal_unseal, s_type_key, h);
  if (!capability_is_valid(raw) || room(raw) < sizeof(Session)) return nullptr;
  return static_cast<Session*>(raw);
}

void ack_device() {
  const uint32_t pending = reg_read(R_INTERRUPT_STATUS);
  if (pending != 0) reg_write(R_INTERRUPT_ACK, pending);
}

uint32_t rx_buffered() { return s_rx_tail - s_rx_head; }

void drain_rx_queue() {
  volatile VirtqUsed* us = rx_used();
  volatile VirtqAvail* av = rx_avail();
  uint16_t av_idx = av->idx;
  uint32_t reposted = 0;
  fence();
  while (s_rx_last_used != us->idx) {
    const VirtqUsedElem e = {us->ring[s_rx_last_used & (QUEUE_SIZE - 1)].id,
                             us->ring[s_rx_last_used & (QUEUE_SIZE - 1)].len};
    if (rx_buffered() + e.len > sizeof(s_rx_ring)) {
      break;
    }
    s_rx_last_used = static_cast<uint16_t>(s_rx_last_used + 1);
    fence();
    if (e.id < QUEUE_SIZE) {
      const uint16_t slot = static_cast<uint16_t>(e.id);
      const uint8_t* src = rx_slot(slot);
      const uint32_t n = e.len <= init::NPU_MSG_BYTES ? e.len : init::NPU_MSG_BYTES;
      for (uint32_t i = 0; i < n; ++i) {
        s_rx_ring[s_rx_tail & (sizeof(s_rx_ring) - 1)] = src[i];
        s_rx_tail += 1;
      }
      av->ring[av_idx & (QUEUE_SIZE - 1)] = slot;
      av_idx = static_cast<uint16_t>(av_idx + 1);
      reposted += 1;
    }
  }
  if (reposted > 0) {
    fence();
    av->idx = av_idx;
    fence();
    reg_write(R_QUEUE_NOTIFY, 0);
  }
}

void pop_rx_bytes(uint8_t* dst, uint32_t n) {
  for (uint32_t i = 0; i < n; ++i) {
    dst[i] = s_rx_ring[s_rx_head & (sizeof(s_rx_ring) - 1)];
    s_rx_head += 1;
  }
}

void wait_device(uint64_t timeout_us) {
  ack_device();
  if (sealing::is_sealed_as(OType::EntryPoint, s_irq_wait)) {
    invoke<int64_t>(s_gate_invoke, s_irq_wait, timeout_us);
  } else {
    for (uint32_t i = 0; i < 2000; ++i) {
      __asm__ volatile("" ::: "memory");
    }
  }
  ack_device();
}

// Caller must hold `s_lock`. Stamps `req->seq`, submits on TX queue 1, and
// waits for the matching 256-byte reply on RX queue 0.
int64_t send_frame_locked(init::NpuFrame* req, init::NpuFrame* resp) {
  const uint32_t seq = ++s_seq;
  req->magic = init::NPU_WIRE_MAGIC;
  req->seq = seq;

  const uint16_t slot = s_tx_next;
  s_tx_next = static_cast<uint16_t>((s_tx_next + 1) & (QUEUE_SIZE - 1));
  copy_bytes(tx_slot(slot), reinterpret_cast<const uint8_t*>(req),
             sizeof(*req));
  volatile VirtqAvail* tav = tx_avail();
  tav->ring[tav->idx & (QUEUE_SIZE - 1)] = slot;
  fence();
  tav->idx = static_cast<uint16_t>(tav->idx + 1);
  fence();
  reg_write(R_QUEUE_NOTIFY, 1);

  volatile VirtqUsed* tus = tx_used();
  constexpr uint32_t MAX_WAITS = 30000;  // ~300 s worst case for long prefills
  for (uint32_t w = 0; w < MAX_WAITS; ++w) {
    fence();
    while (s_tx_last_used != tus->idx) {
      s_tx_last_used = static_cast<uint16_t>(s_tx_last_used + 1);
    }
    drain_rx_queue();
    if (rx_buffered() >= sizeof(*resp)) {
      pop_rx_bytes(reinterpret_cast<uint8_t*>(resp), sizeof(*resp));
      if (resp->magic == init::NPU_WIRE_MAGIC && resp->seq == seq) {
        return init::NPU_OK;
      }
      continue;
    }
    wait_device(10'000);
  }
  return init::NPU_TIMEOUT;
}

}  // namespace

SIGNETOS_FAULT_HANDLER compartment_error_handler(
    ::signetos::fault::ErrorState* state) {
  const Capability* t = rw_table();
  const uint64_t me = self_tid();
  if ((__atomic_load_n(&s_lock, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS) == me) {
    unlock(t[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_lock);
  }
  return report_fault_and_unwind("npu", *state, t[SLOT_SYS_COMP_INVOKE],
                                 t[SLOT_UART_SENTRY]);
}

extern "C" Capability npu_open_entry(Capability mem_quota) {
  if (!s_present) return init::status_cap(init::NPU_NO_DEVICE);
  if (!sealing::is_sealed_as(OType::QuotaVm, mem_quota)) {
    return init::status_cap(init::NPU_BAD_REQUEST);
  }
  Capability page = vm_alloc_page(mem_quota);
  if (!capability_is_valid(page)) {
    return init::status_cap(init::NPU_NO_MEMORY);
  }
  auto* sp = reinterpret_cast<SessionPage*>(page);
  zero_mem(sp, sizeof(SessionPage));

  if (lock(s_gate_invoke, s_lock_wait, &s_lock) == init::SCHED_DEADLOCK) {
    vm_free_page(mem_quota, page);
    return init::status_cap(init::NPU_BUSY);
  }

  alignas(16) init::NpuFrame req, resp;
  zero_mem(&req, sizeof(req));
  zero_mem(&resp, sizeof(resp));
  req.op = init::NPU_OP_SESSION_OPEN;
  const int64_t io = send_frame_locked(&req, &resp);
  if (io != init::NPU_OK || resp.status != 0 || resp.session_id == 0 ||
      resp.session_id > init::NPU_MAX_SESSIONS) {
    const int64_t err =
        io != init::NPU_OK ? io
                           : (resp.status < 0 ? resp.status : init::NPU_FULL);
    unlock(s_gate_invoke, s_lock_wake, &s_lock);
    vm_free_page(mem_quota, page);
    return init::status_cap(err);
  }

  const uint32_t sid = resp.session_id;
  sp->sess.page = page;
  sp->sess.mem_quota = mem_quota;
  sp->sess.id = sid;
  sp->sess.is_open = 1;

  Capability handle = seal_session(&sp->sess);
  if (!sealing::is_sealed_as(OType::SealedObject, handle)) {
    sp->sess.is_open = 0;
    zero_mem(&req, sizeof(req));
    req.op = init::NPU_OP_SESSION_CLOSE;
    req.session_id = sid;
    send_frame_locked(&req, &resp);
    unlock(s_gate_invoke, s_lock_wake, &s_lock);
    zero_mem(&sp->sess, sizeof(Session));
    vm_free_page(mem_quota, page);
    return init::status_cap(init::NPU_NO_MEMORY);
  }

  unlock(s_gate_invoke, s_lock_wake, &s_lock);
  return handle;
}

extern "C" int64_t npu_close_entry(Capability sess_cap) {
  if (!s_present) return init::NPU_NO_DEVICE;
  if (lock(s_gate_invoke, s_lock_wait, &s_lock) == init::SCHED_DEADLOCK) {
    return init::NPU_BUSY;
  }
  Session* sess = unseal_session(sess_cap);
  if (sess == nullptr || sess->is_open == 0) {
    unlock(s_gate_invoke, s_lock_wake, &s_lock);
    return init::NPU_INVALID;
  }
  const uint32_t sid = sess->id;
  Capability page = sess->page;
  Capability quota = sess->mem_quota;
  sess->is_open = 0;

  alignas(16) init::NpuFrame req, resp;
  zero_mem(&req, sizeof(req));
  zero_mem(&resp, sizeof(resp));
  req.op = init::NPU_OP_SESSION_CLOSE;
  req.session_id = sid;
  send_frame_locked(&req, &resp);

  zero_mem(sess, sizeof(Session));
  unlock(s_gate_invoke, s_lock_wake, &s_lock);
  vm_free_page(quota, page);
  return init::NPU_OK;
}

extern "C" int64_t npu_rpc_entry(Capability sess_cap, Capability req_cap,
                                 Capability resp_cap) {
  if (!s_present) return init::NPU_NO_DEVICE;
  if (!buffer_ok(req_cap, perms::Load, sizeof(init::NpuFrame)) ||
      !buffer_ok(resp_cap, perms::Store, sizeof(init::NpuFrame))) {
    return init::NPU_BAD_REQUEST;
  }

  alignas(16) init::NpuFrame req;
  copy_bytes(reinterpret_cast<uint8_t*>(&req),
             reinterpret_cast<const uint8_t*>(req_cap), sizeof(req));
  // Only compute ops are allowed on `npu.rpc` (never SESSION_OPEN / CLOSE).
  if (req.magic != init::NPU_WIRE_MAGIC || req.op < init::NPU_OP_PING ||
      req.op > init::NPU_OP_STEP) {
    return init::NPU_BAD_REQUEST;
  }

  if (lock(s_gate_invoke, s_lock_wait, &s_lock) == init::SCHED_DEADLOCK) {
    return init::NPU_BUSY;
  }
  Session* sess = unseal_session(sess_cap);
  if (sess == nullptr || sess->is_open == 0) {
    unlock(s_gate_invoke, s_lock_wake, &s_lock);
    return init::NPU_INVALID;
  }

  // Always overwrite caller's session_id with the unsealed capability's id.
  req.session_id = sess->id;

  alignas(16) init::NpuFrame resp;
  zero_mem(&resp, sizeof(resp));
  const int64_t result = send_frame_locked(&req, &resp);
  unlock(s_gate_invoke, s_lock_wake, &s_lock);

  if (result == init::NPU_OK) {
    // Scrub session_id from response so callers never learn internal slot IDs.
    resp.session_id = 0;
    copy_bytes(reinterpret_cast<uint8_t*>(resp_cap),
               reinterpret_cast<const uint8_t*>(&resp), sizeof(resp));
  }
  return result;
}

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_self = rw[compartment::SLOT_SELF];
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_vm_alloc = rw[SLOT_SYS_VM_ALLOC];
  s_vm_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  s_uart = rw[SLOT_UART_SENTRY];
  s_lock_wait = rw[SLOT_LOCK_WAIT];
  s_lock_wake = rw[SLOT_LOCK_WAKE];
  Capability naming_lookup = rw[SLOT_NAMING_LOOKUP];

  if (s_inited) return init::NPU_BAD_REQUEST;
  s_inited = true;

  if (!buffer_ok(arg, perms::Load | perms::Store, sizeof(init::NpuInterface))) {
    return init::NPU_BAD_REQUEST;
  }
  auto* iface = reinterpret_cast<init::NpuInterface*>(arg);
  iface->open = nullptr;
  iface->close = nullptr;
  iface->rpc = nullptr;
  iface->status = init::NPU_NO_DEVICE;

  if (!buffer_ok(iface->buf, perms::Load | perms::Store, init::NPU_BUF_BYTES) ||
      !buffer_ok(iface->notify, perms::Load | perms::Store,
                 init::DMA_NOTIFY_BYTES) ||
      !sealing::is_sealed_as(OType::EntryPoint, naming_lookup)) {
    return init::NPU_NO_DEVICE;
  }

  s_seal_mint = lookup_name(s_gate_invoke, naming_lookup, "seal.mint");
  s_seal_seal = lookup_name(s_gate_invoke, naming_lookup, "seal.seal");
  s_seal_unseal = lookup_name(s_gate_invoke, naming_lookup, "seal.unseal");
  if (!capability_is_valid(s_seal_mint) || !capability_is_valid(s_seal_seal) ||
      !capability_is_valid(s_seal_unseal)) {
    print(s_gate_invoke, s_uart, "[npu]      WARNING: missing seal.*\n");
    return init::NPU_NO_DEVICE;
  }
  Capability rec = capability_set_bounds(
      reinterpret_cast<Capability>(s_type_record), sizeof(s_type_record));
  s_type_key = invoke<Capability>(s_gate_invoke, s_seal_mint, rec);
  if (!sealing::is_sealed_as(OType::TypeKey, s_type_key)) {
    print(s_gate_invoke, s_uart, "[npu]      WARNING: could not mint TypeKey\n");
    return init::NPU_NO_DEVICE;
  }

  s_buf = reinterpret_cast<uint8_t*>(iface->buf);
  s_notify = reinterpret_cast<volatile uint32_t*>(iface->notify);
  s_irq_wait = iface->irq_wait;
  s_slot = iface->slot;

  // Pre-post all RX descriptors on queue 0 so the host can send immediately.
  volatile VirtqAvail* rav = rx_avail();
  for (uint16_t i = 0; i < QUEUE_SIZE; ++i) {
    rav->ring[i] = i;
  }
  fence();
  rav->idx = QUEUE_SIZE;
  fence();
  reg_write(R_QUEUE_NOTIFY, 0);
  ack_device();

  Capability open_ep = mint_entry(s_gate_invoke, rw[SLOT_SYS_SENTRY], s_self,
                                  reinterpret_cast<const void*>(&npu_open_entry));
  Capability close_ep = mint_entry(s_gate_invoke, rw[SLOT_SYS_SENTRY], s_self,
                                   reinterpret_cast<const void*>(&npu_close_entry));
  Capability rpc_ep = mint_entry(s_gate_invoke, rw[SLOT_SYS_SENTRY], s_self,
                                 reinterpret_cast<const void*>(&npu_rpc_entry));
  if (!sealing::is_sealed_as(OType::EntryPoint, open_ep) ||
      !sealing::is_sealed_as(OType::EntryPoint, close_ep) ||
      !sealing::is_sealed_as(OType::EntryPoint, rpc_ep)) {
    return init::NPU_IO_ERROR;
  }

  s_present = true;
  iface->open = open_ep;
  iface->close = close_ep;
  iface->rpc = rpc_ep;
  iface->status = init::NPU_OK;

  LineBuffer line;
  line.str("[npu]      virtio-serial accelerator online in slot ");
  line.dec(s_slot);
  line.str(" (");
  line.dec(QUEUE_SIZE);
  line.str("x");
  line.dec(init::NPU_MSG_BYTES);
  line.str("B queues, sealed per-session isolation)\n");
  print(s_gate_invoke, s_uart, line.buf);
  return init::NPU_OK;
}

}  // namespace signetos::user
