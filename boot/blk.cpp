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
 * blk.cpp - SignetOS virtio-blk Driver Compartment
 *
 * Drives one virtio-blk device, which `dma` has already set up (dma.cpp):
 * queue 0 runs on a fixed descriptor table only `dma` can write. `blk` holds
 * the rest of the DMA arena -- rings, request header, data, status -- and a
 * window onto three device registers (notify, interrupt status and
 * acknowledge), handed over in the `BlkInterface` handshake. It never sees or
 * writes a physical address, and cannot point the device outside the arena.
 *
 * Its entry points (see `BlkInterface` in abi.hpp), minted once on the
 * first invocation of `compartment_main`, exactly like `uart`:
 *   blk_read_entry(buf, sector, count)   copies `count` sectors from the
 *                                        device into `buf`.
 *   blk_write_entry(buf, sector, count)  the other way round.
 *   blk_paging_entry                     the pager's thread (PAGING).
 *   blk_paging_stop_entry                ends it, for the shell's
 *                                        `shutdown`.
 *
 * WHY A BOUNCE BUFFER
 *   The device only ever sees the addresses in `dma`'s table, all inside the
 *   arena: a request header, a data buffer and a status byte. A caller's
 *   buffer is copied in or out, so no caller memory is ever exposed to the
 *   device. That is what lets the descriptors be fixed at boot, and it is
 *   also why a request has a fixed size: one 4 KiB page.
 *
 * RUNS
 *   A page a request makes reading a large file slow: every page is a trip
 *   to the device and a sleep until it interrupts. So `dma` sets up a second
 *   header, data buffer and status byte, for a read of BLK_RUN_BYTES (64
 *   pages) in one request, which `fs` uses where the blocks it wants follow
 *   one another on the disk. Nothing else changes: the run is bounced like a
 *   page, under the same lock, into a buffer that must not be pageable
 *   (PAGING), and writes and the pager stay a page at a time.
 *
 * ONE REQUEST AT A TIME
 *   Every request holds `s_lock`, the scheduler's lock (runtime.hpp, `lock`),
 *   from submission to completion. A caller that is stopped (its scheduler
 *   node taken back) while it holds it is lent time by the next caller until
 *   it releases it (sched.cpp, LOCKS). A caller can also end while it holds
 *   it -- the kernel ends a thread whose every frame is in a destroyed
 *   compartment -- possibly with its request still in flight. The next
 *   caller then gets the lock with SCHED_OWNER_DEAD and recovers before
 *   using the device (`recover`): it waits for the device to finish
 *   everything submitted and catches the used ring up. Before there is a
 *   scheduler (`init` alone) the lock is taken without waiting.
 *
 *   A request is one of `dma`'s two fixed chains (read or write) placed in
 *   the available ring, then a notify. Completion is a new entry in the used
 *   ring. While it is in flight the calling thread sleeps in the scheduler
 *   until the device interrupts (`sched.irq_wait`, for the device's own
 *   PLIC source), then acknowledges the interrupt at the device so it can
 *   interrupt again. The wait loop re-checks the used ring after every
 *   return from `irq_wait`, so an interrupt for something else costs a trip
 *   round the loop and nothing else; and it waits WAIT_TIMEOUT_US at most at
 *   a time, so an interrupt that never comes (a misrouted source) costs
 *   that much and no hang. When the caller is not a scheduled thread, such
 *   as `init` mounting the disk, which `irq_wait` turns away with
 *   SCHED_INVALID_THREAD, or there is no route, the loop polls instead.
 *
 * SWAP
 *   The disk's last sector may describe a swap region after the file system
 *   (abi.hpp, SwapTrailer). The handshake reads it and keeps the region to
 *   itself: `read` and `write` serve only the sectors below it -- what
 *   `capacity_sectors` reports back -- so `fs`, and whoever else has them,
 *   cannot reach a page of swap. `init` tells the kernel how many pages it
 *   holds; slot s is the page at `s_swap_base + s * SECTORS_PER_PAGE`.
 *
 * PAGING
 *   The kernel decides what goes to swap and back (vm.hpp, PAGING); all it
 *   cannot do is wait for the disk. So a thread `init` lends runs
 *   `blk_paging_entry`: it asks the kernel for a job (`sys_page_next`), does
 *   the read or write of that slot straight through the bounce buffer, which
 *   the kernel fills or drains, and says it is done (`sys_page_done`); or,
 *   for a wake job, wakes the thread that waited for a page (`sched.wake`).
 *   With no job it sleeps until a fault wakes it (vm.hpp, FAULTS), or for
 *   PAGER_IDLE_US at most, for the jobs nobody waits for. A job holds
 *   `s_lock` from asking to done, since its page is in the bounce buffer.
 *   A caller's buffer, which `handle` copies holding `s_lock`, must
 *   therefore never be pageable, or the copy would wait for the pager, which
 *   waits for `s_lock`: `fs`'s are not, since `init` makes no compartment
 *   pageable. Built only with SIGNETOS_PAGING: without it there is no pager,
 *   and a swap region is kept out of `read` and `write` and left alone.
 *
 * BEFORE THERE IS A SCHEDULER
 *   `blk` is in the boot set: `sched` is a file on the disk it serves, so at
 *   its handshake there is nothing to look up and no interrupt route. Every
 *   request polls until `init` has loaded the scheduler and hands over its
 *   entries (`block`, `wake`, `lock_wait`, `lock_wake`) and the device's
 *   `irq_wait` in a second call.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

// --- What `blk` asks `init` for (user/manifest.hpp) ---------------------------
// No device window and no DMA arena: those are `dma`'s, and what `blk` gets
// of them arrives in the handshake (abi.hpp, BlkInterface). Without a device
// the driver still comes up and reports BLK_NO_DEVICE, and the file system
// reports itself unmounted. `page_next` and `page_done` are the pager's
// (PAGING); `init` grants them to nobody else.
#if defined(SIGNETOS_PAGING)
#define BLK_PAGING_MANIFEST(X)                           \
  M_SYSCALL(X, SYS_PAGE_NEXT, page_next)                 \
  M_SYSCALL(X, SYS_PAGE_DONE, page_done)
#else
#define BLK_PAGING_MANIFEST(X)
#endif
#define BLK_MANIFEST(X)                                  \
  M_SYSCALL(X, SYS_SENTRY, sentry)                       \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)      \
  BLK_PAGING_MANIFEST(X)                                 \
  M_SERVICE(X, UART_SENTRY, "uart")
SIGNETOS_MANIFEST(BLK_MANIFEST, 64 * 1024)
// Runtime slots: the entry points minted in the handshake.
constexpr size_t SLOT_READ_ENTRY  = compartment::RW_SLOT_SEED_BASE + MANIFEST_COUNT + 0;
constexpr size_t SLOT_WRITE_ENTRY = compartment::RW_SLOT_SEED_BASE + MANIFEST_COUNT + 1;

// --- The device, as `dma` left it (dma.cpp) ------------------------------------
// The registers `blk` may write, as offsets into `s_notify`.
constexpr size_t R_QUEUE_NOTIFY     = init::DMA_NOTIFY_QUEUE;
constexpr size_t R_INTERRUPT_STATUS = init::DMA_NOTIFY_IRQ_STATUS;
constexpr size_t R_INTERRUPT_ACK    = init::DMA_NOTIFY_IRQ_ACK;

// --- split virtqueue ------------------------------------------------------------
constexpr uint16_t QUEUE_SIZE = init::DMA_QUEUE_SIZE;

constexpr uint32_t BLK_T_IN  = 0;  // device -> memory (read)
constexpr uint32_t BLK_T_OUT = 1;  // memory -> device (write)
constexpr uint8_t  BLK_S_OK  = 0;
constexpr uint8_t  STATUS_POISON = 0xff;

struct VirtqAvail {
  uint16_t flags;
  uint16_t idx;
  uint16_t ring[QUEUE_SIZE];
  uint16_t used_event;
};
struct VirtqUsedElem {
  uint32_t id;
  uint32_t len;
};
struct VirtqUsed {
  uint16_t flags;
  uint16_t idx;
  VirtqUsedElem ring[QUEUE_SIZE];
  uint16_t avail_event;
};
struct BlkReqHeader {
  uint32_t type;
  uint32_t reserved;
  uint64_t sector;
};
static_assert(sizeof(BlkReqHeader) == 16);
static_assert(init::DMA_BUF_AVAIL + sizeof(VirtqAvail) <= init::DMA_BUF_USED);
static_assert(init::DMA_BUF_USED + sizeof(VirtqUsed) <= init::DMA_BUF_HEADER);

// What `buf` must cover: up to the last status byte.
constexpr size_t BUF_MIN = init::DMA_BUF_RUN_STATUS + 1;

// --- state -----------------------------------------------------------------------
Capability s_gate_invoke = nullptr;
Capability s_uart = nullptr;
Capability s_futex_wait = nullptr;
Capability s_futex_wake = nullptr;
Capability s_lock_wait = nullptr;
Capability s_lock_wake = nullptr;
Capability s_irq_wait = nullptr;  // the device's `sched.irq_wait`; null: poll

volatile uint32_t* s_notify = nullptr;  // QUEUE_NOTIFY .. INTERRUPT_ACK
uint8_t* s_buf = nullptr;               // the arena past its descriptor page
uint64_t s_capacity = 0;                // sectors `read` and `write` serve
uint64_t s_swap_base = 0;               // swap's first sector (SWAP)
uint64_t s_swap_pages = 0;              // its slots; 0: no swap
uint32_t s_slot = 0;
bool s_present = false;
uint64_t s_lock = 0;                  // ONE REQUEST AT A TIME
bool s_first_call_done = false;
uint16_t s_last_used = 0;             // used-ring entries consumed so far

// The longest the waiter sleeps before it looks at the used ring itself; a
// request completes in well under this, so it only matters when the
// interrupt does not come.
constexpr uint64_t WAIT_TIMEOUT_US = 10'000;

constexpr uint64_t SECTORS_PER_PAGE = init::BLK_XFER_BYTES / init::BLK_SECTOR_BYTES;
static_assert(vm::PAGE_SIZE == init::BLK_XFER_BYTES);

#if defined(SIGNETOS_PAGING)
// PAGING: the pager's entry points' slots, how long the pager sleeps at most
// when the kernel has no job for it, and whether it is to end
// (blk_paging_stop_entry).
constexpr size_t SLOT_PAGING_ENTRY = compartment::RW_SLOT_SEED_BASE + MANIFEST_COUNT + 2;
constexpr size_t SLOT_PAGING_STOP  = compartment::RW_SLOT_SEED_BASE + MANIFEST_COUNT + 3;
constexpr uint64_t PAGER_IDLE_US = 10'000;
bool s_paging_stop = false;
#endif

inline void fence() { __asm__ volatile("fence rw, rw" ::: "memory"); }

inline uint32_t reg_read(size_t off) { return s_notify[off / 4]; }
inline void reg_write(size_t off, uint32_t v) { s_notify[off / 4] = v; }

template <typename T>
Capability bounded(T* p) {
  return capability_set_bounds(reinterpret_cast<Capability>(p), sizeof(T));
}

void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }
void out_dec(const char* p, uint64_t v, const char* s) {
  print_dec(s_gate_invoke, s_uart, p, v, s);
}

volatile VirtqAvail* avail() {
  return reinterpret_cast<volatile VirtqAvail*>(s_buf + init::DMA_BUF_AVAIL);
}
volatile VirtqUsed* used() {
  return reinterpret_cast<volatile VirtqUsed*>(s_buf + init::DMA_BUF_USED);
}
// The header, status byte and data of a request: a page's, or a run's
// (RUNS).
volatile BlkReqHeader* header(bool run) {
  return reinterpret_cast<volatile BlkReqHeader*>(
      s_buf + (run ? init::DMA_BUF_RUN_HEADER : init::DMA_BUF_HEADER));
}
volatile uint8_t* status_byte(bool run) {
  return s_buf + (run ? init::DMA_BUF_RUN_STATUS : init::DMA_BUF_STATUS);
}
uint8_t* data(bool run = false) {
  return s_buf + (run ? init::DMA_BUF_RUN_DATA : init::DMA_BUF_DATA);
}

// Copies `bytes` between a caller's buffer and the bounce buffer: eight at a
// time where both are aligned for that, as they nearly always are. Plain
// data: neither side of a request holds a capability.
void copy(uint8_t* to, const uint8_t* from, uint64_t bytes) {
  using Word = uint64_t __attribute__((may_alias));
  uint64_t done = 0;
  if (((__builtin_cheri_address_get(to) | __builtin_cheri_address_get(from)) &
       (sizeof(Word) - 1)) == 0) {
    auto* to_words = reinterpret_cast<Word*>(to);
    const auto* from_words = reinterpret_cast<const Word*>(from);
    for (uint64_t i = 0; i < bytes / sizeof(Word); ++i) {
      to_words[i] = from_words[i];
    }
    done = bytes - bytes % sizeof(Word);
  }
  for (; done < bytes; ++done) {
    to[done] = from[done];
  }
}

// Submits one request and waits for it. `type` is BLK_T_IN or BLK_T_OUT; the
// data -- BLK_XFER_BYTES, or for a `run` (a read only) BLK_RUN_BYTES -- goes
// through that request's data buffer in the arena, which the caller has
// filled (OUT) or will drain (IN). Returns BLK_OK or BLK_IO_ERROR.
int64_t transfer(uint32_t type, uint64_t sector, bool run = false) {
  volatile BlkReqHeader* h = header(run);
  h->type = type;
  h->reserved = 0;
  h->sector = sector;
  *status_byte(run) = STATUS_POISON;

  volatile VirtqAvail* av = avail();
  const uint16_t idx = av->idx;
  // The descriptors are `dma`'s, fixed: we only say which chain (dma.cpp).
  const uint16_t chain = run ? init::DMA_CHAIN_READ_RUN
                         : type == BLK_T_IN ? init::DMA_CHAIN_READ
                                            : init::DMA_CHAIN_WRITE;
  av->ring[idx % QUEUE_SIZE] = chain;
  fence();
  av->idx = static_cast<uint16_t>(idx + 1);
  fence();
  reg_write(R_QUEUE_NOTIFY, 0);

  // Sleep until the used ring moves, acknowledging the device's interrupt
  // each time so it can interrupt again (ONE REQUEST AT A TIME). Polling
  // instead with no route, or if we are not a scheduled thread. A killed
  // thread never sleeps (`irq_wait` returns SCHED_KILLED at once), so for
  // one this loop polls. It must still wait for the completion: the device
  // owns the request until then.
  volatile VirtqUsed* us = used();
  bool sleep = capability_is_valid(s_irq_wait);
  for (;;) {
    fence();
    if (us->idx != s_last_used) {
      break;
    }
    if (sleep) {
      const int64_t st = invoke<int64_t>(s_gate_invoke, s_irq_wait,
                                         WAIT_TIMEOUT_US);
      sleep = st == init::SCHED_OK || st == init::SCHED_TIMED_OUT;
      const uint32_t pending = reg_read(R_INTERRUPT_STATUS);
      if (pending != 0) {
        reg_write(R_INTERRUPT_ACK, pending);
      }
    }
  }
  const VirtqUsedElem done = {us->ring[s_last_used % QUEUE_SIZE].id,
                              us->ring[s_last_used % QUEUE_SIZE].len};
  s_last_used = static_cast<uint16_t>(s_last_used + 1);
  fence();
  if (done.id != chain || *status_byte(run) != BLK_S_OK) {
    return init::BLK_IO_ERROR;
  }
  return init::BLK_OK;
}

// The previous holder of `s_lock` ended without releasing it (ONE REQUEST AT
// A TIME), maybe with its request still in flight. The device owns that
// request until it completes, so wait for everything submitted to complete,
// and consume it: the dead caller will never read its result. It may have
// been cut between publishing its request and notifying the device, so
// notify again first; a second notify is harmless.
void recover() {
  volatile VirtqAvail* av = avail();
  volatile VirtqUsed* us = used();
  fence();
  reg_write(R_QUEUE_NOTIFY, 0);
  for (;;) {
    fence();
    if (us->idx == av->idx) {
      break;
    }
  }
  s_last_used = us->idx;
  out("[blk]      a caller ended mid-request; recovered the device queue\n");
}

// Shared by read and write: validates the arguments and moves the data through
// the bounce buffer.
int64_t handle(Capability buf, uint64_t sector, uint64_t count, uint32_t type) {
  if (!s_present) {
    return init::BLK_NO_DEVICE;
  }
  // One page, or for a read a run of them (abi.hpp).
  const bool run = type == BLK_T_IN &&
                   count == init::BLK_RUN_BYTES / init::BLK_SECTOR_BYTES;
  const uint64_t bytes = run ? init::BLK_RUN_BYTES : init::BLK_XFER_BYTES;
  if (count * init::BLK_SECTOR_BYTES != bytes) {
    return init::BLK_BAD_REQUEST;
  }
  if (sector >= s_capacity || count > s_capacity - sector) {
    return init::BLK_OUT_OF_RANGE;
  }
  const uint64_t need = (type == BLK_T_IN) ? perms::Store : perms::Load;
  if (!capability_is_valid(buf) || sealing::is_sealed(buf) ||
      !capability_has_perms(buf, need)) {
    return init::BLK_BAD_REQUEST;
  }
  const uint64_t end = capability_get_base(buf) + capability_get_length(buf);
  const uint64_t addr = capability_get_address(buf);
  if (end < addr || end - addr < bytes) {
    return init::BLK_BAD_REQUEST;
  }
  const int64_t taken = lock(s_gate_invoke, s_lock_wait, &s_lock);
  if (taken == init::SCHED_OWNER_DEAD) {
    recover();
  } else if (taken != init::SCHED_OK) {
    return init::BLK_BUSY;
  }

  auto* user = reinterpret_cast<uint8_t*>(buf);
  uint8_t* bounce = data(run);
  if (type == BLK_T_OUT) {
    copy(bounce, user, bytes);
  }
  const int64_t status = transfer(type, sector, run);
  if (type == BLK_T_IN && status == init::BLK_OK) {
    copy(user, bounce, bytes);
  }
  unlock(s_gate_invoke, s_lock_wake, &s_lock);
  return status;
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("blk")

extern "C" int64_t blk_read_entry(Capability buf, uint64_t sector,
                                  uint64_t count) {
  return handle(buf, sector, count, BLK_T_IN);
}

extern "C" int64_t blk_write_entry(Capability buf, uint64_t sector,
                                   uint64_t count) {
  return handle(buf, sector, count, BLK_T_OUT);
}

#if defined(SIGNETOS_PAGING)

extern "C" uint64_t blk_paging_entry(Capability futex_cap) {
  if (!capability_is_valid(futex_cap) || sealing::is_sealed(futex_cap) ||
      !capability_has_perms(futex_cap, perms::Load)) {
    return 0;
  }
  const uint64_t fbase = capability_get_base(futex_cap);
  const uint64_t flen = capability_get_length(futex_cap);
  const uint64_t faddr = capability_get_address(futex_cap);
  if (faddr < fbase || (faddr - fbase) > flen ||
      (flen - (faddr - fbase)) < sizeof(vm::PagerFutex)) {
    return 0;
  }
  const auto* futex = reinterpret_cast<const vm::PagerFutex*>(futex_cap);

  using FnNext = decltype(&sys_page_next);
  using FnDone = decltype(&sys_page_done);
  const Capability buf = capability_set_bounds(
      reinterpret_cast<Capability>(data()), init::BLK_XFER_BYTES);
  auto wake_page_slot = [futex](uint64_t slot) {
    if (slot < vm::PAGE_FUTEX_SLOTS) {
      futex_wake(s_gate_invoke, s_futex_wake, &futex->page_ready[slot], ~0ULL);
    }
  };
  while (s_swap_pages != 0 &&
         !__atomic_load_n(&s_paging_stop, __ATOMIC_ACQUIRE)) {
    const uint64_t seen =
        __atomic_load_n(&futex->pager_work, __ATOMIC_ACQUIRE);
    const int64_t taken = lock(s_gate_invoke, s_lock_wait, &s_lock);
    if (taken == init::SCHED_OWNER_DEAD) {
      recover();
    }
    bool idle = true;
    uint64_t wake_slot = vm::PAGE_FUTEX_SLOTS;
    if (taken == init::SCHED_OK || taken == init::SCHED_OWNER_DEAD) {
      const uint64_t job = syscall::call<FnNext>(
          s_gate_invoke, rw_table()[SLOT_SYS_PAGE_NEXT], buf);
      const uint64_t op = job & vm::PAGE_OP_MASK;
      const uint64_t slot = job >> vm::PAGE_SLOT_SHIFT;
      if (op == vm::PAGE_READY) {
        idle = false;
        wake_slot = slot;
      } else if (op != vm::PAGE_NONE) {
        idle = false;
        const bool ok =
            slot < s_swap_pages &&
            transfer(op == vm::PAGE_READ ? BLK_T_IN : BLK_T_OUT,
                     s_swap_base + (slot * SECTORS_PER_PAGE)) == init::BLK_OK;
        wake_slot = syscall::call<FnDone>(
            s_gate_invoke, rw_table()[SLOT_SYS_PAGE_DONE], buf,
            ok ? 1ULL : 0ULL);
      }
      unlock(s_gate_invoke, s_lock_wake, &s_lock);
    }
    wake_page_slot(wake_slot);
    if (idle && futex_wait(s_gate_invoke, s_futex_wait, &futex->pager_work,
                           seen, PAGER_IDLE_US) == init::SCHED_KILLED) {
      break;
    }
  }
  return 0;
}

extern "C" int64_t blk_paging_stop_entry() {
  __atomic_store_n(&s_paging_stop, true, __ATOMIC_RELEASE);
  return init::BLK_OK;
}

#endif  // SIGNETOS_PAGING

namespace {

// A later call from `init` (abi.hpp): the scheduler's entries (`block`,
// `wake`, `lock_wait`, `lock_wake`), now that there is a scheduler, and the
// device's `irq_wait`, if its interrupt is routed. Nothing else reaches our
// sentry, so the entries are taken on the strength of their shape alone.
int64_t bind_sched(Capability futex_wait_ep, Capability futex_wake_ep,
                   Capability lock_wait_ep, Capability lock_wake_ep,
                   Capability irq_wait_ep) {
  if (!sealing::is_sealed_as(OType::EntryPoint, futex_wait_ep) ||
      !sealing::is_sealed_as(OType::EntryPoint, futex_wake_ep) ||
      !sealing::is_sealed_as(OType::EntryPoint, lock_wait_ep) ||
      !sealing::is_sealed_as(OType::EntryPoint, lock_wake_ep)) {
    return init::BLK_BAD_REQUEST;
  }
  s_futex_wait = futex_wait_ep;
  s_futex_wake = futex_wake_ep;
  s_lock_wait = lock_wait_ep;
  s_lock_wake = lock_wake_ep;
  if (sealing::is_sealed_as(OType::EntryPoint, irq_wait_ep)) {
    s_irq_wait = irq_wait_ep;
  }
  return init::BLK_OK;
}

// SWAP, at the handshake (nothing else can call us yet, so no lock): the last
// page of the disk, whose last sector may describe a swap region.
void setup_swap() {
  if (s_capacity <= SECTORS_PER_PAGE ||
      transfer(BLK_T_IN, s_capacity - SECTORS_PER_PAGE) != init::BLK_OK) {
    return;
  }
  const auto* t = reinterpret_cast<const init::SwapTrailer*>(
      data() + init::BLK_XFER_BYTES - init::BLK_SECTOR_BYTES);
  if (t->magic != init::SWAP_MAGIC || t->version != init::SWAP_VERSION ||
      t->sector_bytes != init::BLK_SECTOR_BYTES ||
      t->base_sector % SECTORS_PER_PAGE != 0 ||
      t->sectors % SECTORS_PER_PAGE != 0 || t->base_sector >= s_capacity ||
      t->sectors != s_capacity - 1 - t->base_sector) {
    return;
  }
  s_swap_base = t->base_sector;
  s_swap_pages = t->sectors / SECTORS_PER_PAGE;
  s_capacity = t->base_sector;
}

}  // namespace

extern "C" int64_t compartment_main(Capability arg0, Capability arg1,
                                    Capability arg2, Capability arg3,
                                    Capability arg4) {
  Capability* rw = rw_table();
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];

  // One-shot handshake (file comment): the first call with a writable
  // argument of `BlkInterface`'s size is `init` bringing us up. Any later
  // call can only be `init` handing over the scheduler's entries.
  if (s_first_call_done) {
    return bind_sched(arg0, arg1, arg2, arg3, arg4);
  }
  s_first_call_done = true;
  if (!capability_is_valid(arg0) || sealing::is_sealed(arg0) ||
      !capability_has_perms(arg0, perms::Load | perms::Store) ||
      capability_get_length(arg0) != sizeof(init::BlkInterface)) {
    return init::BLK_BAD_REQUEST;
  }
  auto* iface = reinterpret_cast<init::BlkInterface*>(arg0);
  iface->read = nullptr;
  iface->write = nullptr;
  iface->paging = nullptr;
  iface->paging_stop = nullptr;
  iface->swap_pages = 0;
  iface->status = init::BLK_NO_DEVICE;

  Capability gate_sentry = rw[SLOT_SYS_SENTRY];
  Capability self = rw[compartment::SLOT_SELF];

  // What `dma` set up (abi.hpp, DmaInterface), passed on by `init`.
  Capability buf = iface->buf;
  Capability notify = iface->notify;
  if (!capability_is_valid(buf) ||
      !capability_has_perms(buf, perms::Load | perms::Store) ||
      capability_get_length(buf) < BUF_MIN || !capability_is_valid(notify) ||
      !capability_has_perms(notify, perms::Load | perms::Store) ||
      capability_get_length(notify) < init::DMA_NOTIFY_BYTES ||
      iface->capacity_sectors == 0) {
    out("[blk]      no device from `dma`; block device disabled\n");
    return iface->status;
  }
  s_buf = reinterpret_cast<uint8_t*>(
      capability_set_address(buf, capability_get_base(buf)));
  s_notify = reinterpret_cast<volatile uint32_t*>(
      capability_set_address(notify, capability_get_base(notify)));
  s_capacity = iface->capacity_sectors;
  s_slot = iface->slot;
  s_present = true;
  setup_swap();

  // How we sleep while a request is in flight arrives later (`bind_sched`):
  // there is no scheduler yet, it is on the disk we are about to serve.
  // Until then `transfer` polls.

  Capability e_read = mint_entry(s_gate_invoke, gate_sentry, self,
                                 reinterpret_cast<const void*>(&blk_read_entry));
  Capability e_write = mint_entry(s_gate_invoke, gate_sentry, self,
                                  reinterpret_cast<const void*>(&blk_write_entry));
  rw[SLOT_READ_ENTRY] = e_read;
  rw[SLOT_WRITE_ENTRY] = e_write;
  iface->read = e_read;
  iface->write = e_write;
#if defined(SIGNETOS_PAGING)
  Capability e_paging = mint_entry(
      s_gate_invoke, gate_sentry, self,
      reinterpret_cast<const void*>(&blk_paging_entry));
  Capability e_paging_stop = mint_entry(
      s_gate_invoke, gate_sentry, self,
      reinterpret_cast<const void*>(&blk_paging_stop_entry));
  rw[SLOT_PAGING_ENTRY] = e_paging;
  rw[SLOT_PAGING_STOP] = e_paging_stop;
  iface->paging = e_paging;
  iface->paging_stop = e_paging_stop;
#endif
  iface->capacity_sectors = s_capacity;
  iface->swap_pages = s_swap_pages;
  iface->status = init::BLK_OK;

  out_dec("[blk]      virtio-blk online in slot ", s_slot, ": ");
  out_dec("", s_capacity * init::BLK_SECTOR_BYTES / 1024,
          " KiB, 4 KiB per request (256 KiB for a run read)");
  out_dec(", and ", s_swap_pages * init::BLK_XFER_BYTES / 1024, " KiB of swap\n");
  return iface->status;
}

}  // namespace signetos::user
