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
// abi.hpp - User-space service ABIs and `init` capability-table layout
//
// Cross-compartment calls through the switcher pass up to five arguments in
// `ca0..ca4` (caller `ca1..ca5`) and return a single register result in `ca0`
// (`a0`). Operations whose inputs and outputs fit in registers take them
// directly; operations with wider parameter blocks or multiple outputs
// (`quota_derive`, `fs.stat`, and one-shot `*Interface` boot
// handshakes) pass a bounded capability to a struct defined below.
//
// Entries that return a `Capability` on success (`naming.lookup`, `fs.open`,
// `fs.create`) return a tagged handle on success and an untagged negative error
// code (`status_cap(err)`) on failure.
//

#include <signetos/init.hpp>

namespace signetos::init {

// Encodes a negative service status code as an untagged Capability return
// value for entries whose success return is a tagged Capability.
__attribute__((always_inline)) inline Capability status_cap(int64_t status) {
  return reinterpret_cast<Capability>(static_cast<uintptr_t>(status));
}

// Extracts the negative status code from a failed Capability return, or
// `fallback` if the call was refused by the switcher (`Status` > 0 or 0).
__attribute__((always_inline)) inline int64_t cap_error(
    Capability cap, int64_t fallback = -1) {
  const int64_t s = static_cast<int64_t>(capability_get_address(cap));
  return s < 0 ? s : fallback;
}

// ----------------------------------------------------------------------------
// Naming service (`external/services/naming.cpp`)
// ----------------------------------------------------------------------------
//   int64_t    naming.publish(const char* name, Capability sentry)
//   Capability naming.lookup(const char* name) -> EntryPoint or status_cap(NAMING_*)
constexpr size_t NAME_MAX = 32;

constexpr int64_t NAMING_OK          = 0;
constexpr int64_t NAMING_BAD_REQUEST = -1;  // bad name or not an EntryPoint
constexpr int64_t NAMING_NOT_FOUND   = -2;
constexpr int64_t NAMING_EXISTS      = -3;
constexpr int64_t NAMING_FULL        = -4;

// Filled by `naming`'s `compartment_main` when invoked with a writable
// capability to one of these (owned by `init`).
struct alignas(16) NamingInterface {
  Capability publish;       // OType::EntryPoint -> naming_publish_entry
  Capability lookup;        // OType::EntryPoint -> naming_lookup_entry
};

// ----------------------------------------------------------------------------
// Console (`boot/uart.cpp`)
// ----------------------------------------------------------------------------
//   uint64_t uart(const char* str)
//   uint64_t uart.read(Capability buf) -> bytes read; sleeps until there are some
//   uint64_t uart.irq(Capability irq_wait)   [once, from `init`]
struct alignas(16) UartInterface {
  Capability read;          // OType::EntryPoint -> uart_read_entry
  Capability irq;           // OType::EntryPoint -> uart_irq_entry
};

// ----------------------------------------------------------------------------
// Sealing service (`external/services/sealer.cpp`, user/vseal.hpp)
// ----------------------------------------------------------------------------
//   Capability seal.mint(Capability record)                 -> TypeKey, or null
//   Capability seal.derive(Capability key, uint32_t perms)  -> TypeKey, or null
//   Capability seal.seal(Capability key, Capability obj)    -> SealedObject, or null
//   Capability seal.unseal(Capability key, Capability handle) -> payload, or null
//
// Compartment-minted sealing types (CORE_DESIGN.md §2.3). A key is the
// 16-byte record it was minted from, sealed as `OType::TypeKey`: Permit_Store
// on it authorises `seal`, Permit_Load authorises `unseal`, and `derive`
// re-issues it with a subset of the two. A sealed object is a 16-byte header
// (a tagged copy of the key) followed by the payload; the handle is sealed
// as `OType::SealedObject` and the unsealed payload excludes the header. A
// type dies with its record: once that memory is freed and swept, every key
// and every object of the type is untagged. There is no status channel: a
// refused call returns null, as the kernel calls these replaced did.
//
// Published by the sealer itself; `init` hands nothing back from it.

// ----------------------------------------------------------------------------
// Heap service (`external/services/heap.cpp`, user/heap.hpp)
// ----------------------------------------------------------------------------
//   Capability heap.create(Capability vm_quota, size_t bytes)
//                                        -> root quota handle, or a status
//   Capability heap.alloc(Capability quota, size_t size, Capability out)
//                                        -> allocation handle, or a status;
//                                           the block is stored through `out`
//   int64_t    heap.free(Capability handle)                  -> status
//   int64_t    heap.destroy(Capability quota)                -> status
//   int64_t    heap.reclaim(Capability quota)
//                              -> bytes still in quarantine (>= 0), or a status
//   int64_t    heap.info(Capability quota, Capability out)   -> status;
//                                           `*out` is a HeapInfo
//   int64_t    heap.wait(Capability quota, uint64_t timeout_us)
//                              -> bytes still in quarantine (>= 0), or a status
//   Capability heap.derive(Capability parent, size_t bytes, uint64_t rights)
//                                        -> child quota handle, or a status
//
// Sub-page allocation for compartments with no allocator of their own
// (CORE_DESIGN.md §2.1, "Heap"). An entry that returns a capability returns
// a refusal as an untagged capability whose address is the status
// (`status_cap`, `cap_error`, above).
//
// A HEAP is one arena of revocable memory, `bytes` rounded up to pages. The
// memory is the service's; the `vm_quota` handed to `create` pays for it and
// its revocation marks (vm.hpp). At most HEAP_MAX_HEAPS heaps exist at once.
//
// A QUOTA HANDLE (`OType::QuotaHeap`) names a quota: a limit and what is
// charged now. Permit_Load allows `alloc`; Permit_Store, `derive` and
// `destroy`. `create` returns the root quota: both rights, the whole heap.
//
// QUOTAS FORM A TREE, a static partition like the kernel's VM quotas
// (CORE_DESIGN.md §6). `derive` gives a child limit `bytes` and those of
// `rights` that `parent` has. The parent pays at once for `bytes` and the
// node (HEAP_NODE_COST), and needs `bytes` + HEAP_NODE_COST_MAX left. The
// child's allocations are then charged to the child alone.
//
// `destroy` of a child quota closes it and all below it: their handles are
// refused, their unused limits return to the parent at once, and their
// blocks are freed and refund the parent as they leave quarantine (each
// node a sweep later). `destroy` of a root quota ends the heap: its handles
// are refused, the arena goes back to its VM quota, and the next sweep
// kills every capability into it and refunds that quota.
//
// AN ALLOCATION is two capabilities. The block is plain memory: exactly
// bounded, zeroed, at least `size` bytes, a multiple of 16 long. The handle
// (`OType::HeapAllocation`) has the block's bounds and no permissions: it
// reaches no memory and is the only authority to free the block. `out` must
// be 16-byte aligned, with room for 16 bytes and permission to store
// capabilities; it is checked before anything is allocated.
//
// CHARGED UNTIL SWEPT. A block costs its quota its length plus 16 bytes.
// `free` refunds nothing: every capability to the block, handle included,
// works until a revocation sweep clears it; only then is the block reused
// and its quota refunded. The service asks for a sweep when quarantine
// grows large, when a request is refused for want of quota or room, and on
// `reclaim`, which also takes back what completed sweeps allow.
//
// A refused caller calls `reclaim` until enough is back, or `wait` if it has
// nothing else to do (a refused `malloc`, user/malloc.hpp): programs hold no
// scheduler entry to sleep with. If blocks are left in quarantine, `wait`
// sleeps on the caller's thread, holding no heap's lock, until fewer are
// left or `timeout_us` has passed (at most HEAP_WAIT_MAX_US; call again to
// wait longer), then returns what `reclaim` would. No other entry waits.
//
// Published by the heap service itself; `init` hands nothing back from it.

constexpr int64_t HEAP_OK          = 0;
constexpr int64_t HEAP_BAD_REQUEST = -1;   // unusable size, rights or `out`
constexpr int64_t HEAP_INVALID     = -2;   // not a live handle of the kind needed
constexpr int64_t HEAP_PERMISSION  = -3;   // the handle lacks the right
constexpr int64_t HEAP_OVER_QUOTA  = -4;   // the quota cannot pay for it now
constexpr int64_t HEAP_NEEDS_SWEEP = -5;   // room only in quarantine: reclaim, retry
constexpr int64_t HEAP_NO_MEMORY   = -6;   // alloc: the heap is full; create: the
                                           // VM quota could not pay (now)
constexpr int64_t HEAP_TOO_BIG     = -7;   // more than the heap could ever hold,
                                           // or nothing
constexpr int64_t HEAP_FULL        = -8;   // create: HEAP_MAX_HEAPS heaps exist
constexpr int64_t HEAP_BUSY        = -9;   // the caller's thread is inside this
                                           // heap already
constexpr int64_t HEAP_BROKEN      = -10;  // a thread ended inside this heap: only
                                           // `destroy` of its root still works

// The service's entries, by index and by published name.
enum : uint32_t {
  HEAP_CALL_CREATE, HEAP_CALL_ALLOC, HEAP_CALL_FREE, HEAP_CALL_DESTROY,
  HEAP_CALL_RECLAIM, HEAP_CALL_INFO, HEAP_CALL_DERIVE, HEAP_CALL_WAIT,
  HEAP_CALLS
};
inline constexpr const char* HEAP_CALL_NAMES[HEAP_CALLS] = {
    "heap.create",  "heap.alloc",   "heap.free",  "heap.destroy",
    "heap.reclaim", "heap.info",    "heap.derive", "heap.wait"};

// Heaps the service can hold at once.
constexpr size_t HEAP_MAX_HEAPS = 32;
// The largest arena `create` takes: room for a program that keeps a small
// language model in memory (external/apps/gemma.cpp). Below 4 GiB, which is
// as far as the service's block ids reach (heap.cpp, NODE_CHUNK).
constexpr uint64_t HEAP_MAX_BYTES = 3ULL << 30;
// The longest one `wait` sleeps.
constexpr uint64_t HEAP_WAIT_MAX_US = 100'000;

// What a child quota costs its parent beyond its limit (`heap.derive`): its
// node, the node's 16-byte header, and 16 more if the allocator rounds up.
constexpr uint64_t HEAP_NODE_BYTES = 48;
constexpr uint64_t HEAP_NODE_COST = HEAP_NODE_BYTES + 16;
constexpr uint64_t HEAP_NODE_COST_MAX = HEAP_NODE_COST + 16;

// `heap.info`: the quota named, its heap, and the service.
struct alignas(16) HeapInfo {
  uint64_t limit;      // the most that can be charged to it at once, in bytes
  uint64_t used;       // charged now: live blocks, and freed ones not yet swept
  uint64_t heaps;      // clients' heaps the service holds now, this one included
  uint64_t contended;  // sleeps on this heap's lock (`sched.lock_wait`)
};

// ----------------------------------------------------------------------------
// Sweeper service (`external/services/sweeper.cpp`)
// ----------------------------------------------------------------------------
//   int64_t sweeper.stop() -> 0   the sweeper's thread ends
//
// The thread that finishes revocation sweeps (revoke.hpp, A SWEEP). It serves
// nobody: whoever wants memory back starts a sweep with `sys_revoke_start`
// and waits for the epoch (runtime.hpp, `revoke_sweep`). `stop` is for the
// shell's `shutdown`, since the machine stops once no thread is left.
// Published by the sweeper itself.

// ----------------------------------------------------------------------------
// Scheduler service (`external/services/sched.cpp`)
// ----------------------------------------------------------------------------
//   int64_t  sched.quota_derive(SchedDeriveRequest* req) -> SCHED_*
//   int64_t  sched.quota_destroy(Capability parent, Capability child) -> SCHED_*
//   int64_t  sched.quota_query(Capability quota, SchedQueryRequest* req) -> SCHED_*
//   int64_t  sched.thread_register(Capability thread, Capability quota) -> tid (>0) or SCHED_* (<0)
//   int64_t  sched.yield() -> 0
//   int64_t  sched.block(uint64_t timeout_us) -> SCHED_OK, SCHED_TIMED_OUT or SCHED_KILLED
//   int64_t  sched.wake(uint64_t tid) -> SCHED_OK or SCHED_INVALID_THREAD
//   int64_t  sched.thread_kill(Capability thread) -> SCHED_OK, SCHED_PERMISSION or SCHED_INVALID_THREAD
//   int64_t  sched.lock_wait(uint64_t* word, uint64_t seen) -> SCHED_OK, SCHED_OWNER_DEAD or SCHED_DEADLOCK
//   int64_t  sched.lock_wake(uint64_t* word) -> SCHED_OK
//   int64_t  sched.futex_wait(uint64_t* word, uint64_t expected, uint64_t timeout_us) -> SCHED_OK, SCHED_TIMED_OUT or SCHED_KILLED
//   int64_t  sched.futex_wake(uint64_t* word, uint64_t max_count) -> woken count (>= 0)
//   int64_t  sched.irq_wait(uint64_t timeout_us) -> SCHED_OK, SCHED_TIMED_OUT, SCHED_KILLED or SCHED_BUSY
//   Capability sched.irq_route(uint64_t source) -> irq_wait for it, or null [`init` only]
//
// `block`, `lock_wait`, `lock_wake` and `irq_wait` return SCHED_INVALID_THREAD
// to a thread the scheduler does not run (`init`, before the dispatcher
// starts). A thread reads its own tid, which is what `wake` takes, from
// `utidc` (runtime.hpp, `self_tid`).
//
// A killed thread never sleeps: every `block` it makes returns SCHED_KILLED
// at once. A caller waiting for something certain to happen (a device
// finishing a request it was given) keeps waiting, and so polls; one waiting
// for something that may never happen (input, another thread) gives up.
//
// A device interrupt reaches its driver as an `irq_wait` entry: there is one
// for each PLIC source `init` routes, and it is handed to that device's
// driver and nobody else (sched.cpp, DEVICE INTERRUPTS). `irq_wait` tells the
// PLIC the source's last interrupt has been dealt with, then sleeps until the
// next one (or `timeout_us`; 0: no timeout). One thread waits on a source at a
// time; another gets SCHED_BUSY. A driver deals with an interrupt (reads or
// acknowledges its device) before it waits again.
//
// There is one kind of handle to a node, and whoever holds it has full use of
// the node's time: registering threads on it, deriving from it, querying it.
// A child may not be guaranteed for longer than its parent. Taking a node's
// time back is not something its own handle can do: `quota_destroy` needs
// the handle of the node it was derived from, and is
// refused until the term it was derived with has ended (`term_us`). It removes
// the node and everything derived under it, and every thread on them stops at
// once. A stopped thread keeps its state and its registration; it carries on
// when `thread_register` puts it on another node, and `thread_kill` puts it
// on the killer's node so that it can run to its end.
//
// A lock is a 64-bit word in the memory of the compartment whose state it
// protects: 0 when free, otherwise the owner's tid, with LOCK_WAITERS set once
// someone waits for it (runtime.hpp, `lock` and `unlock`). A thread that finds
// it taken sets LOCK_WAITERS and calls `lock_wait` with the value it saw; while
// it waits, its node's turns run the owner instead. On release, the owner
// clears the word to 0 first and, if LOCK_WAITERS was set, calls `lock_wake`
// to wake one waiter to retry. If the owner ended holding the lock, the first
// waiter to CAS the word gets SCHED_OWNER_DEAD. `word` is an unsealed Load
// capability to the 8-byte word; the scheduler never writes to it.

// The root node: the whole machine, C = T.
constexpr uint32_t SCHED_ROOT_PERIOD_US = 1'000'000;

constexpr int64_t SCHED_OK             = 0;
constexpr int64_t SCHED_BAD_REQUEST    = -1;
constexpr int64_t SCHED_INVALID_QUOTA  = -2;
constexpr int64_t SCHED_PERMISSION     = -3;  // not allowed through these handles (above)
constexpr int64_t SCHED_BANDWIDTH      = -4;  // temporal conservation violated
constexpr int64_t SCHED_NO_MEMORY      = -5;  // node_funding could not pay
constexpr int64_t SCHED_BUSY           = -6;  // destroy: the node's term has not ended;
                                              // irq_wait: another thread waits on it
constexpr int64_t SCHED_FULL           = -7;
constexpr int64_t SCHED_INVALID_THREAD = -8;
constexpr int64_t SCHED_TIMED_OUT      = -10;  // block, irq_wait: the timeout ran out first
constexpr int64_t SCHED_KILLED         = -11;  // block, irq_wait: the caller was killed; it did not sleep
constexpr int64_t SCHED_OWNER_DEAD     = -12;  // lock_wait: taken over from an owner that ended
constexpr int64_t SCHED_DEADLOCK       = -13;  // lock_wait: the owner is waiting for the caller

// SchedDeriveRequest::term_us: the deriver may take the node back at any
// time; never; or, for any other value, once that many microseconds have
// passed.
constexpr uint64_t SCHED_REVOCABLE = 0;
constexpr uint64_t SCHED_PERMANENT = ~0ULL;

// A lock word: the owner's tid, and this bit once anyone waits for it.
constexpr uint64_t LOCK_WAITERS = 1ULL << 63;

// sched.quota_derive: `parent` is the handle of the node to derive from.
struct alignas(16) SchedDeriveRequest {
  Capability parent;        // in
  Capability node_funding;  // in: QuotaVm that pays for the node's page
  Capability out_quota;     // out: handle of the new node
  uint64_t term_us;         // in: SCHED_REVOCABLE, SCHED_PERMANENT or a term
  uint32_t budget_us;       // in: C
  uint32_t period_us;       // in: T (>= C)
  int64_t status;           // out: SCHED_*
};

// sched.quota_query. `guaranteed_until_us` is when the node's term ends: 0
// for a revocable node, SCHED_PERMANENT for a permanent one.
struct alignas(16) SchedQueryRequest {
  uint64_t guaranteed_until_us;  // out
  uint32_t budget_us;       // out
  uint32_t period_us;       // out
  uint32_t threads;         // out: registered on it and on the nodes under it
  uint32_t children;        // out: nodes derived directly from it
  int64_t status;           // out: SCHED_*
};

// Filled by `sched`'s `compartment_main` when invoked with a writable
// capability to one of these (owned by `init`).
struct alignas(16) SchedInterface {
  Capability root_quota;    // out: handle of the root node
  Capability run;           // out: OType::EntryPoint -> dispatcher (RW_SLOT_SCHED_RUN)
  Capability interrupt;     // out: OType::EntryPoint -> the interrupt handler;
                            //      `init` creates a thread on it and installs
                            //      that (thread.hpp, THE INTERRUPT HANDLER)
  Capability irq_route;     // out: OType::EntryPoint -> sched.irq_route
  uint64_t timebase_hz;     // in: `time` CSR frequency in Hz (from DTB; 0 = default)
  uint32_t plic_ndev;       // in: max PLIC source number (from DTB; 0 = default)
  uint32_t pad_;
  uint32_t plic_m_context[platform::MAX_HARTS];  // in: hart -> M-mode PLIC context
};

// The last sector of a disk with a swap region (`tools/signetfs.py swap`):
// the region runs from the end of the file system, `base_sector`, up to this
// sector. Only `blk` reads it (blk.cpp, SWAP): it keeps the region to itself
// and says only how many pages of swap there are.
constexpr uint64_t SWAP_MAGIC = 0x5349474E53574150ULL;  // "SIGNSWAP"
constexpr uint32_t SWAP_VERSION = 1;

struct SwapTrailer {
  uint64_t magic;           // SWAP_MAGIC
  uint32_t version;         // SWAP_VERSION
  uint32_t sector_bytes;    // BLK_SECTOR_BYTES
  uint64_t base_sector;     // the region's first sector
  uint64_t sectors;         // its length, a whole number of pages
};

// ----------------------------------------------------------------------------
// DMA (`boot/dma.cpp`)
// ----------------------------------------------------------------------------
//   int64_t  dma(DmaInterface* iface) -> BLK_* [once, from `init`]
//
// The only compartment that knows a physical address. Run once, before
// `blk`: it sets up the virtio-blk device on a fixed descriptor table in the
// DMA arena and returns, for `blk`, views that cannot reach that table or the
// device's queue registers (dma.cpp, WHY THIS IS ENOUGH). It does the same
// for a virtio-net device, in a second arena, for `nic` (below).
//
// The arena, as `blk` sees it (`buf`, which starts one page into the arena):
constexpr size_t   DMA_ARENA_BYTES = 0x45000;   // descriptor page + `buf`
constexpr size_t   DMA_BUF_AVAIL   = 0x0000;    // avail ring (DMA_QUEUE_SIZE)
constexpr size_t   DMA_BUF_USED    = 0x0100;    // used ring (DMA_QUEUE_SIZE)
constexpr size_t   DMA_BUF_HEADER  = 0x0ff0;    // request header, 16 B
constexpr size_t   DMA_BUF_DATA    = 0x1000;    // data, BLK_XFER_BYTES
constexpr size_t   DMA_BUF_STATUS  = 0x2000;    // status, 1 B
// The same again for a read of BLK_RUN_BYTES (blk.cpp, RUNS).
constexpr size_t   DMA_BUF_RUN_HEADER = 0x2ff0;   // request header, 16 B
constexpr size_t   DMA_BUF_RUN_DATA   = 0x3000;   // data, BLK_RUN_BYTES
constexpr size_t   DMA_BUF_RUN_STATUS = 0x43000;  // status, 1 B
constexpr uint16_t DMA_QUEUE_SIZE  = 8;
// Descriptor chains: what `blk` puts in the avail ring to start a request.
constexpr uint16_t DMA_CHAIN_READ  = 0;
constexpr uint16_t DMA_CHAIN_WRITE = 2;
constexpr uint16_t DMA_CHAIN_READ_RUN = 4;
// `notify` covers these device registers, offsets from its base.
constexpr size_t   DMA_NOTIFY_BASE        = 0x050;  // in the device's slot
constexpr size_t   DMA_NOTIFY_BYTES       = 0x018;
constexpr size_t   DMA_NOTIFY_QUEUE       = 0x050 - DMA_NOTIFY_BASE;
constexpr size_t   DMA_NOTIFY_IRQ_STATUS  = 0x060 - DMA_NOTIFY_BASE;
constexpr size_t   DMA_NOTIFY_IRQ_ACK     = 0x064 - DMA_NOTIFY_BASE;

// NIC DMA arena layout: descriptor tables and controlq live in the first
// NET_DESC_BYTES (hidden from `nic`); per-queue rings and RX/TX slots follow.
constexpr uint32_t NET_MAX_QUEUES      = 2;
constexpr uint16_t NET_QUEUE_SIZE      = 64;
constexpr uint16_t NET_TX_STD_SLOTS    = 48;
constexpr uint16_t NET_TX_TSO_SLOTS    = 16;
static_assert(NET_TX_STD_SLOTS + NET_TX_TSO_SLOTS == NET_QUEUE_SIZE);
constexpr size_t   NET_SLOT_BYTES      = 2048;
constexpr size_t   NET_TSO_SLOT_BYTES  = 8192;
constexpr size_t   NET_HDR_BYTES       = 12;      // virtio_net_hdr (VERSION_1)
constexpr size_t   NIC_FRAME_MAX       = 1514;    // Ethernet frame, no FCS
constexpr size_t   NIC_FRAME_MIN       = 14;      // header only
constexpr size_t   NIC_TSO_SEGMENTS    = 4;
constexpr size_t   NIC_FRAME_TSO_MAX   = 14 + 20 + 20 + NIC_TSO_SEGMENTS * 1460;
static_assert(NET_HDR_BYTES + NIC_FRAME_MAX <= NET_SLOT_BYTES);
static_assert(NET_HDR_BYTES + NIC_FRAME_TSO_MAX <= NET_TSO_SLOT_BYTES);

constexpr size_t   NET_DESC_BYTES      = 2 * 4096;  // private to `dma`
constexpr size_t   NET_QP_RX_AVAIL     = 0x0000;
constexpr size_t   NET_QP_RX_USED      = 0x0200;
constexpr size_t   NET_QP_TX_AVAIL     = 0x0600;
constexpr size_t   NET_QP_TX_USED      = 0x0800;
constexpr size_t   NET_QP_RX_SLOTS     = 0x1000;
constexpr size_t   NET_QP_TX_STD_SLOTS = NET_QP_RX_SLOTS + NET_QUEUE_SIZE * NET_SLOT_BYTES;
constexpr size_t   NET_QP_TX_TSO_SLOTS = NET_QP_TX_STD_SLOTS + NET_TX_STD_SLOTS * NET_SLOT_BYTES;
constexpr size_t   NET_QP_BYTES        = NET_QP_TX_TSO_SLOTS + NET_TX_TSO_SLOTS * NET_TSO_SLOT_BYTES;
constexpr size_t   NET_BUF_BYTES       = NET_MAX_QUEUES * NET_QP_BYTES;
constexpr size_t   NET_ARENA_BYTES     = NET_DESC_BYTES + NET_BUF_BYTES;
static_assert((NET_QP_BYTES & 4095) == 0);
static_assert((NET_BUF_BYTES & 4095) == 0);

constexpr uint32_t NIC_FEAT_CSUM       = 1u << 0;  // TX partial checksum offload
constexpr uint32_t NIC_FEAT_GUEST_CSUM = 1u << 1;  // RX checksum skip
constexpr uint32_t NIC_FEAT_TSO4       = 1u << 2;  // TX IPv4 TSO offload

// ----------------------------------------------------------------------------
// Paravirtualized NPU accelerator (`external/services/npu.cpp`, virtio-serial)
// ----------------------------------------------------------------------------
// Fixed-frame 256-byte RPC transport over a single-port virtio-serial device
// (DEVICE_ID = 3, queues 0=RX and 1=TX). `dma` fixes all descriptors to
// NPU_MSG_BYTES so `npu` never sees physical addresses or descriptor tables.
constexpr uint16_t NPU_QUEUE_SIZE   = 16;
constexpr uint32_t NPU_MSG_BYTES    = 256;
constexpr uint32_t NPU_TOK_BATCH    = 54;
constexpr uint32_t NPU_MAX_SESSIONS = 4;
constexpr uint32_t NPU_WIRE_MAGIC   = 0x55504E53u;  // "SNPU"

constexpr size_t   NPU_DESC_BYTES  = 4096;         // page 0: private to `dma`
constexpr size_t   NPU_RX_AVAIL    = 0x0000;       // within buf (past page 0)
constexpr size_t   NPU_RX_USED     = 0x0200;
constexpr size_t   NPU_TX_AVAIL    = 0x0400;
constexpr size_t   NPU_TX_USED     = 0x0600;
constexpr size_t   NPU_RX_SLOTS    = 0x1000;       // 16 x 256 = 4096 B
constexpr size_t   NPU_TX_SLOTS    = 0x2000;       // 16 x 256 = 4096 B
constexpr size_t   NPU_BUF_BYTES   = 3 * 4096;
constexpr size_t   NPU_ARENA_BYTES = NPU_DESC_BYTES + NPU_BUF_BYTES;

constexpr int64_t  NPU_OK          = 0;
constexpr int64_t  NPU_BAD_REQUEST = -1;
constexpr int64_t  NPU_NO_DEVICE   = -2;
constexpr int64_t  NPU_IO_ERROR    = -3;
constexpr int64_t  NPU_BUSY        = -4;
constexpr int64_t  NPU_TIMEOUT     = -5;
constexpr int64_t  NPU_INVALID     = -6;  // forged, wrong-type, or closed session
constexpr int64_t  NPU_NO_MEMORY   = -7;
constexpr int64_t  NPU_FULL        = -8;  // all host session slots in use

enum : uint32_t {
  NPU_CALL_OPEN,
  NPU_CALL_CLOSE,
  NPU_CALL_RPC,
  NPU_CALLS,
};
inline constexpr const char* NPU_CALL_NAMES[NPU_CALLS] = {
    "npu.open", "npu.close", "npu.rpc"};

constexpr uint32_t NPU_OP_PING          = 1;
constexpr uint32_t NPU_OP_RESET         = 2;
constexpr uint32_t NPU_OP_PREFILL       = 3;
constexpr uint32_t NPU_OP_SAMPLE        = 4;
constexpr uint32_t NPU_OP_STEP          = 5;
constexpr uint32_t NPU_OP_SESSION_OPEN  = 6;
constexpr uint32_t NPU_OP_SESSION_CLOSE = 7;

constexpr uint32_t NPU_FLAG_FULL   = 1u << 0;

struct alignas(16) NpuFrame {
  uint32_t magic;
  uint32_t op;
  uint32_t seq;
  int32_t  status;
  uint32_t session_id;  // stamped by `npu.cpp` from sealed NpuSession; never caller-trusted
  uint32_t flags;
  uint32_t count;
  uint32_t pos;
  uint32_t extra;
  uint32_t pad_;
  union {
    uint32_t tokens[NPU_TOK_BATCH];
    struct {
      uint64_t file_bytes;
      uint64_t off_ple;
      uint32_t vocab;
      uint32_t dim;
      uint32_t layers;
      uint32_t first_shared;
      uint32_t layer_bits;
      uint32_t ctx;
    } ping;
    struct {
      uint64_t random;
      float    temperature;
      float    top_p;
      uint32_t top_k;
      uint32_t pad_;
    } sample;
    uint8_t raw[216];
  };
};
static_assert(sizeof(NpuFrame) == NPU_MSG_BYTES);

struct alignas(16) NpuInterface {
  Capability open;      // out: OType::EntryPoint -> npu_open_entry
  Capability close;     // out: OType::EntryPoint -> npu_close_entry
  Capability rpc;       // out: OType::EntryPoint -> npu_rpc_entry
  Capability buf;       // in: DmaInterface::npu_buf
  Capability notify;    // in: DmaInterface::npu_notify
  Capability irq_wait;  // in: sched.irq_wait for this virtio-serial slot
  uint32_t slot;        // in: virtio-mmio slot index
  uint32_t pad_;
  int64_t status;       // out: NPU_OK or NPU_NO_DEVICE
};

struct alignas(16) DmaInterface {
  Capability buf;           // out: read/write, blk arena past page 0
  Capability notify;        // out: read/write [DMA_NOTIFY_BASE, + BYTES)
  Capability net_buf;       // out: read/write, NIC arena past NET_DESC_BYTES
  Capability net_notify;    // out: NIC's [DMA_NOTIFY_BASE, + BYTES)
  Capability npu_buf;       // out: read/write, NPU arena past NPU_DESC_BYTES
  Capability npu_notify;    // out: NPU's [DMA_NOTIFY_BASE, + BYTES)
  uint64_t virtio_slot_bytes;  // in: stride between slots in the window
  uint64_t capacity_sectors;   // out: blk device size
  uint32_t virtio_count;    // in: slots in the window
  uint32_t slot;            // out: blk device slot
  int64_t status;           // out: BLK_OK or BLK_NO_DEVICE
  uint32_t net_slot;        // out: NIC device slot
  uint32_t net_features;    // out: NIC_FEAT_*
  uint32_t net_queues;      // out: active RX/TX queue pairs (1..NET_MAX_QUEUES)
  uint8_t mac[6];           // out: NIC MAC address
  uint8_t pad_[2];
  int64_t net_status;       // out: NIC_OK or NIC_NO_DEVICE
  uint32_t npu_slot;        // out: NPU virtio-serial slot
  uint32_t npu_pad_;
  int64_t npu_status;       // out: NPU_OK or NPU_NO_DEVICE
};

// ----------------------------------------------------------------------------
// Block device driver (`boot/blk.cpp`)
// ----------------------------------------------------------------------------
//   int64_t  blk.read(Capability buf, uint64_t sector, uint64_t count) -> BLK_*
//   int64_t  blk.write(Capability buf, uint64_t sector, uint64_t count) -> BLK_*
//   uint64_t blk_paging(Capability)        the pager's thread (blk.cpp, PAGING)
//   int64_t  blk.paging_stop() -> BLK_OK   the pager's thread ends
//   int64_t  blk(Capability block, Capability wake, Capability lock_wait,
//                Capability lock_wake, Capability irq_wait) [2nd call]
// A request is exactly BLK_XFER_BYTES: `count` must be BLK_XFER_BYTES /
// BLK_SECTOR_BYTES (the descriptor chains are fixed, dma.cpp). A read may
// also be exactly BLK_RUN_BYTES, a run of blocks in one request: what makes
// reading a large file take one trip to the device per run instead of one per
// block.
constexpr uint64_t BLK_SECTOR_BYTES = 512;
constexpr uint64_t BLK_XFER_BYTES   = 4096;  // per request: the bounce buffer
constexpr uint64_t BLK_RUN_BYTES    = 256 * 1024;  // or, for a read, this

constexpr int64_t BLK_OK           = 0;
constexpr int64_t BLK_BAD_REQUEST  = -1;  // bad buffer, or a count that is
                                          // neither of the two
constexpr int64_t BLK_NO_DEVICE    = -2;  // no virtio-blk device was found
constexpr int64_t BLK_OUT_OF_RANGE = -3;  // past the end of the device
constexpr int64_t BLK_IO_ERROR     = -4;  // the device reported an error
constexpr int64_t BLK_BUSY         = -5;  // a request is already in flight

// `init` passes on what `dma` returned (DmaInterface).
struct alignas(16) BlkInterface {
  Capability read;          // out: OType::EntryPoint -> blk_read_entry
  Capability write;         // out: OType::EntryPoint -> blk_write_entry
  // The pager's two: null in a build without paging (SIGNETOS_PAGING).
  Capability paging;        // out: OType::EntryPoint -> blk_paging_entry
  Capability paging_stop;   // out: OType::EntryPoint -> blk_paging_stop_entry
  Capability buf;           // in: DmaInterface::buf
  Capability notify;        // in: DmaInterface::notify
  uint64_t capacity_sectors;   // in: device size; out: what `read` and
                               //      `write` serve, less any swap region
  uint64_t swap_pages;      // out: pages of swap; 0: none
  uint32_t slot;            // in: the device's slot, for the console
  int64_t status;           // out: BLK_OK or BLK_NO_DEVICE
};

// ----------------------------------------------------------------------------
// File system (`boot/fs.cpp`)
// ----------------------------------------------------------------------------
// A handle names a file, directory or quota and carries FS_* rights. Each kind
// has its own type: OType::FsFile, OType::FsDir, OType::FsQuota. Every
// handle is opened through another one (`from`, `dir`, `parent`), with at most
// its rights, and its memory is paid for by `memory_quota`. fs.close closes a
// handle and every handle opened through it, and gives their memory back.
// Paths are relative, with no ".", ".." or leading '/'; "" is the handle
// itself. A name is one or more printable characters, no blank or '/'.
// Neither names nor paths have a length limit, and a file can grow until its
// quota or the disk is full.
//
//   int64_t    fs.close(Capability handle)
//   Capability fs.open(Capability from, const char* path, uint32_t rights, Capability memory_quota)
//   Capability fs.create(Capability dir, const char* path, Capability payer, uint32_t flags, Capability memory_quota)
//   Capability fs.quota(Capability parent, const char* name, uint64_t limit, Capability memory_quota)
//   int64_t    fs.read(Capability file, Capability buf, uint64_t offset, uint64_t length)
//   int64_t    fs.write(Capability file, Capability buf, uint64_t offset, uint64_t length, Capability payer)
//   int64_t    fs.list(Capability from, const char* path, Capability buf, uint64_t bytes, uint64_t start) -> entries written
//   int64_t    fs.remove(Capability from, const char* path)
//   int64_t    fs.move(Capability from, const char* from_path, Capability dir, const char* path, Capability payer)
//   int64_t    fs.freeze(Capability file)
//   int64_t    fs.stat(Capability handle, FsStat* out)
//   int64_t    fs.link(Capability dir, const char* path, Capability target, uint32_t rights, Capability payer)
//   int64_t    fs.pay(Capability handle, Capability payer)
//
// Shell-provided on-demand single-file powerbox (`external/services/shell.cpp`):
//   Capability fs.grant(const char* path, uint32_t rights) -> FsFile or status_cap(FS_*)
// Offered only to a foreground program whose manifest asks for "fs.grant".
// Resolves strictly under /home, asks the console user before checking or
// opening anything (default deny, optional downgrade to read-only), refuses
// directories and LINK rights, funds the handle from the program's VM quota,
// and closes it when the program exits.
// Errors: status_cap(FS_*), or a negative FS_*. A null `dir` to fs.create
// makes a temporary, opened through `payer`; it is removed, and `payer`
// refunded, when the handle fs.create returned is closed, unless it was moved
// into a directory first. A write that extends a file needs ADD on `payer`,
// which must be the quota paying for the file or an ancestor of it (if the
// file's payer is closed or out of room, the ancestor takes over paying for
// the file); otherwise `payer` may be null. fs.quota makes quota `name` of
// `parent` (FS_EXISTS if it is there already), with `limit` bytes taken from
// `parent`. The limit is fixed for good: for more room, close or replace it
// with another quota. It needs CHANGE and ADD on `parent`; the handle has
// `parent`'s rights. A null `name` makes a temporary quota: it has no name,
// and ends when the handle fs.quota returned is closed. Nothing is removed
// then: `parent` pays for what it paid for, and has the rest of `limit` back.
// Only temporary quotas can be made out of a temporary one.
// fs.pay makes `payer` pay for a file or directory from now on (the
// directory itself, not what is in it) and refunds the quota that did: it
// needs CHANGE on `handle` and ADD on `payer`, and `payer` must be a quota
// the one that did was made out of, directly or further up (FS_PERMISSION
// otherwise). When every quota on the chain from the old payer up to `payer`
// is closed, the refund drains into `payer` without requiring duplicate room.
// fs.remove removes `path` and everything in it; removing a link removes the
// link, not what it names. Removing a quota closes it and every quota beneath
// it: handles on them become invalid, their names are freed, unused headroom
// returns to the parent immediately, and non-empty closed quotas stay as
// draining records until their last entry or child is gone. fs.move moves
// entry `from_path` of `from` to `path` of `dir`: it needs every right on the
// directory the entry is in, through `from`, and ADD on the destination
// (CHANGE too to replace a file there). A temporary is moved with its own
// handle as `from` and `from_path` "". The entry keeps its payer; a link
// cannot be moved. A new name longer than FS_NAME_INLINE bytes takes blocks
// of its own: `payer` pays for them, and needs ADD and to be the entry's
// payer or an ancestor of it. Otherwise `payer` may be null.
//
// LISTING: fs.list writes the entries of `path` under `from` into `buf`, from
// the `start`th on (0 is the first): for each, an FsDirEntry and then its
// name and a NUL, fs_dir_entry_bytes(name_length) bytes in all, as many whole
// ones as fit in `bytes`. It returns how many it wrote, 0 once there are no
// more. If not even the first fits, it writes just that one's FsDirEntry
// (when `bytes` has room for it), whose `name_length` says what it needs, and
// returns FS_TOO_LARGE.
//
// LINKS: fs.link makes entry `path` of `dir` name `target`, with `rights` (at
// most the target handle's, never LINK). The target handle needs LINK. Opening
// through a link gives at most the link's rights.
//
// COSTS: an entry costs its payer FS_ENTRY_COST; a name longer than
// FS_NAME_INLINE bytes, and a file, a block for each FS_BLOCK_BYTES of it,
// plus about one more per 1024 blocks for tree index blocks. A quota costs
// its parent its limit, FS_QUOTA_COST, and a long name's blocks.

constexpr uint64_t FS_BLOCK_BYTES = 4096;  // allocation unit on disk
constexpr uint64_t FS_ENTRY_COST  = 1024;  // entry quota charge
constexpr uint64_t FS_QUOTA_COST  = 1024;  // quota record charge
constexpr size_t   FS_NAME_INLINE = 20;    // a longer name takes blocks

constexpr uint32_t FS_READ   = 1;  // read; list and open inside
constexpr uint32_t FS_ADD    = 2;  // append; create inside; pay with a quota
constexpr uint32_t FS_CHANGE = 4;  // overwrite, freeze, delete; split a quota
constexpr uint32_t FS_ALL    = FS_READ | FS_ADD | FS_CHANGE;
constexpr uint32_t FS_LINK   = 8;  // may be linked to (fs.link)

constexpr uint32_t FS_CREATE_DIR = 1;     // fs.create flag
constexpr uint64_t FS_APPEND = ~0ULL;     // fs.write offset: at the end

constexpr int64_t FS_OK          = 0;
constexpr int64_t FS_BAD_REQUEST = -1;   // malformed request, path or buffer
constexpr int64_t FS_INVALID     = -2;   // not a live handle
constexpr int64_t FS_PERMISSION  = -3;   // missing right
constexpr int64_t FS_QUOTA       = -4;   // disk quota exhausted
constexpr int64_t FS_NO_MEMORY   = -5;   // memory quota exhausted
constexpr int64_t FS_NOT_FOUND   = -6;
constexpr int64_t FS_EXISTS      = -7;
constexpr int64_t FS_FROZEN      = -8;
constexpr int64_t FS_TOO_LARGE   = -9;   // past what an entry can record; fs.list: no room
constexpr int64_t FS_IO_ERROR    = -10;
constexpr int64_t FS_DISK_FULL   = -11;
constexpr int64_t FS_NOT_MOUNTED = -12;
constexpr int64_t FS_NOT_DIR     = -13;  // directory or quota needed
constexpr int64_t FS_IS_DIR      = -14;  // file needed
constexpr int64_t FS_BUSY        = -15;  // lock unavailable

// FsDirEntry and FsStat flags
constexpr uint32_t FS_ENTRY_DIR    = 2;
constexpr uint32_t FS_ENTRY_QUOTA  = 4;
constexpr uint32_t FS_ENTRY_FROZEN = 8;
constexpr uint32_t FS_ENTRY_LINK   = 16;

// What fs.list writes for an entry; its name and a NUL follow.
struct FsDirEntry {
  uint64_t size;            // file: bytes; quota: limit
  uint32_t flags;           // FS_ENTRY_*
  uint32_t name_length;     // bytes, not counting the NUL
};

// The bytes fs.list writes for an entry with a name of `name_length` bytes:
// the next entry is that far on, as aligned as the first.
constexpr uint64_t fs_dir_entry_bytes(uint64_t name_length) {
  return (sizeof(FsDirEntry) + name_length + 1 + alignof(FsDirEntry) - 1) &
         ~(alignof(FsDirEntry) - 1);
}

struct alignas(16) FsStat {
  uint64_t size;            // file: bytes; quota: limit
  uint64_t used;            // quota: used; else what it costs
  uint32_t flags;           // FS_ENTRY_*
  uint32_t rights;          // FS_*
};

// Order of FsInterface::call.
enum : uint32_t {
  FS_CALL_CLOSE, FS_CALL_OPEN, FS_CALL_CREATE, FS_CALL_QUOTA, FS_CALL_READ,
  FS_CALL_WRITE, FS_CALL_LIST, FS_CALL_REMOVE, FS_CALL_MOVE, FS_CALL_FREEZE,
  FS_CALL_STAT, FS_CALL_LINK, FS_CALL_PAY, FS_CALLS
};
inline constexpr const char* FS_CALL_NAMES[FS_CALLS] = {
    "fs.close", "fs.open",   "fs.create", "fs.quota",  "fs.read", "fs.write",
    "fs.list",  "fs.remove", "fs.move",   "fs.freeze", "fs.stat", "fs.link",
    "fs.pay"};

struct alignas(16) FsInterface {
  Capability memory_quota;    // in: QuotaVm paying for the two handles
  Capability root_dir;        // out: `/`, FS_ALL
  Capability root_quota;      // out: root quota, FS_ALL
  Capability call[FS_CALLS];  // out: OType::EntryPoint
  uint64_t capacity_sectors;  // in: the device's size (BlkInterface)
  uint64_t total_bytes;       // out: root quota limit
  uint64_t used_bytes;        // out: root quota spent
  int64_t status;             // out: FS_*
  uint32_t formatted;         // out: 1 if a fresh file system was written
  uint32_t pad_;
};

// ----------------------------------------------------------------------------
// Network interface driver (`external/services/nic.cpp`)
// ----------------------------------------------------------------------------
//   int64_t nic.send(uint64_t queue, Capability descs, Capability data, uint64_t count)
//   int64_t nic.recv(uint64_t queue, Capability descs, Capability data, uint64_t max_count, uint64_t timeout_us)
//
// Batched raw Ethernet frames (up to NIC_BATCH_MAX per call). Only `net` holds
// these entries.
constexpr int64_t  NIC_OK          = 0;
constexpr int64_t  NIC_BAD_REQUEST = -1;
constexpr int64_t  NIC_NO_DEVICE   = -2;
constexpr int64_t  NIC_BUSY        = -3;
constexpr int64_t  NIC_TOO_LARGE   = -4;
constexpr size_t   NIC_BATCH_MAX   = 16;

constexpr uint32_t NIC_PKT_CSUM_TCP = 1u << 0;  // TX: partial TCP checksum
constexpr uint32_t NIC_PKT_CSUM_UDP = 1u << 1;  // TX: partial UDP checksum
constexpr uint32_t NIC_PKT_TSO4     = 1u << 2;  // TX: 4-MSS IPv4 TSO burst
constexpr uint32_t NIC_PKT_CSUM_OK  = 1u << 3;  // RX: host validated/deferred csum

struct alignas(16) NicPktDesc {
  uint32_t offset;  // byte offset inside the data buffer
  uint32_t len;     // frame length
  uint32_t flags;   // NIC_PKT_*
  uint32_t pad_;
};

struct alignas(16) NicInterface {
  Capability send;          // out: OType::EntryPoint -> nic_send_entry
  Capability recv;          // out: OType::EntryPoint -> nic_recv_entry
  Capability buf;           // in: DmaInterface::net_buf
  Capability notify;        // in: DmaInterface::net_notify
  Capability irq_wait;      // in: device's sched.irq_wait, or null
  uint32_t features;        // in: DmaInterface::net_features
  uint32_t queues;          // in: DmaInterface::net_queues
  uint8_t mac[6];           // in: DmaInterface::mac
  uint8_t pad_[2];
  uint32_t slot;            // in: device's slot
  int64_t status;           // out: NIC_OK or NIC_NO_DEVICE
};

// ----------------------------------------------------------------------------
// Network service (`external/services/net.cpp`)
// ----------------------------------------------------------------------------
// Resource budgets and access rights are strictly separate sealed handle types:
//   - OType::NetQuota  bounds TX bytes, RX bytes and open sockets ONLY. It
//                      grants zero network access.
//   - OType::NetReach  grants network access within a reach (IPv4 prefix,
//                      remote/local port ranges, protocol mask) and operation
//                      rights (SEND, RECV, CONNECT, LISTEN, DERIVE). It pays
//                      for nothing.
//   - OType::NetSocket names a live UDP or TCP socket with per-handle rights
//                      (and for UDP/listeners, an attenuable reach).
//
// Every handle is a caller-funded record paid for by `memory_quota` and forms
// a tree of handles opened/derived through it. `net.close(h)` closes `h` and
// every handle opened/derived through `h` immediately (for instant revocation).
// Closing a `NetQuota` immediately stops new charges and refunds unused budget
// to its parent (spent TX/RX bytes remain charged to the parent); any live
// sockets still referencing it cannot spend further bytes and free its
// tombstone when they close.
//
//   int64_t    net.close(Capability handle)
//   Capability net.quota(Capability parent, const NetQuotaSpec* spec, Capability memory_quota)
//   Capability net.derive(Capability from, const NetReach* reach, uint32_t rights, Capability memory_quota)
//   int64_t    net.stat(Capability handle, NetStat* out)
//   Capability net.open(Capability reach, Capability payer, uint64_t local_port, Capability memory_quota)
//   int64_t    net.sendto(Capability sock, Capability buf, uint64_t len, uint64_t ip, uint64_t port)
//   int64_t    net.recvfrom(Capability sock, Capability buf, uint64_t cap, NetAddr* from, uint64_t timeout_us)
//   Capability net.connect(Capability reach, Capability payer, uint64_t ip, uint64_t port, Capability memory_quota)
//   Capability net.listen(Capability reach, Capability payer, uint64_t port, Capability memory_quota)
//   Capability net.accept(Capability listener, Capability payer, uint64_t timeout_us, Capability memory_quota)
//   int64_t    net.send(Capability sock, Capability buf, uint64_t len)
//   int64_t    net.recv(Capability sock, Capability buf, uint64_t cap, uint64_t timeout_us)
//   Capability net.ring(Capability sock, Capability memory_quota)
//   int64_t    net.ring_sync(Capability sock, uint64_t timeout_us)

constexpr uint8_t  NET_PROTO_UDP       = 1;
constexpr uint8_t  NET_PROTO_TCP       = 2;
constexpr uint8_t  NET_PROTO_ALL       = NET_PROTO_UDP | NET_PROTO_TCP;

constexpr uint32_t NET_RIGHT_SEND      = 1u << 0;  // sendto, send
constexpr uint32_t NET_RIGHT_RECV      = 1u << 1;  // recvfrom, recv
constexpr uint32_t NET_RIGHT_CONNECT   = 1u << 2;  // TCP connect, UDP open(port 0)
constexpr uint32_t NET_RIGHT_LISTEN    = 1u << 3;  // TCP listen/accept, UDP bind fixed port
constexpr uint32_t NET_RIGHT_DERIVE    = 1u << 4;  // derive/narrow child handles or quotas
constexpr uint32_t NET_RIGHT_PAY       = 1u << 5;  // NetQuota: fund sockets and traffic

constexpr uint32_t NET_RIGHT_IO        = NET_RIGHT_SEND | NET_RIGHT_RECV;
constexpr uint32_t NET_RIGHT_CLIENT    = NET_RIGHT_CONNECT | NET_RIGHT_IO;
constexpr uint32_t NET_RIGHT_SERVER    = NET_RIGHT_LISTEN | NET_RIGHT_IO;
constexpr uint32_t NET_RIGHT_REACH_ALL = NET_RIGHT_SEND | NET_RIGHT_RECV |
                                         NET_RIGHT_CONNECT | NET_RIGHT_LISTEN |
                                         NET_RIGHT_DERIVE;
constexpr uint32_t NET_RIGHT_QUOTA_ALL = NET_RIGHT_PAY | NET_RIGHT_DERIVE;
constexpr uint32_t NET_RIGHT_SOCK_ALL  = NET_RIGHT_SEND | NET_RIGHT_RECV |
                                         NET_RIGHT_LISTEN | NET_RIGHT_DERIVE;

constexpr uint32_t NET_KIND_QUOTA      = 1;
constexpr uint32_t NET_KIND_REACH      = 2;
constexpr uint32_t NET_KIND_SOCKET     = 3;

constexpr size_t   NET_DATAGRAM_MAX    = 1472;   // UDP payload on 1500-byte MTU
constexpr size_t   NET_SOCKET_RX_SLOTS = 8;      // UDP datagrams buffered per socket
constexpr size_t   NET_TCP_RX_RING     = 16384;  // TCP RX buffer per socket (power of 2)
constexpr size_t   NET_TCP_TX_RING     = 16384;  // TCP TX buffer per socket (power of 2)
constexpr size_t   NET_TCP_MSS         = 1460;
constexpr size_t   NET_LISTEN_BACKLOG  = 128;
constexpr size_t   NET_RING_SLOTS      = 16;     // shared app ring TX/RX slots (power of 2)
constexpr size_t   NET_RING_DATA_MAX   = NET_DATAGRAM_MAX;
constexpr uint64_t NET_UDP_OVERHEAD    = 28;     // IPv4 + UDP headers
constexpr uint64_t NET_TCP_OVERHEAD    = 40;     // IPv4 + TCP headers
constexpr uint64_t NET_TCP_SYN_COST    = 44;
constexpr uint64_t NET_ECHO_PER_SECOND = 8;
constexpr uint64_t NET_WAIT_FOREVER    = ~0ULL;
constexpr size_t   NET_REACH_STR_MAX   = 64;

constexpr int64_t NET_OK            = 0;
constexpr int64_t NET_BAD_REQUEST   = -1;   // malformed request, buffer, port or reach
constexpr int64_t NET_INVALID       = -2;   // not a live handle of the required type
constexpr int64_t NET_PERMISSION    = -3;   // missing required right
constexpr int64_t NET_QUOTA         = -4;   // TX/RX bytes or socket budget exhausted
constexpr int64_t NET_NO_MEMORY     = -5;   // memory_quota could not pay
constexpr int64_t NET_BUSY          = -6;   // lock unavailable, TX full, or accept busy
constexpr int64_t NET_REACH         = -7;   // target outside reach
constexpr int64_t NET_PORT_IN_USE   = -8;
constexpr int64_t NET_UNREACHABLE   = -9;   // no ARP reply
constexpr int64_t NET_TIMED_OUT     = -10;
constexpr int64_t NET_KILLED        = -11;
constexpr int64_t NET_NO_DEVICE     = -12;
constexpr int64_t NET_TOO_LARGE     = -13;
constexpr int64_t NET_NOT_CONNECTED = -14;
constexpr int64_t NET_RESET         = -15;
constexpr int64_t NET_WRONG_PROTO   = -16;

// Network reach: IPv4 prefix (host byte order), remote port range, local port
// range, and protocol bitmask (user/netspec.hpp).
struct NetReach {
  uint32_t addr;
  uint8_t bits;
  uint8_t protos;
  uint16_t port_lo;
  uint16_t port_hi;
  uint16_t lport_lo;
  uint16_t lport_hi;
  uint8_t pad_[2];
};
static_assert(sizeof(NetReach) == 16);

struct alignas(16) NetAddr {
  uint32_t ip;              // host byte order
  uint16_t port;
  uint8_t pad_[10];
};

// Input to `net.quota`: immutable limits and rights for a child NetQuota.
struct alignas(16) NetQuotaSpec {
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint32_t sockets;
  uint32_t rights;          // subset of parent's NET_RIGHT_QUOTA_ALL
  uint64_t pad_;
};

// Output of `net.stat`: inspects any NetQuota, NetReach, or NetSocket handle.
struct alignas(16) NetStat {
  uint32_t kind;            // NET_KIND_*
  uint32_t rights;          // NET_RIGHT_*
  NetReach reach;           // REACH / SOCKET
  uint64_t tx_limit;        // QUOTA
  uint64_t tx_used;         // QUOTA
  uint64_t rx_limit;        // QUOTA
  uint64_t rx_used;         // QUOTA
  uint32_t sock_limit;      // QUOTA
  uint32_t sock_used;       // QUOTA
  uint32_t proto;           // SOCKET: NET_PROTO_*
  uint32_t state;           // SOCKET: TCP_* / 0
  uint32_t remote_ip;       // SOCKET (TCP)
  uint16_t local_port;      // SOCKET
  uint16_t remote_port;     // SOCKET (TCP)
};

// Shared data-only ring returned by `net.ring`. Contains no pointers or
// capabilities; `net` keeps authoritative consumer/producer indices privately.
struct alignas(16) NetRingSlot {
  uint32_t ip;       // UDP: dst on TX, src on RX (host byte order)
  uint16_t port;     // UDP: dst on TX, src on RX (host byte order)
  uint16_t len;      // payload bytes (0..NET_RING_DATA_MAX)
  int32_t  status;   // completion status written by net (NET_OK or NET_*)
  uint32_t flags;    // reserved
  uint8_t  data[NET_RING_DATA_MAX];
};
struct alignas(64) NetRing {
  uint32_t tx_prod;  // written by app
  uint32_t tx_cons;  // written by net (mirror)
  uint32_t rx_prod;  // written by net (mirror)
  uint32_t rx_cons;  // written by app
  uint32_t pad_[12];
  NetRingSlot tx[NET_RING_SLOTS];
  NetRingSlot rx[NET_RING_SLOTS];
};
static_assert(sizeof(NetRing) <= 64 * 1024);

// Order of NetInterface::call.
enum : uint32_t {
  NET_CALL_CLOSE, NET_CALL_QUOTA, NET_CALL_DERIVE, NET_CALL_STAT,
  NET_CALL_OPEN, NET_CALL_SENDTO, NET_CALL_RECVFROM,
  NET_CALL_CONNECT, NET_CALL_LISTEN, NET_CALL_ACCEPT,
  NET_CALL_SEND, NET_CALL_RECV, NET_CALL_RING, NET_CALL_RING_SYNC, NET_CALLS
};
inline constexpr const char* NET_CALL_NAMES[NET_CALLS] = {
    "net.close",   "net.quota",     "net.derive",  "net.stat",
    "net.open",    "net.sendto",    "net.recvfrom",
    "net.connect", "net.listen",    "net.accept",
    "net.send",    "net.recv",      "net.ring",    "net.ring_sync"};

struct alignas(16) NetInterface {
  Capability memory_quota;     // in: QuotaVm paying for root_reach + root_quota
  Capability root_reach;       // out: OType::NetReach ("any", NET_RIGHT_REACH_ALL)
  Capability root_quota;       // out: OType::NetQuota (unlimited, NET_RIGHT_QUOTA_ALL)
  Capability call[NET_CALLS];  // out: OType::EntryPoint
  Capability rx_thread;        // out: OType::EntryPoint -> net_rx_entry
  Capability stop;             // out: OType::EntryPoint -> net_stop_entry
  uint64_t timebase_hz;        // in: `time` CSR frequency
  uint32_t ip;                 // in: host byte order
  uint32_t netmask;            // in
  uint32_t gateway;            // in
  uint32_t features;           // in: DmaInterface::net_features
  uint32_t queues;             // in: DmaInterface::net_queues
  uint8_t mac[6];              // in: DmaInterface::mac
  uint8_t pad_[2];
  int64_t status;              // out: NET_OK or NET_NO_DEVICE
};

// ----------------------------------------------------------------------------
// HTTP policy service (`external/services/http.cpp`)
// ----------------------------------------------------------------------------
// Sealed URL/method handles with credential isolation, built on `net` and
// `sealer`. Callers of `http.request` do not need any `net.*` handles or
// access to the attached credential header.
//
//   Capability http.endpoint(Capability net_reach, Capability net_quota,
//                            const HttpEndpointSpec* spec,
//                            Capability cred_header, Capability memory_quota)
//   Capability http.derive(Capability parent, const HttpDeriveSpec* spec,
//                          Capability memory_quota)
//   int64_t    http.close(Capability endpoint)
//   int64_t    http.stat(Capability endpoint, HttpStat* out)
//   int64_t    http.request(Capability endpoint, const HttpRequest* req,
//                           Capability req_body, Capability resp_buf,
//                           HttpResponse* out)

constexpr uint32_t HTTP_METHOD_GET    = 1u << 0;
constexpr uint32_t HTTP_METHOD_HEAD   = 1u << 1;
constexpr uint32_t HTTP_METHOD_POST   = 1u << 2;
constexpr uint32_t HTTP_METHOD_PUT    = 1u << 3;
constexpr uint32_t HTTP_METHOD_DELETE = 1u << 4;
constexpr uint32_t HTTP_METHOD_ALL    = HTTP_METHOD_GET | HTTP_METHOD_HEAD |
                                        HTTP_METHOD_POST | HTTP_METHOD_PUT |
                                        HTTP_METHOD_DELETE;

constexpr uint32_t HTTP_RIGHT_CALL    = 1u << 0;
constexpr uint32_t HTTP_RIGHT_DERIVE  = 1u << 1;
constexpr uint32_t HTTP_RIGHT_ALL     = HTTP_RIGHT_CALL | HTTP_RIGHT_DERIVE;

constexpr uint32_t HTTP_DERIVE_DROP_CRED = 1u << 0;

constexpr size_t HTTP_HOST_MAX        = 64;
constexpr size_t HTTP_PREFIX_MAX      = 128;
constexpr size_t HTTP_PATH_MAX        = 256;
constexpr size_t HTTP_CRED_MAX        = 256;
constexpr size_t HTTP_CTYPE_MAX       = 64;
constexpr size_t HTTP_REQ_BODY_MAX    = 16384;
constexpr size_t HTTP_RESP_BODY_MAX   = 32768;

constexpr int64_t HTTP_OK             = 0;
constexpr int64_t HTTP_BAD_REQUEST    = -1;
constexpr int64_t HTTP_INVALID        = -2;
constexpr int64_t HTTP_PERMISSION     = -3;
constexpr int64_t HTTP_METHOD         = -4;
constexpr int64_t HTTP_PATH           = -5;
constexpr int64_t HTTP_TOO_LARGE      = -6;
constexpr int64_t HTTP_NET_ERROR      = -7;
constexpr int64_t HTTP_NO_MEMORY      = -8;
constexpr int64_t HTTP_BUSY           = -9;
constexpr int64_t HTTP_BAD_RESPONSE   = -10;

struct alignas(16) HttpEndpointSpec {
  uint32_t ip;                          // host byte order
  uint16_t port;
  uint16_t pad_;
  uint32_t methods;                     // HTTP_METHOD_* bitmask
  uint32_t rights;                      // HTTP_RIGHT_*
  uint32_t max_req_bytes;               // <= HTTP_REQ_BODY_MAX
  uint32_t max_resp_bytes;              // <= HTTP_RESP_BODY_MAX
  char host[HTTP_HOST_MAX];             // NUL-terminated Host header value
  char path_prefix[HTTP_PREFIX_MAX];    // NUL-terminated, starts with '/'
};

struct alignas(16) HttpDeriveSpec {
  uint32_t methods;                     // non-empty subset of parent methods
  uint32_t rights;                      // subset of parent rights
  uint32_t max_req_bytes;               // <= parent max_req_bytes
  uint32_t max_resp_bytes;              // <= parent max_resp_bytes
  uint32_t flags;                       // HTTP_DERIVE_DROP_CRED
  uint32_t pad_;
  char path_prefix[HTTP_PREFIX_MAX];    // empty = keep parent, else must narrow
};

struct alignas(16) HttpRequest {
  uint32_t method;                      // single HTTP_METHOD_* bit
  uint32_t req_len;                     // bytes in req_body
  uint32_t resp_cap;                    // max bytes caller wants in resp_buf
  uint32_t timeout_us;                  // 0 = default (5s)
  char path[HTTP_PATH_MAX];             // NUL-terminated, starts with '/'
  char content_type[HTTP_CTYPE_MAX];    // optional, e.g. "application/json"
};

struct alignas(16) HttpResponse {
  uint32_t status_code;                 // HTTP status code (e.g. 200, 404)
  uint32_t body_len;                    // bytes written into resp_buf
  uint32_t total_len;                   // Content-Length if known, else body_len
  uint32_t truncated;                   // 1 if body exceeded resp_cap
};

// Public metadata only; never exposes the attached credential header.
struct alignas(16) HttpStat {
  uint32_t ip;
  uint16_t port;
  uint16_t pad_;
  uint32_t methods;
  uint32_t rights;
  uint32_t max_req_bytes;
  uint32_t max_resp_bytes;
  uint32_t has_credential;
  uint32_t pad2_;
  uint64_t requests_ok;
  uint64_t requests_denied;
  char host[HTTP_HOST_MAX];
  char path_prefix[HTTP_PREFIX_MAX];
};

// Shell-provided on-demand HTTP endpoint powerbox (`external/services/shell.cpp`):
//   Capability http.grant(const HttpGrantRequest* req) -> HttpEndpoint or status_cap(HTTP_*)
// Offered only to a foreground program whose manifest asks for "http.grant".
// Validates all fields strictly, prompts the console user BEFORE resolving DNS
// or minting anything (default deny, optional downgrade to GET-only), pins the
// sealed HttpEndpoint to the resolved IPv4:port, host, path_prefix, approved
// methods, HTTP_RIGHT_CALL only (no DERIVE), and a bounded per-grant NetQuota
// funded from the program's VM quota. Revoked automatically when the program
// exits.
struct alignas(16) HttpGrantRequest {
  uint16_t port;                        // 0 = 80; 1..65535
  uint16_t pad_;
  uint32_t methods;                     // non-empty subset of HTTP_METHOD_*
  char host[HTTP_HOST_MAX];             // IPv4 literal or hostname, NUL-terminated
  char path_prefix[HTTP_PREFIX_MAX];    // canonical path starting with '/'
};

enum : uint32_t {
  HTTP_CALL_ENDPOINT,
  HTTP_CALL_DERIVE,
  HTTP_CALL_CLOSE,
  HTTP_CALL_STAT,
  HTTP_CALL_REQUEST,
  HTTP_CALLS
};
inline constexpr const char* HTTP_CALL_NAMES[HTTP_CALLS] = {
    "http.endpoint", "http.derive", "http.close", "http.stat", "http.request"};

// ----------------------------------------------------------------------------
// Applications (`external/apps/*.cpp`)
// ----------------------------------------------------------------------------
constexpr size_t APP_ARGS_MAX = 256;
constexpr size_t APP_CAPS_MAX = 2;

struct alignas(16) AppRequest {
  char args[APP_ARGS_MAX];        // in: the rest of the command line, NUL-terminated
  int64_t status;                 // out: the program's exit status; 0 is success
  uint64_t ticks_per_us;          // in: `time` ticks per us (from DTB timebase-frequency)
  Capability caps[APP_CAPS_MAX];  // in: capabilities handed in for this run, or null
};

// ============================================================================
// 1. `init` Compartment Capability Table Layout (`cgp`)
// ============================================================================

constexpr size_t RW_SLOT_PROVISIONED_BASE    = RW_SLOT_SCHED_RUN + 1;
constexpr size_t RW_SLOT_UART_QUOTA          = RW_SLOT_PROVISIONED_BASE + 0;
constexpr size_t RW_SLOT_UART_COMP           = RW_SLOT_PROVISIONED_BASE + 1;
constexpr size_t RW_SLOT_UART_SENTRY         = RW_SLOT_PROVISIONED_BASE + 2;
constexpr size_t RW_SLOT_NAMING_QUOTA        = RW_SLOT_PROVISIONED_BASE + 3;
constexpr size_t RW_SLOT_NAMING_COMP         = RW_SLOT_PROVISIONED_BASE + 4;
constexpr size_t RW_SLOT_NAMING_SENTRY       = RW_SLOT_PROVISIONED_BASE + 5;
constexpr size_t RW_SLOT_SCHED_QUOTA         = RW_SLOT_PROVISIONED_BASE + 6;
constexpr size_t RW_SLOT_SCHED_COMP          = RW_SLOT_PROVISIONED_BASE + 7;
constexpr size_t RW_SLOT_SCHED_SENTRY        = RW_SLOT_PROVISIONED_BASE + 8;
constexpr size_t RW_SLOT_FS_QUOTA            = RW_SLOT_PROVISIONED_BASE + 9;
constexpr size_t RW_SLOT_FS_COMP             = RW_SLOT_PROVISIONED_BASE + 10;
constexpr size_t RW_SLOT_FS_SENTRY           = RW_SLOT_PROVISIONED_BASE + 11;
constexpr size_t RW_SLOT_SHELL_VM_QUOTA      = RW_SLOT_PROVISIONED_BASE + 12;
constexpr size_t RW_SLOT_SHELL_T_QUOTA       = RW_SLOT_PROVISIONED_BASE + 13;
constexpr size_t RW_SLOT_SHELL_COMP          = RW_SLOT_PROVISIONED_BASE + 14;
constexpr size_t RW_SLOT_SHELL_SENTRY        = RW_SLOT_PROVISIONED_BASE + 15;
constexpr size_t RW_SLOT_SHELL_THREAD        = RW_SLOT_PROVISIONED_BASE + 16;
constexpr size_t RW_SLOT_NAMING_PUBLISH      = RW_SLOT_PROVISIONED_BASE + 17;
constexpr size_t RW_SLOT_NAMING_LOOKUP       = RW_SLOT_PROVISIONED_BASE + 18;
constexpr size_t RW_SLOT_NAMING_PROOF        = RW_SLOT_PROVISIONED_BASE + 19;
constexpr size_t RW_SLOT_SCHED_NODE_FUNDING  = RW_SLOT_PROVISIONED_BASE + 20;
constexpr size_t RW_SLOT_SHELL_SCHED_QUOTA   = RW_SLOT_PROVISIONED_BASE + 21;
constexpr size_t RW_SLOT_BLK_QUOTA           = RW_SLOT_PROVISIONED_BASE + 22;
constexpr size_t RW_SLOT_BLK_COMP            = RW_SLOT_PROVISIONED_BASE + 23;
constexpr size_t RW_SLOT_BLK_SENTRY          = RW_SLOT_PROVISIONED_BASE + 24;
constexpr size_t RW_SLOT_SEALER_QUOTA        = RW_SLOT_PROVISIONED_BASE + 25;
constexpr size_t RW_SLOT_SEALER_COMP         = RW_SLOT_PROVISIONED_BASE + 26;
constexpr size_t RW_SLOT_SEALER_SENTRY       = RW_SLOT_PROVISIONED_BASE + 27;
constexpr size_t RW_SLOT_NIC_QUOTA           = RW_SLOT_PROVISIONED_BASE + 28;
constexpr size_t RW_SLOT_NIC_COMP            = RW_SLOT_PROVISIONED_BASE + 29;
constexpr size_t RW_SLOT_NIC_SENTRY          = RW_SLOT_PROVISIONED_BASE + 30;
constexpr size_t RW_SLOT_NET_QUOTA           = RW_SLOT_PROVISIONED_BASE + 31;
constexpr size_t RW_SLOT_NET_COMP            = RW_SLOT_PROVISIONED_BASE + 32;
constexpr size_t RW_SLOT_NET_SENTRY          = RW_SLOT_PROVISIONED_BASE + 33;
constexpr size_t RW_SLOT_NET_RX_THREAD       = RW_SLOT_PROVISIONED_BASE + 34;
static_assert(RW_SLOT_NET_RX_THREAD < compartment::CAP_SLOTS,
              "init's capability table is too small for its recorded slots");

__attribute__((always_inline)) inline constexpr size_t syscall_slot(
    syscall::Id id) {
  return RW_SLOT_SYSCALL_BASE + static_cast<size_t>(id);
}

}  // namespace signetos::init
