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
// syscall.hpp - SignetOS microkernel system call interface
//
// The complete kernel ABI: every call is in SIGNETOS_SYSCALLS below. Nothing
// outside this header is reachable by a compartment.
//
// Calls are `extern "C"` because they are reached by jumping through a sealed
// sentry held in the caller's capability table, so the symbol names must be
// stable and unmangled.
//
// Handle types are all `void*` at the machine level; CHERI does not distinguish
// them. The distinct typedefs exist so a signature says which object type the
// hardware CT field is expected to carry.
//

#include <stdint.h>
#include <stddef.h>
#include <signetos/types.hpp>

// --- Handle types ----------------------------------------------------------

using capability_t             = signetos::Capability;  // any memory capability
using capability_data_t        = signetos::Capability;  // non-executable memory
using capability_exec_t        = signetos::Capability;  // executable, unsealed

using capability_quota_vm_t         = signetos::Capability;  // OTYPE_QUOTA_VM
using capability_quota_thread_mem_t = signetos::Capability;  // OTYPE_QUOTA_THREAD_MEM
using capability_compartment_t      = signetos::Capability;  // OTYPE_COMPARTMENT
using capability_thread_t           = signetos::Capability;  // OTYPE_THREAD
using Sentry                       = signetos::Sentry;
using capability_sentry_t           = Sentry;                // OTYPE_SENTRY

// --- sys_vm_allocate flags -------------------------------------------------

// Every allocation comes back zeroed, at addresses never handed out before.
//
// FLAG_DMA: memory a device will be pointed at. The allocation is one
// physically contiguous run, and its first 8 bytes hold the physical address
// of its base (everything else is zero). A device without an IOMMU needs that
// address, and it is the one fact about its memory a compartment cannot learn
// itself; it reveals nothing about anyone else's memory, and a compartment
// that can program a DMA engine can reach all of RAM anyway. Refused (null)
// if the run is not contiguous. Nothing moves memory today; anything that
// does later must leave these allocations where they are.
constexpr uint32_t FLAG_DMA = (1u << 0);

// FLAG_REVOCABLE: memory its owner will hand out in pieces and take back
// with `sys_revoke`, such as a heap arena. Only parts of these can be
// revoked. The kernel keeps one bit per 16 bytes of it, the revocation marks,
// and charges them to the same quota: one page per 512KB, rounded up, so 4KB
// for anything up to 512KB.
constexpr uint32_t FLAG_REVOCABLE = (1u << 1);

// --- sys_compartment_create flags ------------------------------------------

// COMPARTMENT_PAGEABLE: what the compartment allocates may be moved to swap
// and back (vm.hpp, PAGING), FLAG_DMA memory excepted. Without it all of its
// memory stays in RAM, as it does in a kernel built without paging, which
// takes the flag and does nothing with it. Not for anything the pager
// depends on (vm.hpp, WHAT MUST NOT WAIT).
constexpr uint32_t COMPARTMENT_PAGEABLE = (1u << 0);

extern "C" {

// --- Virtual memory --------------------------------------------------------

// Every call here that takes a `comp` changes what is in it, so `comp` must
// be a handle with Permit_Store (compartment.hpp, WHO HOLDS WHICH HANDLE): a
// compartment's own, not the destroy-only one its creator holds.

// Allocates `size` bytes, rounded up to whole pages and, where no capability
// can be bounded to exactly that, on to the next size one can. Debits
// `mem_quota` for what it allocates, and tags the mapping to `comp`. Returns
// a capability bounded to exactly the allocation, or NULL: if `mem_quota`
// cannot cover the rounded size, say.
capability_t sys_vm_allocate(
    capability_compartment_t  comp,
    capability_quota_vm_t     mem_quota,
    size_t                    size,
    uint32_t                  flags
);

// Frees `mem_capability` and credits the bytes back to `mem_quota`. The range
// is quarantined, not unmapped: it stays reachable until the revocation sweep.
// Returns a `Status` (0 = Ok).
uint64_t sys_vm_deallocate(
    capability_compartment_t comp,
    capability_quota_vm_t    mem_quota,
    capability_t             mem_capability
);

// Creates a copy-on-write alias of `src_memory`. Full `len` is debited up front.
// `src_memory` must be global: a local (thread-stack-derived) source is refused.
capability_t sys_cow(
    capability_compartment_t comp,
    capability_quota_vm_t    mem_quota,
    capability_data_t        src_memory,
    size_t                   len
);

// Marks `mem_cap`'s range, so that every capability whose BASE lies in it is
// revoked (revoke.hpp, THE BASE RULE): the way an owner takes back part of
// an allocation it keeps, such as an object its heap is freeing. The range
// must lie inside one of `comp`'s own FLAG_REVOCABLE allocations, must not
// include that allocation's first byte, which is where the owner's own
// capability to the allocation is based, and must start and end on a
// multiple of 16 bytes. Returns the range's epoch, N: the number of the next
// sweep to start, which is the first to cover it (revoke.hpp, EPOCHS). The
// range may be reused once `sys_revoke_query()` reaches N. Returns 0 if the
// range was refused. It never starts a sweep, and is never refused because
// one is running.
uint64_t sys_revoke(
    capability_compartment_t comp,
    capability_t             mem_cap
);

// How many sweeps have completed (the completed epoch). It starts nothing.
uint64_t sys_revoke_query(void);

// Starts a revocation sweep, unless one is running (revoke.hpp, A SWEEP), and
// returns N, the epoch that covers everything freed or marked before the
// call: that memory may be reused once `sys_revoke_query()` reaches N. If a
// sweep was already running, N is the one after it, and has yet to be
// started: call again once the running one is complete. The call itself is
// short; the sweep is finished in the background, by the pages threads touch
// and by the sweeper.
uint64_t sys_revoke_start(void);

// The sweeper's (revoke.hpp, A SWEEP): checks up to `pages` of the pages the
// running sweep has not reached yet (`revoke::STEP_MAX` at most a call), and
// completes the sweep if those were the last. Returns 1 if there are more
// pages to check; 2 if there are none but the sweep is not complete yet,
// because it waits for the pager to check the pages on disk; 0 if no sweep
// is running. On 0 and 2 the caller has nothing to do for a while.
uint64_t sys_revoke_step(size_t pages);

// --- Virtual memory quotas -------------------------------------------------

// Boot-time root quota over all system memory.
capability_quota_vm_t sys_quota_vm_create_root(
    size_t total_system_bytes
);

// Derives an immutable child budget. Debits `amount_bytes` + QUOTA_NODE_COST
// from the parent. Requires Permit_Store.
capability_quota_vm_t sys_quota_vm_derive(
    capability_quota_vm_t parent_quota,
    size_t                amount_bytes,
    uint32_t              permissions
);

// Closes the quota: nothing more can be charged or derived through it, and its
// unused budget goes back to the parent now. What it funded carries on; the
// rest of the budget follows once all of that is freed (quota.hpp, DESTROY
// CLOSES, IT DOES NOT KILL). Requires Permit_Store.
int sys_quota_vm_destroy(
    capability_quota_vm_t quota
);

// --- Thread memory quotas --------------------------------------------------

capability_quota_thread_mem_t sys_quota_thread_mem_create_root(
    size_t total_bytes
);

capability_quota_thread_mem_t sys_quota_thread_mem_derive(
    capability_quota_thread_mem_t parent_quota,
    size_t                        amount_bytes,
    uint32_t                      permissions
);

// As sys_quota_vm_destroy. Threads the quota funded keep running.
int sys_quota_thread_mem_destroy(
    capability_quota_thread_mem_t quota
);

// --- Compartments and entry points -----------------------------------------

// Creates a protection domain funded from `mem_quota` and seeds its capability
// table from `initial_capabilities`: slot 0 is the new compartment's own
// handle, and seed i lands in slot `compartment::RW_SLOT_SEED_BASE + i`,
// copied as it is (what each seed is is between the creator and the image;
// `mem_quota` itself is not put in the table unless it is passed as a seed).
// The array's bounds set both the count and the table's size: up to 233 seeds
// fit the one-page minimum, a longer array (pad it with nulls to reserve room)
// buys a table of as many pages as it needs, up to
// `compartment::MAX_COMPARTMENT_PAGES`, from the same quota.
//
// With an `image` (a capability the caller can read a compartment image
// through), the compartment loads it itself (compartment.hpp, LOADING
// ITSELF). The kernel does not check the image; the loader does, when it
// reads it. The loader's entry point is written to `*out_loader`, which must
// be 16-byte aligned memory the caller could store a capability to, in a
// thread stack or an allocation, and the handle returned can only destroy the
// compartment. Invoke the loader once: it returns the image's entry point, or
// null if `image` is not one. The image's memory is paid from `mem_quota`
// too. A bad `out_loader` is refused before anything is charged; if
// `*out_loader` is not in RAM (vm.hpp, KERNEL ACCESS) the compartment is
// destroyed again and the call returns null: touch it and call again.
//
// Without one (`image` null), the handle returned is the full handle and the
// caller fills the compartment itself; `out_loader` is not used.
//
// `flags` is 0 or COMPARTMENT_PAGEABLE; anything else is refused.
capability_compartment_t sys_compartment_create(
    capability_quota_vm_t mem_quota,
    capability_data_t     initial_capabilities,
    capability_data_t     image,
    capability_data_t     out_loader,
    uint32_t              flags
);

// Destroys `comp`. Any genuine handle will do, the destroy-only one included.
// Returns a `Status` (0 = Ok).
uint64_t sys_compartment_destroy(
    capability_compartment_t comp
);

// The switcher. `entry` is an `OType::EntryPoint` handle: a compartment entry
// point from `sys_sentry`, or one of the kernel's own system calls (every
// other slot `syscall::gate` fills). Pushes a return frame, narrows the
// caller's stack for the callee, enters it, and on return scrubs the stack
// the callee used and every volatile register. See sentry.hpp.
//
// The caller's `ca1..ca5` become the callee's `ca0..ca4`, and the callee's
// return value comes back in `ca0` (checked against the outbound capability
// policy). If the call is refused (bad handle, caller's stack unusable or too
// small, kernel stack full) the result is the `Status`, and the callee was
// never entered.
uint64_t sys_compartment_invoke(
    Sentry       entry_point,
    capability_t arg
);

// Mints an entry point for `comp`: records `{code, comp}` in one of `comp`'s
// entry pages and returns a sealed pointer to that record. `code` must lie in
// memory owned by `comp`. A new entry page is billed to `comp`'s quota when
// the existing ones are full. `comp` needs Permit_Store.
Sentry sys_sentry(
    capability_compartment_t comp,
    capability_exec_t        code
);

// Makes `code` `comp`'s fault handler (fault.hpp), replacing any installed
// before. `code` must lie in memory owned by `comp`, as for `sys_sentry`. The
// handler is kept in `comp`'s descriptor and never handed out: only the trap
// dispatcher enters it. Returns a `Status` (0 = installed). `comp` needs
// Permit_Store.
uint64_t sys_fault_install(
    capability_compartment_t comp,
    capability_exec_t        code
);

// Compartment-minted sealing types (type keys and sealed objects,
// CORE_DESIGN.md §2.3) are not kernel calls. The user-space `sealer` service
// (external/services/sealer.cpp) provides them as the `seal.*` entry points,
// holding the `OType::TypeKey` and `OType::SealedObject` authorities that
// `init` delegates to it; the mechanism itself is the library user/vseal.hpp.

// --- Threads ---------------------------------------------------------------

// The stack is `stack_size` bytes, rounded up as `sys_vm_allocate` rounds a
// size; `thread_mem_quota` is charged for that and for the thread's state.
capability_thread_t sys_thread_create(
    capability_quota_thread_mem_t thread_mem_quota,
    size_t                        stack_size,
    Sentry                        entry_point,
    capability_t                  initial_arg
);

uint64_t sys_thread_exit(
    int status
);

// Ends `thread` (requires Permit_Store). Never run: torn down now. Has run:
// marked, and it ends when the kernel is next about to resume its own code
// (unwind.hpp, KILLED THREADS); until then it must be kept runnable, which is
// the scheduler's job (`sched.thread_kill`). Returns a `Status`: Ok,
// InvalidCapability (not a live thread, or already ending) or
// InsufficientPermission.
uint64_t sys_thread_kill(
    capability_thread_t thread
);

// Runs `thread` (requires Permit_Load) and parks the caller until something
// switches back to it. Returns 0 (`Status::Ok`) when the caller is resumed, or
// the `Status` of a refused switch (not a live, halted thread handle).
uint64_t sys_thread_switch(
    capability_thread_t thread
);

// The kernel's id of the thread behind `thread` -- any live `OType::Thread`
// handle, operational or administrative -- or 0 if `thread` is not one. Ids
// start at 1 and are never reused, so one is a safe name for a thread in a
// user-level table; the scheduler keys its records by it (there is no second
// "scheduler tid").
uint64_t sys_thread_tid(
    capability_thread_t thread
);

// --- Traps and interrupts --------------------------------------------------

// Installs this hart's interrupt handler: `thread`, which has never run,
// created on the scheduler's interrupt entry, is held by this hart from now
// on and woken by every interrupt (irq.hpp, THE INTERRUPT HANDLER;
// thread.hpp, THE INTERRUPT HANDLER). Once per hart. `init` calls it at
// boot and hands the gate to nobody. Returns a `Status`: Ok,
// InvalidCapability (not a thread that can be the handler), or Busy (this
// hart has one).
uint64_t sys_trap_install(
    capability_thread_t thread
);

// The interrupt handler's wait (thread.hpp, THE INTERRUPT HANDLER): runs
// `next` (requires Permit_Load), or, if it cannot run, the thread the
// handler was woken for; parks the handler until the next interrupt, which
// is written to `event` (an `irq::Event` on the handler's own stack) before
// this returns 0 (`Status::Ok`). InvalidCapability, at once, if the caller
// is not this hart's handler handling an interrupt, or `event` is not such
// a place.
uint64_t sys_trap_wait(
    capability_thread_t next,
    capability_data_t   event
);

// --- Paging (vm.hpp, PAGING) -------------------------------------------------
// Only in a kernel built with paging (SIGNETOS_PAGING).
#if defined(SIGNETOS_PAGING)

// Turns paging on, once, for `slots` pages of swap. `init` calls it after it
// has started what paging depends on. A `Status` (vm::setup_paging).
uint64_t sys_page_setup(
    capability_quota_vm_t mem_quota,
    size_t                slots,
    capability_data_t     out_futex
);

// The pager's (`blk`'s): the next job, vm::PAGE_NONE or a read or write of a
// slot (vm::page_next), with `buf` its 4 KiB page for the transfer; and that
// the job is done (vm::page_done).
uint64_t sys_page_next(
    capability_data_t buf
);
uint64_t sys_page_done(
    capability_data_t buf,
    uint64_t          ok
);

// For the shell's `pagetest`: vm::page_test.
uint64_t sys_page_test(
    uint64_t     op,
    capability_t cap
);

#endif  // SIGNETOS_PAGING

} // extern "C"

namespace signetos::syscall {

// The paging calls come last, so every other call has the same id with and
// without them.
#if defined(SIGNETOS_PAGING)
#define SIGNETOS_PAGING_SYSCALLS(X) \
  X(page_setup)                     \
  X(page_next)                      \
  X(page_done)                      \
  X(page_test)
#else
#define SIGNETOS_PAGING_SYSCALLS(X)
#endif

// Every syscall in declaration order. This single list drives
// the `Id` enum, the kernel entry record table in syscall.cpp, and (by
// position) the `RW_SLOT_SYSCALL_BASE + i` seed slots in init.hpp.
#define SIGNETOS_SYSCALLS(X) \
  X(vm_allocate)                  \
  X(vm_deallocate)                \
  X(cow)                          \
  X(revoke)                       \
  X(revoke_query)                 \
  X(revoke_start)                 \
  X(revoke_step)                  \
  X(quota_vm_create_root)         \
  X(quota_vm_derive)              \
  X(quota_vm_destroy)             \
  X(quota_thread_mem_create_root) \
  X(quota_thread_mem_derive)      \
  X(quota_thread_mem_destroy)     \
  X(compartment_create)           \
  X(compartment_destroy)          \
  X(compartment_invoke)           \
  X(sentry)                       \
  X(fault_install)                \
  X(thread_create)                \
  X(thread_exit)                  \
  X(thread_kill)                  \
  X(thread_switch)                \
  X(thread_tid)                   \
  X(trap_install)                 \
  X(trap_wait)                    \
  SIGNETOS_PAGING_SYSCALLS(X)

enum class Id : uint32_t {
#define SIGNETOS_SYSCALL_ID(n) n,
  SIGNETOS_SYSCALLS(SIGNETOS_SYSCALL_ID)
#undef SIGNETOS_SYSCALL_ID
  Count
};

constexpr size_t kSyscallCount = static_cast<size_t>(Id::Count);

// Stack a kernel entry runs on: a slice of this many bytes below the
// caller's, scrubbed by the switcher on the way out. If the thread's stack has
// less left, the call is refused with `Status::StackTooSmall`.
// `sys_thread_switch` and `sys_trap_wait` are the exceptions: they need no
// caller stack at all (their frame and their C++ live on the kernel stack),
// so their records say 0.
//
// Measured (pattern-fill the slice in `__signetos_switcher_prepare`, scan it in
// `__signetos_switcher_return`; the default build booted, then `run hello`,
// `run fault.bin unwind`, `sealtest` and `run logo`; -O2): the deepest entry
// is `compartment_create` at 1056 bytes, then `thread_create` 912,
// `vm_allocate` 816, `page_setup` 800, the two quota derives 784 and
// `page_next` 704; everything else is under 400. 4096 is nearly four times
// the worst case. Re-measure before adding a syscall with large locals.
// Added since, and not measured that way, by their frames in `llvm-objdump`:
// `revoke_start` is 1024 (`revoke::start` 272, `vm::new_generation` 480,
// `revoke::scan` 224 and what that calls), and a call that frees memory
// while a sweep runs checks the pages it frees, about 370 bytes under
// `vm::free_pages`.
constexpr uint64_t SYSCALL_STACK_BYTES = 4096;

// Builds the kernel's entry records from the running kernel PCC. Called once
// at boot, after `sentry::init`, before anything asks for a gate.
void init();

// What a compartment is given to make system call `id`:
//
//   - `Id::compartment_invoke`: the switcher itself, a `CT = 1` hardware
//     sentry bounded to the kernel image with `CodeRx | AccessSystemRegs`.
//     It is the only `CT = 1` sentry a compartment ever holds.
//   - every other id: an `OType::EntryPoint` handle (`CT = 18`, Permit_Load
//     only) over a kernel-owned `sentry::EntryRecord` marked
//     `ENTRY_FLAG_TRUSTED`. It cannot be jumped to; it is passed to the
//     switcher in `ca0`, exactly like a compartment entry point.
Capability gate(Id id);

// Calls kernel entry `entry` through the switcher `invoke_gate` with the
// signature of `Fn`, a `sys_*` function pointer type:
//
//   using FnAlloc = decltype(&sys_vm_allocate);
//   Capability mem = syscall::call<FnAlloc>(invoke_gate, alloc_entry,
//                                           comp, quota, size, flags);
//
// This is only the register convention written down once: the switcher takes
// the entry in `ca0` and the callee's `ca0..ca4` in `ca1..ca5`, and returns
// the callee's `ca0`. A refused call (see `sys_compartment_invoke`: wrong
// handle, unusable or too small a stack, kernel stack full) returns the
// `Status` instead, in the same register; all of those are the caller's own
// doing, a correct caller never sees one.
template <typename Fn>
struct Via;

template <typename R, typename... A>
struct Via<R (*)(A...)> {
  static_assert(sizeof...(A) <= 5,
                "an entry takes at most five arguments (ca1..ca5)");
  using Switcher = R (*)(Capability entry, A...);
  __attribute__((always_inline)) static R call(Capability invoke_gate,
                                               Capability entry, A... args) {
    return reinterpret_cast<Switcher>(invoke_gate)(entry, args...);
  }
};

template <typename Fn, typename... A>
__attribute__((always_inline)) inline auto call(Capability invoke_gate,
                                                Capability entry, A... args) {
  return Via<Fn>::call(invoke_gate, entry, args...);
}

} // namespace signetos::syscall
