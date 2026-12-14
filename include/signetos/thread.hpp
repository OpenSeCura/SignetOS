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
// thread.hpp - SignetOS Thread Memory Quotas and Thread Execution State
//
// TWO SEALED KERNEL OBJECTS
// -------------------------
// 1. `QuotaThreadMem` (OType::QuotaThreadMem, CT = 9):
//    Hierarchical, page-backed quota governing thread execution memory
//    (user stacks, `ThreadState`, and kernel return stacks). A second
//    `quota::Tree` instance, identical to `QuotaVm` except for its OType.
//      - Permit_Load  -> operational authority (fund threads via create)
//      - Permit_Store -> administrative authority (derive / destroy quotas)
//
// 2. `ThreadState` (OType::Thread, CT = 14):
//    Occupies `THREAD_STATE_PAGES` pages (`THREAD_STATE_COST = 8192`): the
//    `ThreadState` struct at the front (`[0, sizeof(ThreadState))`), and the
//    thread's kernel-private return stack behind it (`[sizeof(ThreadState),
//    THREAD_STATE_COST)`). The handle
//    returned by `sys_thread_create` is bounded to `sizeof(ThreadState)` and
//    sealed with `OType::Thread`.
//      - Permit_Load  -> operational authority (run via sys_thread_run)
//      - Permit_Store -> administrative authority (terminate via sys_thread_kill)
//

#include <stddef.h>
#include <stdint.h>
#include <signetos/asm_macros.h>
#include <signetos/hw/platform.hpp>
#include <signetos/quota.hpp>
#include <signetos/sentry.hpp>
#include <signetos/trap.hpp>
#include <signetos/types.hpp>
#include <signetos/vm.hpp>

namespace signetos::thread {

using quota::QUOTA_NODE_COST;
using quota::QUOTA_NODE_PAGES;

// Per-thread kernel allocation size (in 4 KiB pages): `ThreadState` (160 B),
// dedicated interrupt/switch spill frame (`TrapFrame`, 912 B), and the disjoint
// trusted stack (7120 B, holding only `ReturnFrame`s and synchronous fault
// `TrapFrame`s — up to 13 nested compartment calls).
constexpr size_t THREAD_STATE_PAGES = 2;
constexpr uint64_t THREAD_STATE_COST = THREAD_STATE_PAGES * vm::PAGE_SIZE;

// `ThreadState::flags`.
constexpr uint32_t FLAG_LIVE = (1u << 1);
constexpr uint32_t FLAG_RUNNING = (1u << 2);
constexpr uint32_t FLAG_EXITED = (1u << 3);
// Set by the first dispatch and never cleared: the thread has run, so it may
// be inside a compartment call, and `kill` only marks it.
constexpr uint32_t FLAG_STARTED = (1u << 4);
// Set by `kill` on a thread that has run. The thread ends the next time the
// kernel is about to resume its own code, inside no call (unwind.hpp,
// KILLED THREADS).
constexpr uint32_t FLAG_KILL_PENDING = (1u << 5);

using Status = signetos::Status;
using signetos::status_name;

// The thread-memory quota is a `quota::Tree` (OType::QuotaThreadMem) with the
// same node layout as the VM quota.
using QuotaThreadMem = quota::QuotaNode;

// A parked thread's saved registers live strictly in its dedicated `t->spill`
// frame (never on `t->kernel_sp`), whether stopped by an interrupt,
// `sys_thread_run`, `sys_thread_yield`, or freshly created (`__thread_start`).

// Occupies the front of the thread's state pages (`[0, sizeof(ThreadState))`),
// followed by its dedicated interrupt/switch spill frame (`t->spill`) and its
// disjoint trusted stack (`t->kernel_sp`, `[kstack_offset, THREAD_STATE_COST)`).
struct alignas(16) ThreadState {
  Capability self_page;      // writable kernel capability to this thread's page
  Capability funding_quota;  // sealed OTYPE_QUOTA_THREAD_MEM that paid
  Capability stack_alloc;    // unsealed DataRw allocation for user stack
  Capability entry_sentry;   // validated OType::EntryPoint (CT = 18)
  Capability initial_arg;    // initial value for ca0
  Capability user_sp;        // the entry's slice, at the top of the stack
  Capability spill;          // bounded TrapFrame* for interrupt/switch spilling
  Capability kernel_sp;      // trusted stack cursor (ReturnFrames & fault frames)

  uint64_t tid;
  uint64_t total_billed;     // THREAD_STATE_COST + stack_bytes
  uint32_t flags;
  int32_t exit_status;
};

static_assert(sizeof(ThreadState) == 160,
              "ThreadState is 160 bytes");

static_assert(sizeof(ThreadState) + sizeof(trap::TrapFrame) <= 2048,
              "ThreadState and spill frame must leave room for the trusted "
              "stack");

// Kernel-wide initialisation, once, before any hart runs threads.
void init();

// Per-hart initialisation: installs this hart's state block (which thread it
// is running, where its host frame is), found through the hart number kept
// in `utidc`, which also holds the id of the thread the hart is running
// (platform.hpp, UTIDC_*). Every hart calls it once, on itself, before it
// runs any thread.
// Harts are numbered from 0 and discovered from `/cpus/cpu@*` in the DTB.
constexpr size_t MAX_HARTS = platform::MAX_HARTS;
void init_hart(uint64_t hartid);

// The number of the hart this is running on (the one `init_hart` was given).
uint64_t this_hart();

// --- Thread memory quota operations ----------------------------------------

// Boot-only root thread memory quota. Its whole budget is charged to `vm_quota`
// up front, so thread memory and VM allocations together never hand out more
// address space than the VM root has. Null if a root already exists or
// `vm_quota` cannot cover `total_bytes`.
Capability create_root_quota(Capability vm_quota, uint64_t total_bytes);

Capability derive_quota(Capability parent_handle, uint64_t amount_bytes,
                        uint64_t perms_mask, Status* out_status = nullptr);

Status destroy_quota(Capability quota_handle);

bool query_quota(Capability quota_handle, QuotaThreadMem* out_copy);

// --- Thread lifecycle operations -------------------------------------------

Capability create(Capability thread_mem_quota, size_t stack_size,
                  Capability entry_sentry, Capability initial_arg,
                  Status* out_status = nullptr);

// Host-only dispatch (`init::launch`, `smp_selftest`): parks host context in
// `host_spill` and runs `thread_handle` until it exits.
Status dispatch(Capability thread_handle) __asm__("__signetos_host_dispatch");

// Terminates the currently running thread and returns `TRAP_EXIT` to its
// runner (or resumes host context if there is none).
void exit(int exit_status);

// Ends `thread` (requires Permit_Store). Never run: torn down now. Has run:
// marked `FLAG_KILL_PENDING` and ended when next resuming at root.
Status kill(Capability thread_handle);

// Parks the running thread in `frame`, releases it, and returns `(cause, aux,
// aux2)` from this hart's `sys_thread_run`. False if no runner is active.
bool return_to_runner(trap::TrapFrame* frame, uint64_t cause, uint64_t aux = 0,
                      uint64_t aux2 = 0);

bool has_runner();

// True if the thread running on this hart has been killed.
bool current_kill_pending();

// The kernel's id of the thread behind `thread_handle` (any live handle:
// nothing beyond what every handle carries is required), or 0 if it is not a
// live `OType::Thread`. Ids start at 1 and are never reused.
uint64_t tid_of(Capability thread_handle);

// The id of the thread running on this hart, or 0 in host context.
uint64_t current_tid();

// Where the state pages of the thread running on this hart start
// (THREAD_STATE_PAGES of them: its ThreadState and its kernel stack), or 0
// in host context. For the start of a sweep (revoke.hpp, A SWEEP).
uint64_t current_state();

// The same for the thread running on `hart`, which the caller has stopped
// (smp.hpp, THE STOP): the registers that thread had are saved there.
uint64_t state_on(uint64_t hart);

// This hart's 16 KiB kernel trap stack (never a page of the dynamic pool);
// used by `revoke::check_slow` whenever not already standing on it.
Capability spare_stack();

// The thread running on this hart's entry point (`OType::EntryPoint`), its
// whole stack, and the slice its entry was given. Null in host context.
Capability current_entry_sentry();
Capability current_user_stack();
Capability current_initial_sp();

// Reads the current hart's active trusted stack capability from `mscratchc->ksp`.
inline Capability current_kernel_sp() {
  Capability cpu_cap;
  __asm__ volatile("csrr %0, mscratchc" : "=C"(cpu_cap));
  return *reinterpret_cast<const Capability*>(
      capability_set_address(cpu_cap,
                             capability_get_address(cpu_cap) + CPU_KSP));
}

// Updates the current hart's active trusted stack capability in `mscratchc->ksp`.
inline void set_kernel_sp(Capability ksp) {
  Capability cpu_cap;
  __asm__ volatile("csrr %0, mscratchc" : "=C"(cpu_cap));
  *reinterpret_cast<Capability*>(
      capability_set_address(cpu_cap,
                             capability_get_address(cpu_cap) + CPU_KSP)) = ksp;
}

// Bytes free on a kernel stack below `ksp` -- `mscratchc` itself or a frame
// carved from it, both carry the stack's bounds. The switcher and the trap
// dispatcher compare this against the budget in asm_macros.h.
inline uint64_t kernel_stack_free(Capability ksp) {
  return capability_get_address(ksp) - capability_get_base(ksp);
}

size_t live_threads();

}  // namespace signetos::thread
