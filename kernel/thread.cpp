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
 * thread.cpp - SignetOS Thread Memory Quotas and Thread Execution State
 */

#include <stddef.h>
#include <signetos/asm_macros.h>
#include <signetos/debug/inspect.hpp>
#include <signetos/irq.hpp>
#include <signetos/lock.hpp>
#include <signetos/quota.hpp>
#include <signetos/revoke.hpp>
#include <signetos/sealing.hpp>
#include <signetos/sentry.hpp>
#include <signetos/switcher.hpp>
#include <signetos/syscall.hpp>
#include <signetos/thread.hpp>
#include <signetos/trap.hpp>
#include <signetos/debug/report.hpp>
#include <signetos/unwind.hpp>
#include <signetos/vm.hpp>

// The startup trampoline is in `kernel/switch.S`;
// the resume exits are in `early_trap.S` and `switch.S`.
extern "C" void __thread_start(void);
extern "C" [[noreturn]] void __signetos_resume_spill(void);
extern "C" [[noreturn]] void __signetos_resume_trap_frame(void);
extern "C" [[noreturn]] void __signetos_resume_return_frame(void);

namespace signetos::thread {
namespace {

// The thread-memory quota tree (OType::QuotaThreadMem). Same implementation
// as the VM tree; see quota.hpp.
quota::Tree s_quota_tree;

uint64_t s_next_tid = 0;
size_t s_live_threads = 0;

// Per-hart state. "Which thread is running" and "where is the host frame" are
// facts about a hart, not about the kernel, so each hart has its own block.
// A hart finds its block by its number, which the kernel keeps in `utidc`
// (CSR 0x480) as an untagged integer, together with the id of the thread the
// hart is running (platform.hpp, UTIDC_*). `utidc` is readable without ASR, so
// a compartment can learn both too (`sched` reads the hart number, a lock
// the thread id); nothing with authority goes in it. Writing it takes ASR,
// which compartment code (CodeRx) does not have, so no compartment can change
// the number this lookup uses, or pass itself off as another thread.
// (`stdc`, 0x163, would carry a capability and is
// S-mode only, but this QEMU traps on it.)
struct alignas(16) Cpu {
  Capability spill;           // +0:  active TrapFrame* (`t->spill` or `&host_spill`)
  Capability ksp;             // +16: active thread's trusted stack cursor (null in host)
  Capability trap_stack;      // +32: per-hart 16 KiB kernel stack top
  Capability scratch;         // +48: 1-slot scratch for `ct1` on trap entry
  ThreadState* current;       // thread this hart is running; null in host context
  // This hart's interrupt handler (THE INTERRUPT HANDLER), held by this hart
  // from `install_handler` on; null if none, or once it has ended.
  ThreadState* handler;
  // The thread the handler was woken for, still this hart's: non-null
  // exactly while the handler runs.
  ThreadState* interrupted;
  uint64_t hart_id;
  // Where in the handler's stack its `sys_trap_wait` wants the next
  // `irq::Event`; 0 before its first wait.
  uint64_t event_addr;
  // Host context's own spill area (used while `current == nullptr`).
  trap::TrapFrame host_spill;
};
static_assert(offsetof(Cpu, spill) == CPU_SPILL);
static_assert(offsetof(Cpu, ksp) == CPU_KSP);
static_assert(offsetof(Cpu, trap_stack) == CPU_TRAP_STACK);
static_assert(offsetof(Cpu, scratch) == CPU_SCRATCH);
static_assert(sizeof(Cpu) % 16 == 0);
Cpu s_cpus[MAX_HARTS];

Capability host_spill_cap(Cpu* c) {
  return capability_set_bounds(
      reinterpret_cast<Capability>(&c->host_spill), sizeof(trap::TrapFrame));
}

Cpu* cpu() {
  Capability id;
  __asm__ volatile("csrr %0, 0x480" : "=C"(id));  // 0x480 = utidc
  return &s_cpus[capability_get_address(id) & platform::UTIDC_HART_MASK];
}

// Records in `utidc` which hart this is and which thread it is running (0 for
// none). An untagged value: numbers only, no authority.
void set_utidc(uint64_t hart, uint64_t tid) {
  const Capability id = reinterpret_cast<Capability>(
      static_cast<uintptr_t>(hart | (tid << platform::UTIDC_TID_SHIFT)));
  __asm__ volatile("csrw 0x480, %0" : : "C"(id));  // 0x480 = utidc
}

// `t`, with its state pages checked (revoke.hpp, KERNEL LOADS): its
// ThreadState, and its kernel stack with the frames it is parked in. Every
// way to a thread other than the one running goes through this before a
// capability is loaded from either; the running thread's own are checked
// already.
ThreadState* fresh(ThreadState* t) {
  if (t != nullptr) {
    revoke::check(capability_get_address(reinterpret_cast<Capability>(t)),
                  THREAD_STATE_COST);
  }
  return t;
}

ThreadState* unseal_thread(Capability handle) {
  return fresh(
      sealing::open_live<ThreadState>(OType::Thread, handle, FLAG_LIVE));
}

void teardown_thread(ThreadState* t) {
  if (t == nullptr || (t->flags & FLAG_LIVE) == 0) {
    return;
  }

  Capability state_page = t->self_page;
  Capability stack_cap = t->stack_alloc;
  Capability quota_cap = t->funding_quota;

  // Clear liveness and scrub stored capabilities in the state page.
  t->flags = 0;
  t->self_page = nullptr;
  t->funding_quota = nullptr;
  t->stack_alloc = nullptr;
  t->entry_sentry = nullptr;
  t->initial_arg = nullptr;
  t->user_sp = nullptr;
  t->spill = nullptr;
  t->kernel_sp = nullptr;

  // The quota pays for both until the sweep has reclaimed them, and is then
  // refunded through quota.cpp rather than the node itself: it may have been
  // destroyed while this thread ran, and this may be what empties it.
  if (capability_is_valid(stack_cap)) {
    quota::owe(quota_cap, vm::free_pages(stack_cap));
  }
  if (capability_is_valid(state_page)) {
    quota::owe(quota_cap, vm::free_pages(state_page));
  }

  __atomic_fetch_sub(&s_live_threads, 1, __ATOMIC_RELAXED);
}

void release(ThreadState* t) {
  __atomic_fetch_and(&t->flags, ~FLAG_RUNNING, __ATOMIC_RELEASE);
}

// Takes `t` for this hart before reading anything else of it: one
// compare-and-swap that fails if it is running or held (on any hart) or has
// exited, so two harts cannot both take the same thread and resume the same
// frame. It must be parked (PARKED THREADS) to be taken.
bool take(ThreadState* t) {
  uint32_t old = __atomic_load_n(&t->flags, __ATOMIC_RELAXED);
  do {
    if ((old & (FLAG_RUNNING | FLAG_EXITED)) != 0) {
      return false;
    }
  } while (!__atomic_compare_exchange_n(&t->flags, &old,
                                        old | FLAG_RUNNING | FLAG_STARTED,
                                        false, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED));
  if (!capability_is_valid(t->spill)) {
    release(t);
    return false;
  }
  return true;
}

// Runs `t`, which this hart has taken, on this hart's `trap_stack`: installs
// `t->spill` and `t->kernel_sp` into `Cpu`, checks for a deferred kill at root,
// resumes `t->spill` directly if its parked `mepcc` is still valid, or unwinds
// `t->kernel_sp` if the parked compartment was destroyed & swept. Never returns.
[[noreturn]] void resume(ThreadState* t) {
  Cpu* c = cpu();
  fresh(t);
  c->current = t;
  c->spill = t->spill;
  c->ksp = t->kernel_sp;
  set_utidc(c->hart_id, t->tid);

  if (current_kill_pending() &&
      unwind::kind_at(c->ksp) == unwind::KIND_NONE) {
    debug::thread_ending("unwind", "killed");
    exit(-1);
    debug::panic("thread: a killed thread did not end");
  }

  auto* f = reinterpret_cast<trap::TrapFrame*>(t->spill);
  if (capability_is_valid(f->mepcc)) {
    if ((f->mstatus & MSTATUS_MPIE) != 0) {
      __asm__ volatile("csrs mstatus, %0" : : "r"(MSTATUS_MPIE));
    } else {
      __asm__ volatile("csrc mstatus, %0" : : "r"(MSTATUS_MPIE));
    }
    __signetos_resume_spill();
  }

  switch (unwind::unwind(Status::CompartmentDestroyed, /*faulted=*/false)) {
    case unwind::KIND_TRAP_FRAME:
      __signetos_resume_trap_frame();
    case unwind::KIND_RETURN_FRAME:
      __signetos_resume_return_frame();
    default:
      break;
  }
  exit(-1);  // nothing left to resume: `unwind` has said why
  debug::panic("thread: a thread with nothing to resume did not end");
}

}  // namespace

void init() {
  quota::init(s_quota_tree, OType::QuotaThreadMem);
  s_next_tid = 0;
  s_live_threads = 0;
}

void init_hart(uint64_t hartid) {
  if (hartid >= MAX_HARTS || !platform::hart_present(hartid)) {
    debug::panic("thread: hart id not in DTB or beyond MAX_HARTS");
  }
  // `boot.S` placed this hart's 16 KiB kernel stack top in `mscratchc`.
  Capability trap_stack = nullptr;
  __asm__ volatile("csrr %0, mscratchc" : "=C"(trap_stack));

  Cpu* c = &s_cpus[hartid];
  *c = Cpu{};
  c->spill = host_spill_cap(c);
  c->ksp = nullptr;
  c->trap_stack = trap_stack;
  c->scratch = nullptr;
  c->hart_id = hartid;
  set_utidc(hartid, 0);

  Capability cpu_cap =
      capability_set_bounds(reinterpret_cast<Capability>(c), sizeof(Cpu));
  __asm__ volatile("csrw mscratchc, %0" : : "C"(cpu_cap));
}

uint64_t this_hart() { return cpu()->hart_id; }

size_t live_threads() {
  return __atomic_load_n(&s_live_threads, __ATOMIC_RELAXED);
}

Capability create_root_quota(Capability vm_quota, uint64_t total_bytes) {
  if (s_quota_tree.root_taken) {
    return nullptr;
  }

  // Paid for out of the VM quota, so the bytes promised to threads are bytes
  // the VM tree can no longer promise to anyone else.
  if (quota::charge(vm_quota, total_bytes) != Status::Ok) {
    return nullptr;
  }

  Capability handle = quota::create_root(s_quota_tree, total_bytes);
  if (!capability_is_valid(handle)) {
    quota::refund(vm_quota, total_bytes);
    return nullptr;
  }
  return handle;
}

Capability derive_quota(Capability parent_handle, uint64_t amount_bytes,
                        uint64_t perms_mask, Status* out_status) {
  return quota::derive(s_quota_tree, parent_handle, amount_bytes, perms_mask,
                       out_status);
}

Status destroy_quota(Capability quota_handle) {
  return quota::destroy(s_quota_tree, quota_handle);
}

bool query_quota(Capability quota_handle, QuotaThreadMem* out_copy) {
  return out_copy != nullptr &&
         quota::query(s_quota_tree, quota_handle, out_copy);
}

Capability create(Capability thread_mem_quota, size_t stack_size,
                  Capability entry_sentry, Capability initial_arg,
                  Status* out_status) {
  if (stack_size == 0) {
    return fail_with(out_status, Status::BadStackSize);
  }

  // Validate that entry_sentry is a genuine OType::EntryPoint (CT = 18) with
  // Permit_Load, and fetch the owning compartment's table for `cgp`. A kernel
  // entry is not a thread entry: it has no table and is only ever reached
  // through the switcher.
  sentry::Entry entry{};
  if (sentry::resolve(entry_sentry, &entry) != sentry::Status::Ok ||
      (entry.flags & sentry::ENTRY_FLAG_TRUSTED) != 0) {
    return fail_with(out_status, Status::InvalidCapability);
  }
  const Capability hw_sentry = entry.sentry;
  const Capability entry_table = entry.table;

  // `initial_arg` is remembered by the kernel and handed to a different
  // thread: a local capability (one derived from the creator's own stack)
  // must not travel that way, that is what local means.
  if (capability_is_valid(initial_arg) &&
      (capability_get_perms(initial_arg) & perms::Global) == 0) {
    return fail_with(out_status, Status::InvalidCapability);
  }
  // Nor may code: it never crosses a compartment boundary (DESIGN.md §2.5).
  if (inspect::is_user_code(initial_arg)) {
    return fail_with(out_status, Status::InvalidCapability);
  }

  // Whole pages, and as many as a capability can be bounded to exactly: that
  // is what is allocated, and charged.
  const size_t stack_pages =
      vm::round_up_pages((stack_size + vm::PAGE_SIZE - 1) / vm::PAGE_SIZE);
  if (stack_pages == 0) {
    return fail_with(out_status, Status::BadStackSize);
  }
  const uint64_t stack_bytes = stack_pages * vm::PAGE_SIZE;
  const uint64_t total_cost = THREAD_STATE_COST + stack_bytes;
  if (total_cost < stack_bytes) {
    return fail_with(out_status, Status::OutOfQuota);
  }

  // charge() is also the check on the handle: it must be a genuine, open
  // thread-memory quota carrying Permit_Load with room for the thread.
  const Status charged =
      quota::charge(s_quota_tree, thread_mem_quota, total_cost);
  if (charged != Status::Ok) {
    return fail_with(out_status, charged);
  }
  // Through the handle: the quota may be destroyed before the thread exits,
  // and the refund then reaches it like any other closed node.
  auto refund_q = [&]() {
    quota::refund(s_quota_tree, thread_mem_quota, total_cost);
  };

  Capability state_page = vm::alloc_pages(THREAD_STATE_PAGES);
  if (!capability_is_valid(state_page)) {
    refund_q();
    return fail_with(out_status, Status::NoMemory);
  }

  Capability stack_mem = vm::alloc_pages(stack_pages);
  if (!capability_is_valid(stack_mem)) {
    quota::owe(thread_mem_quota, vm::free_pages(state_page));
    quota::refund(s_quota_tree, thread_mem_quota, stack_bytes);
    return fail_with(out_status, Status::NoMemory);
  }

  // Build the user stack capability: bounded to [stack_base, stack_base +
  // stack_bytes), positioned at the top (stacks grow downward), and LOCAL.
  // Every capability derived from it -- every slice the switcher and the
  // trap path hand out -- inherits that, and the only memory a compartment
  // holds with StoreLocal is its thread stacks (compartment.cpp, `user_view`).
  // So a pointer into this stack can be kept on this stack and nowhere else:
  // not in a table, not in an allocation, not in another thread's hands.
  // The entry gets only the top slice (switcher.hpp).
  Status slice_status = Status::Ok;
  Capability user_sp = switcher::slice_below(
      capability_restrict_levels(stack_mem, perms::Global),
      capability_get_base(stack_mem) + stack_bytes, entry.min_stack,
      &slice_status);
  if (!capability_is_valid(user_sp)) {
    quota::owe(thread_mem_quota, vm::free_pages(stack_mem));
    quota::owe(thread_mem_quota, vm::free_pages(state_page));
    return fail_with(out_status, Status::BadStackSize);
  }

  // Partition `state_page` into three CHERI-bounded, disjoint regions:
  //   - `[0, sizeof(ThreadState))`: `ThreadState`
  //   - `[sizeof(ThreadState), spill_end)`: dedicated interrupt/switch spill area
  //   - `[kstack_offset, THREAD_STATE_COST)`: trusted stack (`ReturnFrame`s and
  //     synchronous fault frames only)
  const uint64_t page_base = capability_get_base(state_page);
  const size_t spill_offset = sizeof(ThreadState);
  Capability spill_cap =
      capability_set_address(state_page, page_base + spill_offset);
  spill_cap = capability_set_bounds(spill_cap, sizeof(trap::TrapFrame));

  const size_t spill_end = spill_offset + sizeof(trap::TrapFrame);
  const size_t raw_kstack_bytes = THREAD_STATE_COST - spill_end;
  const size_t align_mask =
      __builtin_cheri_representable_alignment_mask(raw_kstack_bytes);
  const size_t kstack_bytes = raw_kstack_bytes & align_mask;
  const size_t kstack_offset = THREAD_STATE_COST - kstack_bytes;
  const uint64_t kstack_top_addr = page_base + kstack_offset + kstack_bytes;
  Capability kstack_top =
      capability_set_address(state_page, page_base + kstack_offset);
  kstack_top = capability_set_bounds(kstack_top, kstack_bytes);
  kstack_top = capability_set_address(kstack_top, kstack_top_addr);

  // Park the new thread at `__thread_start` inside its dedicated spill area,
  // leaving its trusted stack (`kstack_top`) completely empty.
  auto* frame = reinterpret_cast<trap::TrapFrame*>(spill_cap);
  *frame = trap::TrapFrame{};
  frame->sp = user_sp;
  frame->gp = entry_table;
  frame->t[0] = hw_sentry;
  frame->t[2] = reinterpret_cast<Capability>(
      static_cast<uintptr_t>(MSTATUS_MIE));
  frame->a[0] = initial_arg;
  __asm__ volatile("auipcc %0, 0" : "=C"(frame->mepcc));
  frame->mepcc = capability_set_address(
      frame->mepcc,
      capability_get_address(reinterpret_cast<Capability>(&__thread_start)));

  ThreadState* t = reinterpret_cast<ThreadState*>(state_page);
  const uint64_t tid = __atomic_fetch_add(&s_next_tid, 1, __ATOMIC_RELAXED) + 1;
  t->self_page = state_page;
  t->tid = tid;
  t->flags = FLAG_LIVE;
  t->exit_status = 0;
  t->funding_quota = thread_mem_quota;
  t->stack_alloc = stack_mem;
  t->total_billed = total_cost;
  t->entry_sentry = entry_sentry;
  t->initial_arg = initial_arg;
  t->user_sp = user_sp;
  t->spill = spill_cap;
  t->kernel_sp = kstack_top;

  // Seal the handle bounded strictly to `sizeof(ThreadState)`.
  Capability handle = capability_set_bounds(state_page, sizeof(ThreadState));
  handle = capability_and_perms(handle, perms::Load | perms::Store |
                                            perms::LoadCapability |
                                            perms::LoadMutable);
  handle = sealing::seal_as(OType::Thread, handle);
  if (!capability_is_valid(handle)) {
    quota::owe(thread_mem_quota, vm::free_pages(stack_mem));
    quota::owe(thread_mem_quota, vm::free_pages(state_page));
    return fail_with(out_status, Status::InvalidCapability);
  }

  // Nothing ties the thread to its entry's compartment: if that is destroyed
  // and swept before the thread first runs, the sentry in its initial frame
  // loses its tag and `__thread_start` ends the thread (switch.S).

  // Thread creation and initial frame: verify every capability seeded into
  // the new thread's initial register frame (`csp = user_sp`,
  // `cgp = entry_table`, `ct0 = hw_sentry`, `ca0 = initial_arg`). The thread
  // handle itself is checked by the syscall gate on its way out.
  inspect::assert_user_capability(user_sp, "thread::create:user_sp");
  inspect::assert_user_capability(entry_table, "thread::create:entry_table");
  inspect::assert_user_capability(hw_sentry, "thread::create:hw_sentry");
  inspect::assert_user_capability(initial_arg, "thread::create:initial_arg");

  __atomic_fetch_add(&s_live_threads, 1, __ATOMIC_RELAXED);

  if (out_status != nullptr) {
    *out_status = Status::Ok;
  }
  return handle;
}

extern "C" void __signetos_thread_dispatch(Capability thread_handle,
                                           trap::TrapFrame* saved_frame) {
  // A refused switch comes back here with the Status in the caller's `a0`,
  // and the assembly resumes the caller at once. A switch that is made never
  // comes back: it leaves through `resume`, already on this hart's `trap_stack`.
  auto refuse = [&](Status s) {
    saved_frame->a[0] =
        reinterpret_cast<Capability>(static_cast<uintptr_t>(s));
  };

  ThreadState* t = unseal_thread(thread_handle);
  if (t == nullptr) {
    return refuse(Status::InvalidCapability);
  }
  if (!capability_has_perms(thread_handle, perms::Load)) {
    return refuse(Status::InsufficientPermission);
  }
  Cpu* c = cpu();
  ThreadState* prev = c->current;
  // While an interrupt is handled the interrupted thread is still this
  // hart's: the handler leaves through `sys_trap_wait`, which settles it.
  if (c->interrupted != nullptr) {
    return refuse(Status::InvalidCapability);
  }
  if (!take(t)) {
    return refuse(Status::InvalidCapability);
  }

  // What the outgoing context sees in `a0` when it is resumed: 0, i.e.
  // `Status::Ok`, never the handle it passed in.
  saved_frame->a[0] = nullptr;

  // Save `prev`'s trusted stack cursor and release `prev`. Because we are
  // already running on this hart's `trap_stack`, another hart may safely take
  // `prev` immediately after `release(prev)`.
  const uint64_t prev_tid = prev != nullptr ? prev->tid : 0;
  if (prev != nullptr) {
    prev->kernel_sp = c->ksp;
    c->current = nullptr;
    release(prev);
  }

  // Only once the switch is committed, so a refused handle never shows up
  // (TRACE_SWITCH=1 builds only).
  debug::trace_switch(prev_tid, t->tid);
  resume(t);
}

// Where `sys_trap_wait`'s `event` points, if the kernel may write an
// `irq::Event` there when the handler is next woken: through a capability
// the handler may store through, into its own stack, which is resident and
// nobody else's for as long as the handler lives. 0 if not.
static uint64_t event_addr(ThreadState* h, Capability event) {
  const uint64_t a = capability_get_address(event);
  const uint64_t end = a + sizeof(irq::Event);
  const uint64_t base = capability_get_base(event);
  const uint64_t s_base = capability_get_base(h->stack_alloc);
  if (!capability_is_valid(event) || __builtin_cheri_sealed_get(event) ||
      !capability_has_perms(event, perms::Store) || a % 8 != 0 ||
      a < base || end > base + capability_get_length(event) || a < s_base ||
      end > s_base + capability_get_length(h->stack_alloc)) {
    return 0;
  }
  return a;
}

Status install_handler(Capability thread_handle) {
  ThreadState* t = unseal_thread(thread_handle);
  if (t == nullptr ||
      !capability_has_perms(thread_handle, perms::Load | perms::Store)) {
    return Status::InvalidCapability;
  }
  Cpu* c = cpu();
  if (c->handler != nullptr) {
    return Status::Busy;
  }
  // Only a thread that has never run, held by this hart from now on: the
  // compare-and-swap `take` uses, so nothing else can take it.
  uint32_t old = __atomic_load_n(&t->flags, __ATOMIC_RELAXED);
  do {
    if ((old & (FLAG_RUNNING | FLAG_EXITED | FLAG_STARTED)) != 0) {
      return Status::InvalidCapability;
    }
  } while (!__atomic_compare_exchange_n(&t->flags, &old,
                                        old | FLAG_RUNNING | FLAG_STARTED,
                                        false, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED));
  // Its entry runs masked, as the handler must (`create`, `__thread_start`).
  reinterpret_cast<trap::TrapFrame*>(t->spill)->t[2] = nullptr;
  c->handler = t;
  c->event_addr = 0;
  return Status::Ok;
}

bool wake_handler(trap::TrapFrame* frame, uint64_t cause, uint64_t aux,
                  uint64_t aux2) {
  Cpu* c = cpu();
  ThreadState* h = fresh(c->handler);
  ThreadState* t = c->current;
  // The handler waits whenever it is not handling one (it runs masked).
  if (h == nullptr || t == nullptr || c->interrupted != nullptr) {
    return false;
  }

  // `t`'s registers are already in `t->spill` (`frame`); record its `mstatus`
  // (MPIE = the MIE `t` resumes with) and preserve its trusted stack cursor.
  __asm__ volatile("csrr %0, mstatus" : "=r"(frame->mstatus));
  t->kernel_sp = c->ksp;
  c->interrupted = t;
  if (c->event_addr != 0) {
    *reinterpret_cast<irq::Event*>(
        capability_set_address(h->stack_alloc, c->event_addr)) =
        irq::Event{cause, t->tid, aux, aux2};
  }
  resume(h);
}

extern "C" void __signetos_trap_wait(Capability next,
                                    trap::TrapFrame* saved_frame,
                                    Capability event) {
  // Only the handler, between being woken and waiting again: the interrupted
  // thread is this hart's exactly then, and the handler is the one running.
  Cpu* c = cpu();
  ThreadState* h = c->current;
  ThreadState* parked = c->interrupted;
  const uint64_t addr = parked != nullptr ? event_addr(h, event) : 0;
  if (addr == 0) {
    saved_frame->a[0] = reinterpret_cast<Capability>(
        static_cast<uintptr_t>(Status::InvalidCapability));
    return;
  }

  // Park the handler in its spill area where the next interrupt resumes it,
  // still this hart's, so nothing else can switch to it.
  saved_frame->a[0] = nullptr;  // Status::Ok, when it is woken
  h->kernel_sp = c->ksp;
  c->event_addr = addr;
  c->interrupted = nullptr;

  // The handler's choice if it can run (a live thread it may switch to:
  // Permit_Load, as for `sys_thread_switch`), otherwise the thread it was
  // woken for.
  ThreadState* n = unseal_thread(next);
  if (n == nullptr || !capability_has_perms(next, perms::Load) || !take(n)) {
    n = parked;
  } else {
    const uint64_t parked_tid = parked->tid;
    release(parked);
    debug::trace_switch(parked_tid, n->tid);
  }
  resume(n);
}

void exit(int exit_status) {
  Cpu* c = cpu();
  ThreadState* t = c->current;
  if (t == nullptr) {
    return;
  }
  t->exit_status = exit_status;
  t->flags = (t->flags & ~FLAG_RUNNING) | FLAG_EXITED;
  c->current = nullptr;
  c->spill = host_spill_cap(c);
  c->ksp = nullptr;
  set_utidc(c->hart_id, 0);

  ThreadState* next = nullptr;
  // The interrupt handler ending (its entry returned, or it was unwound or
  // killed): this hart has none from now on, and carries on with the thread
  // it was woken for.
  if (t == c->handler) {
    next = fresh(c->interrupted);
    c->handler = nullptr;
    c->interrupted = nullptr;
    c->event_addr = 0;
  }
  teardown_thread(t);
  if (next != nullptr) {
    resume(next);
  }
  c->host_spill.a[0] = nullptr;  // Status::Ok
  __asm__ volatile("csrc mstatus, %0"
                   :
                   : "r"(static_cast<uint64_t>(MSTATUS_MPIE)));
  __signetos_resume_spill();
}

extern "C" void __signetos_thread_exit(int status) { exit(status); }

Status kill(Capability thread_handle) {

  ThreadState* t = unseal_thread(thread_handle);
  if (t == nullptr) {
    return Status::InvalidCapability;
  }
  if (!capability_has_perms(thread_handle, perms::Store)) {
    return Status::InsufficientPermission;
  }
  // A thread that has never run is claimed with the same compare-and-swap as
  // `__signetos_thread_dispatch`, so a first dispatch and a kill cannot both
  // proceed, and torn down here. A thread that has run is only marked; it
  // calls `exit` itself when it next reaches its own code (unwind.cpp).
  uint32_t old = __atomic_load_n(&t->flags, __ATOMIC_RELAXED);
  uint32_t desired;
  do {
    if ((old & FLAG_EXITED) != 0) {
      return Status::InvalidCapability;  // already ending
    }
    desired = (old & FLAG_STARTED) == 0 ? old | FLAG_EXITED
                                        : old | FLAG_KILL_PENDING;
  } while (!__atomic_compare_exchange_n(&t->flags, &old, desired,
                                        false, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED));
  if ((old & FLAG_STARTED) == 0) {
    teardown_thread(t);
  }
  return Status::Ok;
}

bool current_kill_pending() {
  ThreadState* t = cpu()->current;
  return t != nullptr &&
         (__atomic_load_n(&t->flags, __ATOMIC_ACQUIRE) & FLAG_KILL_PENDING) != 0;
}

uint64_t tid_of(Capability thread_handle) {
  ThreadState* t = unseal_thread(thread_handle);
  return t == nullptr ? 0 : t->tid;
}

uint64_t current_tid() {
  ThreadState* t = cpu()->current;
  return t == nullptr ? 0 : t->tid;
}

uint64_t current_state() {
  return capability_get_address(reinterpret_cast<Capability>(cpu()->current));
}

uint64_t state_on(uint64_t hart) {
  return hart < MAX_HARTS
             ? capability_get_address(
                   reinterpret_cast<Capability>(s_cpus[hart].current))
             : 0;
}

Capability spare_stack() { return cpu()->trap_stack; }

Capability current_entry_sentry() {
  ThreadState* t = cpu()->current;
  return t == nullptr ? nullptr : t->entry_sentry;
}

Capability current_user_stack() {
  ThreadState* t = cpu()->current;
  return t == nullptr
             ? nullptr
             : capability_restrict_levels(t->stack_alloc, perms::Global);
}

Capability current_initial_sp() {
  ThreadState* t = cpu()->current;
  return t == nullptr ? nullptr : t->user_sp;
}

}  // namespace signetos::thread
