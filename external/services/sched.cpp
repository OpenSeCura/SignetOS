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

// THIS IS STILL A DUMB AND EARLY PROTOTYPE

/*
 * sched.cpp - SignetOS User-Space CPU Bandwidth Scheduler Compartment
 *
 * Scheduling runs in one loop per hart (`sched_run_entry`) calling
 * `sys_thread_run(thread, deadline, &event)`. Blocking calls (`yield`, `block`,
 * `lock_wait`, `futex_wait`) park the caller via `sys_thread_yield`, returning
 * control to that loop.
 */

#include <signetos/hw/platform.hpp>
#include <signetos/irq.hpp>

#include "runtime.hpp"

namespace signetos::user {
namespace {

#define SCHED_MANIFEST(X)                              \
  M_QUOTA_VM(X, VM_QUOTA)                              \
  M_OTYPE(X, SEAL_AUTH, ::signetos::OType::QuotaSched) \
  M_SYSCALL(X, SYS_THREAD_RUN, thread_run)             \
  M_SYSCALL(X, SYS_THREAD_YIELD, thread_yield)         \
  M_SYSCALL(X, SYS_THREAD_TID, thread_tid)             \
  M_SYSCALL(X, SYS_THREAD_KILL, thread_kill)           \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)              \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)          \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)    \
  M_SYSCALL(X, SYS_SENTRY, sentry)                     \
  M_MMIO(X, PLIC_MMIO, "plic")                         \
  M_SERVICE(X, UART_SENTRY, "uart")                    \
  M_SERVICE(X, NAMING_PUBLISH, "naming.publish")
SIGNETOS_MANIFEST(SCHED_MANIFEST, 256 * 1024)

constexpr size_t MAX_THREADS = 128;
constexpr uint64_t SLICE_US = 10'000;
constexpr int64_t MAX_DEBT_US = static_cast<int64_t>(SLICE_US);
constexpr uint32_t MIN_PERIOD_US = 1'000;

// `time` ticks per microsecond; populated from `SchedInterface::timebase_hz`
// (`/cpus` `timebase-frequency` in the DTB, fallback 10 MHz).
uint64_t s_ticks_per_us = 10;

constexpr uint32_t T_FREE = 0;
constexpr uint32_t T_READY = 1;  // running, or able to run
constexpr uint32_t T_BLOCKED =
    2;  // in `block`; invisible to `pick` until woken
constexpr uint32_t T_LOCK_WAIT = 3;   // in `lock_wait` (LOCKS in the header)
constexpr uint32_t T_FUTEX_WAIT = 4;  // in `futex_wait`

struct QuotaSched;

struct ThreadRec {
  Capability thread;       // sealed OType::Thread with Permit_Load
  QuotaSched* node;        // nullptr once stopped (DESTROYING in the header)
  QuotaSched* paying;      // charged for the current slice (BUDGETS, LOCKS);
                           // nullptr: nobody, as for spare time
  uint64_t tid;            // the kernel's id for it (sys_thread_tid)
  uint64_t last_run_us;    // when `pick` last chose it (ORDERING)
  uint64_t wake_at_us;     // BLOCKED with a timeout: READY again at this time
  uint64_t lock_word;      // LOCK_WAIT: the address of the lock's word
  uint64_t lock_owner;     // LOCK_WAIT: the tid of the thread holding it
  uint64_t lock_since_us;  // LOCK_WAIT: when the wait began
  uint32_t state;
  uint32_t wake_pending;  // a wake arrived while not BLOCKED (BLOCKING)
  bool timed_out;         // the last `block` ended by `expire`
  bool killed;            // `thread_kill` was called: `block` never sleeps it
};

// One node per page (intrusively linked so there is no fixed global node limit).
struct alignas(16) QuotaSched {
  QuotaSched* parent;            // nullptr for the root
  QuotaSched* next_all;          // global live-node list
  QuotaSched* prev_all;
  uint32_t budget_us;            // C, per period T
  uint32_t period_us;            // T
  uint32_t delegated_budget_us;  // children's C, normalised to our T
  bool live;                     // true while linked; cleared on free
  bool dying;                    // `destroy_subtree` is freeing it
  uint64_t guaranteed_until_us;  // not destroyed before this (DESTROYING)
  int64_t remaining_us;          // left this period; below 0, owed (BUDGETS)
  uint64_t period_start_us;
  uint64_t last_run_us;  // when `pick` last chose one of its threads
  Capability page;       // this page, as returned by sys_vm_allocate
  Capability funding;    // the QuotaVm that paid for it
};
static_assert(sizeof(QuotaSched) <= vm::PAGE_SIZE);

// Scheduler state: funded from the compartment's own image (`.bss`).
Capability s_self_comp = nullptr;
Capability s_seal_auth = nullptr;
Capability s_gate_alloc = nullptr;
Capability s_gate_dealloc = nullptr;
Capability s_gate_run = nullptr;
Capability s_gate_yield = nullptr;
Capability s_gate_thread_tid = nullptr;
Capability s_gate_thread_kill = nullptr;
Capability s_gate_invoke = nullptr;
Capability s_uart = nullptr;

QuotaSched* s_nodes_head = nullptr;

ThreadRec s_threads[MAX_THREADS];

struct SchedSpinLock {
  uint64_t owner = 0;  // 0 = free, else hart + 1

  void lock() {
    const uint64_t tag = this_hart() + 1;
    for (;;) {
      uint64_t expected = 0;
      if (__atomic_compare_exchange_n(&owner, &expected, tag, false,
                                      __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
      }
      while (__atomic_load_n(&owner, __ATOMIC_RELAXED) != 0) {
      }
    }
  }

  void unlock() { __atomic_store_n(&owner, 0ULL, __ATOMIC_RELEASE); }

  bool held_by_this_hart() const {
    return __atomic_load_n(&owner, __ATOMIC_RELAXED) == this_hart() + 1;
  }
};

SchedSpinLock s_lock;

ThreadRec* s_running = nullptr;
uint64_t s_slice_start_us = 0;
uint64_t s_wake_seq = 0;

inline void bump_wake_seq_locked() {
  __atomic_store_n(&s_wake_seq, s_wake_seq + 1, __ATOMIC_SEQ_CST);
}

inline uint64_t now_us() {
  uint64_t t;
  __asm__ volatile("csrr %0, time" : "=r"(t));
  return t / s_ticks_per_us;
}

inline uint64_t us_to_deadline(uint64_t at_us) {
  return at_us >= (~0ULL / s_ticks_per_us) ? ~0ULL : at_us * s_ticks_per_us;
}

inline void yield_to_sched() {
  using FnYield = decltype(&sys_thread_yield);
  syscall::call<FnYield>(s_gate_invoke, s_gate_yield);
}

inline void compiler_barrier() { __asm__ volatile("" ::: "memory"); }
inline void busy_begin() { s_lock.lock(); }
inline void busy_end() { s_lock.unlock(); }

struct BusyScope {
  BusyScope() { s_lock.lock(); }
  ~BusyScope() { s_lock.unlock(); }
};

inline uint32_t sat_sub(uint32_t a, uint64_t b) {
  return (b >= a) ? 0 : static_cast<uint32_t>(a - b);
}

// A request must be writable (we report status through it), aligned, and whole.
template <typename T>
T* open_request(Capability arg, uint64_t extra_perms = 0) {
  return open_struct<T>(arg, perms::Load | perms::Store | extra_perms);
}

bool s_online = false;

// The kernel's id for the thread behind `thread`; 0 once it has ended.
uint64_t thread_tid(Capability thread) {
  using FnThreadTid = decltype(&sys_thread_tid);
  return syscall::call<FnThreadTid>(s_gate_invoke, s_gate_thread_tid, thread);
}

// --- Nodes -------------------------------------------------------------------

// Unseals a quota handle in O(1). Returns the live writable node, or nullptr.
QuotaSched* open_quota(Capability handle) {
  Capability payload = sealing::unseal_with(s_seal_auth, handle);
  if (!capability_is_valid(payload) ||
      capability_get_length(payload) != vm::PAGE_SIZE ||
      !capability_has_perms(payload, perms::Load | perms::LoadCapability |
                                         perms::LoadMutable)) {
    return nullptr;
  }
  const auto* ro = reinterpret_cast<const QuotaSched*>(payload);
  if (!ro->live || !capability_is_valid(ro->page)) {
    return nullptr;
  }
  return reinterpret_cast<QuotaSched*>(ro->page);
}

// The node's handle: its page, sealed (read-only capability view so unseal can
// read `live` and the writable `page` backpointer without granting Store).
Capability seal_node(QuotaSched* n) {
  return sealing::seal_with(
      s_seal_auth,
      capability_and_perms(n->page, perms::Load | perms::LoadCapability |
                                        perms::LoadMutable));
}

// Budget available to the node's own threads: what it has not delegated.
inline uint32_t own_budget(const QuotaSched* n) {
  return sat_sub(n->budget_us, n->delegated_budget_us);
}

// When the node's current period ends.
inline uint64_t period_end(const QuotaSched* n) {
  return n->period_start_us + n->period_us;
}

// Share of the parent's period a child of (C, T) consumes, rounded up.
inline uint64_t normalised_share(uint64_t c_child, uint64_t t_child,
                                 uint64_t t_parent) {
  return (c_child * t_parent + t_child - 1) / t_child;
}

// Whether `n` is `top` or a node under it.
bool within(const QuotaSched* n, const QuotaSched* top) {
  for (; n != nullptr; n = n->parent) {
    if (n == top) {
      return true;
    }
  }
  return false;
}

// Starts the periods that have ended since the node's current one began
// (BUDGETS): each gives the budget back, less what is owed, and budget left
// unused does not pile up.
void replenish(QuotaSched* n, uint64_t now) {
  const uint64_t periods = (now - n->period_start_us) / n->period_us;
  if (periods == 0) {
    return;
  }
  n->period_start_us += periods * n->period_us;
  const int64_t budget = own_budget(n);
  const int64_t refilled =
      n->remaining_us + static_cast<int64_t>(periods) * budget;
  n->remaining_us = refilled < budget ? refilled : budget;
}

// Until when a node derived at `now` with `term_us` (SchedDeriveRequest) may
// not be taken back.
uint64_t guaranteed_until(uint64_t now, uint64_t term_us) {
  if (term_us == init::SCHED_REVOCABLE || term_us == init::SCHED_PERMANENT) {
    return term_us;
  }
  return term_us < init::SCHED_PERMANENT - now ? now + term_us
                                               : init::SCHED_PERMANENT - 1;
}

// A new node under `parent` (nullptr for the root), its page paid for by
// `funding`, with its whole budget for a first period starting now. nullptr
// if the table is full or `funding` cannot pay.
QuotaSched* alloc_node(Capability funding, QuotaSched* parent,
                       uint32_t budget_us, uint32_t period_us,
                       uint64_t guaranteed_until_us) {
  using FnAlloc = decltype(&sys_vm_allocate);
  Capability page =
      syscall::call<FnAlloc>(s_gate_invoke, s_gate_alloc, s_self_comp, funding,
                             vm::PAGE_SIZE, 0);
  if (!capability_is_valid(page)) {
    return nullptr;
  }
  QuotaSched* n = reinterpret_cast<QuotaSched*>(page);
  n->parent = parent;
  n->budget_us = budget_us;
  n->period_us = period_us;
  n->guaranteed_until_us = guaranteed_until_us;
  const uint64_t now = now_us();
  if (parent == nullptr) {
    n->remaining_us = budget_us;
  } else {
    replenish(parent, now);
    if (parent->remaining_us <= 0) {
      // Do not conjure fresh CPU budget out of an overdrawn parent.
      n->remaining_us = 0;
    } else {
      const uint64_t parent_rem = static_cast<uint64_t>(parent->remaining_us);
      const uint64_t prorated = (parent_rem * period_us) / parent->period_us;
      uint64_t initial = prorated < budget_us ? prorated : budget_us;
      if (initial > parent_rem) {
        initial = parent_rem;
      }
      n->remaining_us = static_cast<int64_t>(initial);
    }
  }
  n->period_start_us = now;
  n->page = page;
  n->funding = funding;
  n->live = true;
  n->dying = false;
  n->prev_all = nullptr;
  n->next_all = s_nodes_head;
  if (s_nodes_head != nullptr) {
    s_nodes_head->prev_all = n;
  }
  s_nodes_head = n;
  return n;
}

// Unlinks `n` and gives its page back. Nothing may point at it any more.
void free_node(QuotaSched* n) {
  if (n->prev_all != nullptr) {
    n->prev_all->next_all = n->next_all;
  } else if (s_nodes_head == n) {
    s_nodes_head = n->next_all;
  }
  if (n->next_all != nullptr) {
    n->next_all->prev_all = n->prev_all;
  }
  n->prev_all = nullptr;
  n->next_all = nullptr;
  n->live = false;
  Capability page = n->page;
  Capability funding = n->funding;
  // The page is quarantined by the kernel, not reused; scrub what we can.
  n->page = nullptr;
  n->funding = nullptr;
  using FnDealloc = decltype(&sys_vm_deallocate);
  syscall::call<FnDealloc>(s_gate_invoke, s_gate_dealloc, s_self_comp, funding,
                           page);
}

// Frees `top` and every node under it. `top`'s bandwidth goes back to its
// parent; theirs was part of it. Their threads stop (DESTROYING).
void destroy_subtree(QuotaSched* top) {
  QuotaSched* parent = top->parent;
  parent->delegated_budget_us = sat_sub(
      parent->delegated_budget_us,
      normalised_share(top->budget_us, top->period_us, parent->period_us));
  // Marked first: `within` walks up through parents, which must still be
  // there when it does. Carry any overrun debt back onto `parent` so rapid
  // derive -> overrun -> destroy loops cannot erase CPU debt.
  int64_t debt_us = 0;
  for (QuotaSched* cur = s_nodes_head; cur != nullptr; cur = cur->next_all) {
    cur->dying = within(cur, top);
    if (cur->dying && cur->remaining_us < 0) {
      debt_us += -cur->remaining_us;
    }
  }
  if (debt_us > 0) {
    const int64_t min_rem =
        -(static_cast<int64_t>(parent->budget_us) + MAX_DEBT_US);
    parent->remaining_us =
        (parent->remaining_us - debt_us < min_rem)
            ? min_rem
            : parent->remaining_us - debt_us;
  }
  for (ThreadRec& t : s_threads) {
    if (t.node != nullptr && t.node->dying) {
      t.node = nullptr;
    }
    if (t.paying != nullptr && t.paying->dying) {
      t.paying = nullptr;
    }
  }
  for (QuotaSched* cur = s_nodes_head; cur != nullptr;) {
    QuotaSched* next = cur->next_all;
    if (cur->dying) {
      free_node(cur);
    }
    cur = next;
  }
}

// --- Threads -----------------------------------------------------------------

// A thread's `tid` is the kernel's id for it (`sys_thread_tid`), fetched at
// registration; the scheduler has no numbering of its own.
ThreadRec* find_registered(uint64_t tid) {
  for (ThreadRec& t : s_threads) {
    if (t.state != T_FREE && t.tid == tid) {
      return &t;
    }
  }
  return nullptr;
}

// The calling thread's record: `s_running`, if that is the thread running
// (`utidc`, which only the kernel writes). nullptr from anything the
// scheduler does not run -- `init`, the dispatcher -- and from a thread in
// `switch_to` that has named the next thread but not yet switched to it.
ThreadRec* caller() {
  ThreadRec* t = s_running;
  return t != nullptr && t->tid == self_tid() ? t : nullptr;
}

// Bills the slice that ends now to whoever pays for the running thread
// (BUDGETS, LOCKS), and starts the next.
void charge_running(uint64_t now) {
  const int64_t used = static_cast<int64_t>(now - s_slice_start_us);
  s_slice_start_us = now;
  QuotaSched* n = s_running != nullptr ? s_running->paying : nullptr;
  if (n != nullptr) {
    const int64_t left = n->remaining_us - used;
    n->remaining_us = left > -MAX_DEBT_US ? left : -MAX_DEBT_US;
  }
}

// What runs when `t` is chosen: `t` itself if it is ready; if it is waiting
// for a lock, the lock's owner, following owners that are waiting in turn
// (LOCKS in the header). nullptr if that ends at a thread that cannot run.
ThreadRec* runs_for(ThreadRec* t) {
  for (size_t hops = 0; t != nullptr && hops < MAX_THREADS; ++hops) {
    if (t->state == T_READY) {
      return t;
    }
    if (t->state != T_LOCK_WAIT) {
      return nullptr;
    }
    t = find_registered(t->lock_owner);
  }
  return nullptr;
}

// Whether `pick` prefers `a` to `b` (ORDERING): the node whose period ends
// sooner, then the node served longer ago, then the thread chosen longer ago.
bool chosen_before(const ThreadRec* a, const ThreadRec* b) {
  const QuotaSched* na = a->node;
  const QuotaSched* nb = b->node;
  if (period_end(na) != period_end(nb)) {
    return period_end(na) < period_end(nb);
  }
  if (na->last_run_us != nb->last_run_us) {
    return na->last_run_us < nb->last_run_us;
  }
  return a->last_run_us < b->last_run_us;
}

// Makes every BLOCKED thread whose timeout has passed READY again (BLOCKING
// in the header). The compare-and-swap is the one `wake` uses: whichever of
// the two gets there first, the other finds the thread no longer BLOCKED.
void expire(uint64_t now) {
  for (ThreadRec& t : s_threads) {
    if (t.wake_at_us == 0 || t.wake_at_us > now) {
      continue;
    }
    uint32_t expected = T_BLOCKED;
    if (__atomic_compare_exchange_n(&t.state, &expected, T_READY, false,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
      t.timed_out = true;
    } else if (t.state == T_FUTEX_WAIT) {
      t.lock_word = 0;
      t.state = T_READY;
      t.timed_out = true;
    }
    t.wake_at_us = 0;
  }
}

// Chooses what runs next (ORDERING), or nullptr if nothing can. Whatever runs
// is charged to the chosen thread's node: its own, or, for a lock's owner
// running in a waiter's place, the waiter's (LOCKS).
ThreadRec* pick(uint64_t now) {
  expire(now);
  ThreadRec* chosen = nullptr;
  ThreadRec* run = nullptr;
  for (ThreadRec& t : s_threads) {
    if (t.state == T_FREE || t.node == nullptr) {
      continue;
    }
    replenish(t.node, now);
    if (t.node->remaining_us <= 0) {
      continue;
    }
    ThreadRec* r = runs_for(&t);
    if (r != nullptr && (chosen == nullptr || chosen_before(&t, chosen))) {
      chosen = &t;
      run = r;
    }
  }
  if (chosen == nullptr) {
    return nullptr;
  }
  chosen->last_run_us = now;
  chosen->node->last_run_us = now;
  run->paying = chosen->node;
  return run;
}

// When an idle CPU next has something to look at (IDLE): the earliest
// timeout of a blocked thread, or the earliest period reset of a node one of
// whose threads could run but for its budget. `~0` if neither.
uint64_t next_event(uint64_t now) {
  uint64_t at = ~0ULL;
  for (ThreadRec& t : s_threads) {
    uint64_t when = ~0ULL;
    if ((t.state == T_BLOCKED || t.state == T_FUTEX_WAIT) &&
        t.wake_at_us != 0) {
      when = t.wake_at_us;
    } else if (t.state != T_FREE && t.node != nullptr &&
               runs_for(&t) != nullptr) {
      when = period_end(t.node);
    }
    at = when < at ? when : at;
  }
  return at < now ? now : at;
}

void reap(ThreadRec* t) {
  bump_wake_seq_locked();
  for (ThreadRec& w : s_threads) {
    if (w.state == T_LOCK_WAIT && w.lock_owner == t->tid) {
      w.state = T_READY;
    }
  }
  if (s_running == t) {
    s_running = nullptr;
  }
  t->thread = nullptr;
  t->node = nullptr;
  t->paying = nullptr;
  __atomic_store_n(&t->state, T_FREE, __ATOMIC_SEQ_CST);
}

bool any_on_node() {
  for (const ThreadRec& t : s_threads) {
    if (t.state != T_FREE && t.node != nullptr) {
      return true;
    }
  }
  return false;
}

// The lock word `word` points at, or nullptr: it must be an unsealed
// Load capability to eight aligned bytes. The scheduler only reads it.
const uint64_t* open_lock_word(Capability word) {
  if (!capability_is_valid(word) || sealing::is_sealed(word) ||
      !capability_has_perms(word, perms::Load)) {
    return nullptr;
  }
  const uint64_t addr = capability_get_address(word);
  const uint64_t base = capability_get_base(word);
  if (addr % sizeof(uint64_t) != 0 || addr < base ||
      addr + sizeof(uint64_t) > base + capability_get_length(word)) {
    return nullptr;
  }
  return reinterpret_cast<const uint64_t*>(word);
}

// Whether `t` is `target`, or is waiting for it through a chain of lock
// owners.
bool waits_on(ThreadRec* t, const ThreadRec* target) {
  for (size_t hops = 0; t != nullptr && hops < MAX_THREADS; ++hops) {
    if (t == target) {
      return true;
    }
    if (t->state != T_LOCK_WAIT) {
      return false;
    }
    t = find_registered(t->lock_owner);
  }
  return false;
}

// Which of two waiters gets a lock first: one on a node before a stopped one,
// then the one that has waited longer.
bool goes_first(const ThreadRec* a, const ThreadRec* b) {
  if ((a->node != nullptr) != (b->node != nullptr)) {
    return a->node != nullptr;
  }
  return a->lock_since_us < b->lock_since_us;
}

void repoint_waiters(uint64_t addr, const ThreadRec* skip, uint64_t owner_tid) {
  for (ThreadRec& w : s_threads) {
    if (&w != skip && w.state == T_LOCK_WAIT && w.lock_word == addr) {
      w.lock_owner = owner_tid;
    }
  }
}

}  // namespace

SIGNETOS_FAULT_HANDLER compartment_error_handler(fault::ErrorState* state) {
  if (s_lock.held_by_this_hart()) {
    s_lock.unlock();
  }
  const Capability* t = rw_table();
  return report_fault_and_unwind("sched", *state, t[SLOT_SYS_COMP_INVOKE],
                                 t[SLOT_UART_SENTRY]);
}

// --- Entry points --------------------------------------------------------------

extern "C" int64_t sched_quota_derive_entry(Capability arg) {
  auto* req = open_request<init::SchedDeriveRequest>(
      arg, perms::LoadCapability | perms::StoreCapability);
  if (req == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  // Snapshot inputs and clear output BEFORE entering `BusyScope`, so a fault
  // or PAGE_WAIT on pageable caller memory never wedges `s_busy = true`.
  const Capability parent_cap = req->parent;
  const Capability funding_cap = req->node_funding;
  const uint32_t budget_us = req->budget_us;
  const uint32_t period_us = req->period_us;
  const uint64_t term_us = req->term_us;
  req->out_quota = nullptr;

  int64_t status = init::SCHED_OK;
  Capability handle = nullptr;
  {
    BusyScope busy;
    QuotaSched* parent =
        is_global_sealed(OType::QuotaSched, parent_cap)
            ? open_quota(parent_cap)
            : nullptr;
    if (parent == nullptr) {
      status = init::SCHED_INVALID_QUOTA;
    } else if (budget_us == 0 || period_us < MIN_PERIOD_US ||
               budget_us > period_us ||
               !is_global_sealed(OType::QuotaVm, funding_cap, perms::Load)) {
      status = init::SCHED_BAD_REQUEST;
    } else {
      // Guaranteed for no longer than the parent.
      const uint64_t until = guaranteed_until(now_us(), term_us);
      if (until > parent->guaranteed_until_us) {
        status = init::SCHED_PERMISSION;
      } else if (static_cast<uint64_t>(budget_us) * parent->period_us >
                 static_cast<uint64_t>(own_budget(parent)) * period_us) {
        // Temporal conservation: C_c / T_c <= (C_p - D_p) / T_p.
        status = init::SCHED_BANDWIDTH;
      } else {
        QuotaSched* n =
            alloc_node(funding_cap, parent, budget_us, period_us, until);
        handle = n != nullptr ? seal_node(n) : nullptr;
        if (!capability_is_valid(handle)) {
          if (n != nullptr) {
            free_node(n);
          }
          handle = nullptr;
          status = init::SCHED_NO_MEMORY;
        } else {
          parent->delegated_budget_us += static_cast<uint32_t>(
              normalised_share(budget_us, period_us, parent->period_us));
          if (n->remaining_us > 0) {
            int64_t given = static_cast<int64_t>(normalised_share(
                static_cast<uint64_t>(n->remaining_us), period_us,
                parent->period_us));
            if (n->remaining_us > given) {
              given = n->remaining_us;
            }
            parent->remaining_us =
                (parent->remaining_us > given) ? parent->remaining_us - given : 0;
          }
          // The parent's own threads just lost bandwidth; cap what is left.
          if (parent->remaining_us > own_budget(parent)) {
            parent->remaining_us = own_budget(parent);
          }
        }
      }
    }
  }
  req->out_quota = handle;
  req->status = status;
  return status;
}

extern "C" int64_t sched_yield_entry();

// Takes back the time `parent` gave `child` (DESTROYING in the header).
extern "C" int64_t sched_quota_destroy_entry(Capability parent,
                                             Capability child) {
  {
    BusyScope busy;
    QuotaSched* p = open_quota(parent);
    QuotaSched* c = open_quota(child);
    if (p == nullptr || c == nullptr) {
      return init::SCHED_INVALID_QUOTA;
    }
    if (c->parent != p) {
      return init::SCHED_PERMISSION;
    }
    if (c->guaranteed_until_us > now_us()) {
      return init::SCHED_BUSY;
    }
    destroy_subtree(c);
  }
  // The caller was on one of those nodes: it stops here.
  const ThreadRec* me = caller();
  if (me != nullptr && me->node == nullptr) {
    sched_yield_entry();
  }
  return init::SCHED_OK;
}

extern "C" int64_t sched_quota_query_entry(Capability quota, Capability arg) {
  auto* req = open_request<init::SchedQueryRequest>(arg);
  if (req == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  init::SchedQueryRequest out{};
  {
    BusyScope busy;
    QuotaSched* n =
      is_global_sealed(OType::QuotaSched, quota) ? open_quota(quota) : nullptr;
    if (n == nullptr) {
      out.status = init::SCHED_INVALID_QUOTA;
    } else {
      uint32_t threads = 0;
      for (const ThreadRec& t : s_threads) {
        if (t.state != T_FREE && within(t.node, n)) {
          threads += 1;
        }
      }
      uint32_t children = 0;
      for (const QuotaSched* cur = s_nodes_head; cur != nullptr;
           cur = cur->next_all) {
        if (cur->parent == n) {
          children += 1;
        }
      }
      out.guaranteed_until_us = n->guaranteed_until_us;
      out.budget_us = n->budget_us;
      out.period_us = n->period_us;
      out.threads = threads;
      out.children = children;
      out.status = init::SCHED_OK;
    }
  }
  *req = out;
  return out.status;
}

extern "C" int64_t sched_thread_register_entry(Capability thread,
                                               Capability quota) {
  BusyScope busy;
  QuotaSched* n =
      is_global_sealed(OType::QuotaSched, quota) ? open_quota(quota) : nullptr;
  if (n == nullptr) {
    return init::SCHED_INVALID_QUOTA;
  }
  if (!is_global_sealed(OType::Thread, thread, perms::Load)) {
    return init::SCHED_INVALID_THREAD;
  }
  // The thread's name is the kernel's id for it, fetched through the handle
  // we were handed rather than supplied by the caller, so nobody can file a
  // thread under another's number. 0: the kernel does not know this handle
  // as a live thread (stale, or forged).
  const uint64_t tid = thread_tid(thread);
  if (tid == 0) {
    return init::SCHED_INVALID_THREAD;
  }
  // A stopped thread goes onto `n` and carries on from where it stopped.
  ThreadRec* rec = find_registered(tid);
  if (rec != nullptr) {
    if (rec->node != nullptr) {
      return init::SCHED_INVALID_THREAD;  // it is on a node already
    }
    rec->node = n;
    return static_cast<int64_t>(tid);
  }
  for (ThreadRec& t : s_threads) {
    if (t.state == T_FREE) {
      rec = &t;
      break;
    }
  }
  if (rec == nullptr) {
    return init::SCHED_FULL;
  }
  *rec = ThreadRec{};
  rec->thread = thread;
  rec->node = n;
  rec->tid = tid;
  // Filled in before `wake`, from interrupt context, can find it.
  compiler_barrier();
  __atomic_store_n(&rec->state, T_READY, __ATOMIC_SEQ_CST);
  return static_cast<int64_t>(tid);
}

extern "C" int64_t sched_yield_entry() {
  if (caller() != nullptr) {
    yield_to_sched();
  }
  return 0;
}

extern "C" int64_t sched_block_entry(uint64_t timeout_us) {
  ThreadRec* cur = caller();
  if (cur == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  if (__atomic_load_n(&cur->killed, __ATOMIC_SEQ_CST)) {
    return init::SCHED_KILLED;
  }
  busy_begin();
  const uint64_t now = now_us();
  cur->timed_out = false;
  cur->wake_at_us = 0;
  if (timeout_us != 0) {
    const uint64_t at = now + timeout_us;
    cur->wake_at_us = at < now ? ~0ULL : at;
  }
  __atomic_store_n(&cur->state, T_BLOCKED, __ATOMIC_SEQ_CST);
  if (__atomic_exchange_n(&cur->wake_pending, 0u, __ATOMIC_SEQ_CST) != 0) {
    __atomic_store_n(&cur->state, T_READY, __ATOMIC_SEQ_CST);
  }
  const bool sleep =
      (__atomic_load_n(&cur->state, __ATOMIC_SEQ_CST) == T_BLOCKED);
  busy_end();
  if (sleep) {
    yield_to_sched();
  }
  cur->wake_at_us = 0;
  if (__atomic_load_n(&cur->killed, __ATOMIC_SEQ_CST)) {
    return init::SCHED_KILLED;
  }
  return cur->timed_out ? init::SCHED_TIMED_OUT : init::SCHED_OK;
}

extern "C" int64_t sched_wake_entry(uint64_t tid) {
  ThreadRec* t = find_registered(tid);
  if (t == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  uint32_t expected = T_BLOCKED;
  if (!__atomic_compare_exchange_n(&t->state, &expected, T_READY, false,
                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
    __atomic_store_n(&t->wake_pending, 1u, __ATOMIC_SEQ_CST);
  }
  return init::SCHED_OK;
}

extern "C" int64_t sched_thread_kill_entry(Capability thread) {
  if (!sealing::is_sealed_as(OType::Thread, thread)) {
    return init::SCHED_INVALID_THREAD;
  }
  const uint64_t tid = thread_tid(thread);
  using FnThreadKill = decltype(&sys_thread_kill);
  const uint64_t st =
      syscall::call<FnThreadKill>(s_gate_invoke, s_gate_thread_kill, thread);
  if (st != static_cast<uint64_t>(Status::Ok)) {
    return st == static_cast<uint64_t>(Status::InsufficientPermission)
               ? init::SCHED_PERMISSION
               : init::SCHED_INVALID_THREAD;
  }
  BusyScope busy;
  ThreadRec* t = tid != 0 ? find_registered(tid) : nullptr;
  if (t == nullptr) {
    return init::SCHED_OK;
  }
  if (thread_tid(thread) == 0) {
    reap(t);
    return init::SCHED_OK;
  }
  const ThreadRec* me = caller();
  if (t->node == nullptr && me != nullptr) {
    t->node = me->node;
  }
  __atomic_store_n(&t->killed, true, __ATOMIC_SEQ_CST);
  if (t->state == T_FUTEX_WAIT) {
    t->lock_word = 0;
    t->state = T_READY;
  } else {
    sched_wake_entry(tid);
  }
  return init::SCHED_OK;
}

extern "C" int64_t sched_lock_wait_entry(Capability word_cap, uint64_t seen) {
  ThreadRec* cur = caller();
  if (cur == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  const uint64_t* word = open_lock_word(word_cap);
  if (word == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  if ((seen & init::LOCK_WAITERS) == 0) {
    return init::SCHED_OK;
  }
  const uint64_t addr = capability_get_address(word_cap);
  for (;;) {
    const uint64_t seq = __atomic_load_n(&s_wake_seq, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != seen) {
      return init::SCHED_OK;
    }
    busy_begin();
    if (s_wake_seq != seq) {
      busy_end();
      continue;
    }
    ThreadRec* owner = find_registered(seen & ~init::LOCK_WAITERS);
    if (owner == nullptr) {
      busy_end();
      return init::SCHED_OWNER_DEAD;
    }
    if (waits_on(owner, cur)) {
      busy_end();
      return init::SCHED_DEADLOCK;
    }
    cur->lock_word = addr;
    cur->lock_owner = owner->tid;
    cur->lock_since_us = now_us();
    cur->state = T_LOCK_WAIT;
    busy_end();
    yield_to_sched();
    cur->lock_word = 0;
    cur->lock_owner = 0;
    return init::SCHED_OK;
  }
}

extern "C" int64_t sched_lock_wake_entry(Capability word_cap) {
  if (caller() == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  const uint64_t* word = open_lock_word(word_cap);
  if (word == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  const uint64_t barger =
      __atomic_load_n(word, __ATOMIC_SEQ_CST) & ~init::LOCK_WAITERS;
  BusyScope busy;
  bump_wake_seq_locked();
  const uint64_t addr = capability_get_address(word_cap);
  ThreadRec* next = nullptr;
  for (ThreadRec& w : s_threads) {
    if (w.state == T_LOCK_WAIT && w.lock_word == addr &&
        (next == nullptr || goes_first(&w, next))) {
      next = &w;
    }
  }
  if (next == nullptr) {
    return init::SCHED_OK;
  }
  repoint_waiters(addr, next, barger != 0 ? barger : next->tid);
  next->lock_word = 0;
  next->lock_owner = 0;
  next->state = T_READY;
  return init::SCHED_OK;
}

extern "C" int64_t sched_futex_wait_entry(Capability word_cap,
                                          uint64_t expected,
                                          uint64_t timeout_us) {
  ThreadRec* cur = caller();
  if (cur == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  const uint64_t* word = open_lock_word(word_cap);
  if (word == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  const uint64_t addr = capability_get_address(word_cap);
  for (;;) {
    if (__atomic_load_n(&cur->killed, __ATOMIC_SEQ_CST)) {
      return init::SCHED_KILLED;
    }
    const uint64_t seq = __atomic_load_n(&s_wake_seq, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != expected) {
      return init::SCHED_OK;
    }
    busy_begin();
    if (__atomic_load_n(&cur->killed, __ATOMIC_SEQ_CST)) {
      busy_end();
      return init::SCHED_KILLED;
    }
    if (s_wake_seq != seq) {
      busy_end();
      continue;
    }
    const uint64_t now = now_us();
    cur->timed_out = false;
    cur->wake_at_us = 0;
    if (timeout_us != 0) {
      const uint64_t at = now + timeout_us;
      cur->wake_at_us = at < now ? ~0ULL : at;
    }
    cur->lock_word = addr;
    cur->lock_since_us = now;
    cur->state = T_FUTEX_WAIT;
    busy_end();
    yield_to_sched();
    cur->wake_at_us = 0;
    cur->lock_word = 0;
    if (__atomic_load_n(&cur->killed, __ATOMIC_SEQ_CST)) {
      return init::SCHED_KILLED;
    }
    return cur->timed_out ? init::SCHED_TIMED_OUT : init::SCHED_OK;
  }
}

static int64_t futex_wake_addr_locked(uint64_t addr, uint64_t max_count) {
  bump_wake_seq_locked();
  int64_t woken = 0;
  while (static_cast<uint64_t>(woken) < max_count) {
    ThreadRec* next = nullptr;
    for (ThreadRec& w : s_threads) {
      if (w.state == T_FUTEX_WAIT && w.lock_word == addr &&
          (next == nullptr || goes_first(&w, next))) {
        next = &w;
      }
    }
    if (next == nullptr) {
      break;
    }
    next->lock_word = 0;
    next->wake_at_us = 0;
    next->state = T_READY;
    woken += 1;
  }
  return woken;
}

extern "C" int64_t sched_futex_wake_entry(Capability word_cap,
                                          uint64_t max_count) {
  if (caller() == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  if (open_lock_word(word_cap) == nullptr) {
    return init::SCHED_BAD_REQUEST;
  }
  if (max_count == 0) {
    return 0;
  }
  BusyScope busy;
  return futex_wake_addr_locked(capability_get_address(word_cap), max_count);
}

// --- Device interrupts (DEVICE INTERRUPTS in the header) -----------------------

namespace {

// One per routed PLIC source. The interrupt handler sets `claimed` and
// `pending` and reads `waiter`; the route's `irq_wait` does the opposite.
// Each is one aligned word, so either side can land between any two
// instructions of the other.
struct Route {
  uint32_t source;   // 0: free
  uint32_t pending;  // it fired since the waiter last looked
  uint32_t claimed;  // claimed at the PLIC, not completed yet
  uint32_t pad_;
  uint64_t waiter;   // the tid asleep in `irq_wait`; 0: none
};
constexpr size_t MAX_ROUTES = 4;
Route s_routes[MAX_ROUTES];

Capability s_plic = nullptr;  // the PLIC window (Load|Store); null: unusable
uint64_t s_plic_context = 0;  // this hart's M-mode context
uint32_t s_plic_ndev = platform::DEFAULT_PLIC_NDEV;

// 32-bit PLIC registers, offsets from platform.hpp.
volatile uint32_t* plic_reg(uint64_t offset) {
  return reinterpret_cast<volatile uint32_t*>(
      capability_set_address(s_plic, capability_get_base(s_plic) + offset));
}

volatile uint32_t* plic_enable_word(uint32_t source) {
  return plic_reg(platform::PLIC_ENABLE_BASE +
                  s_plic_context * platform::PLIC_ENABLE_STRIDE +
                  4 * (source / 32));
}

// Read: claims the highest-priority pending source (0: none). Write a
// claimed source back: completes it, and it may interrupt again.
volatile uint32_t* plic_claim() {
  return plic_reg(platform::PLIC_CONTEXT_BASE +
                  s_plic_context * platform::PLIC_CONTEXT_STRIDE +
                  platform::PLIC_CLAIM_OFFSET);
}

// The external interrupt, in the interrupt handler: claims every source the
// PLIC has pending for this hart, marks its route and wakes its waiter. A
// routed source stays claimed until its driver's next `irq_wait`; one nobody
// routed is turned off rather than left to storm.
void claim_and_wake() {
  if (!capability_is_valid(s_plic)) {
    return;
  }
  volatile uint32_t* claim = plic_claim();
  for (uint32_t source = *claim; source != 0; source = *claim) {
    Route* r = nullptr;
    for (Route& x : s_routes) {
      r = x.source == source ? &x : r;
    }
    if (r == nullptr) {
      volatile uint32_t* word = plic_enable_word(source);
      *word = *word & ~(1u << (source % 32));
      *claim = source;
      continue;
    }
    __atomic_store_n(&r->claimed, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&r->pending, 1u, __ATOMIC_SEQ_CST);
    const uint64_t waiter = __atomic_load_n(&r->waiter, __ATOMIC_SEQ_CST);
    if (waiter != 0) {
      sched_wake_entry(waiter);
    }
  }
}

// `sched.irq_wait` for route N (abi.hpp): completes the source's last
// interrupt, then sleeps until the next one, or `timeout_us` (0: none). An
// entry point carries nothing of its own, so the route it is for is which of
// these functions it enters.
template <size_t N>
int64_t sched_irq_wait_entry(uint64_t timeout_us) {
  Route& r = s_routes[N];
  ThreadRec* cur = caller();
  if (cur == nullptr) {
    return init::SCHED_INVALID_THREAD;
  }
  uint64_t nobody = 0;
  if (!__atomic_compare_exchange_n(&r.waiter, &nobody, cur->tid, false,
                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
    return init::SCHED_BUSY;
  }
  if (__atomic_exchange_n(&r.claimed, 0u, __ATOMIC_SEQ_CST) != 0) {
    *plic_claim() = r.source;
  }
  // Named the waiter before looking: an interrupt from here on wakes us, and
  // `block` keeps a wake that lands before it sleeps (BLOCKING).
  int64_t status = init::SCHED_OK;
  while (status == init::SCHED_OK &&
         __atomic_exchange_n(&r.pending, 0u, __ATOMIC_SEQ_CST) == 0) {
    status = sched_block_entry(timeout_us);
  }
  __atomic_store_n(&r.waiter, 0, __ATOMIC_SEQ_CST);
  return status;
}

const void* irq_wait_fn(size_t n) {
  static_assert(MAX_ROUTES == 4);
  switch (n) {
    case 0: return reinterpret_cast<const void*>(&sched_irq_wait_entry<0>);
    case 1: return reinterpret_cast<const void*>(&sched_irq_wait_entry<1>);
    case 2: return reinterpret_cast<const void*>(&sched_irq_wait_entry<2>);
    default: return reinterpret_cast<const void*>(&sched_irq_wait_entry<3>);
  }
}

}  // namespace

// `sched.irq_route` (abi.hpp): routes PLIC source `source` and returns its
// `irq_wait` entry for `init` to hand to the device's driver; null if there
// is no PLIC, the source is out of range or routed already, or no route is
// left. It goes back to `init` through `SchedInterface` and is not
// published: which device reaches which driver is `init`'s decision.
extern "C" Capability sched_irq_route_entry(uint64_t source) {
  if (!capability_is_valid(s_plic) || source == 0 || source > s_plic_ndev) {
    return nullptr;
  }
  size_t n = MAX_ROUTES;
  for (size_t i = MAX_ROUTES; i-- > 0;) {
    if (s_routes[i].source == source) {
      return nullptr;
    }
    n = s_routes[i].source == 0 ? i : n;
  }
  const Capability wait =
      n == MAX_ROUTES ? nullptr
                      : mint_entry(s_gate_invoke, rw_table()[SLOT_SYS_SENTRY],
                                   s_self_comp, irq_wait_fn(n));
  if (!sealing::is_sealed_as(OType::EntryPoint, wait)) {
    return nullptr;
  }
  // The route is in place before the source can fire.
  __atomic_store_n(&s_routes[n].source, static_cast<uint32_t>(source),
                   __ATOMIC_RELEASE);
  *plic_reg(platform::PLIC_PRIORITY + 4 * source) = 1;  // lowest non-zero
  volatile uint32_t* word = plic_enable_word(static_cast<uint32_t>(source));
  *word = *word | (1u << (source % 32));
  return wait;
}

constexpr uint64_t TRAP_FUTEX_TIMEOUT_US = 10'000;

static uint64_t slice_deadline(ThreadRec* cur, uint64_t now) {
  uint64_t until = next_event(now);
  if (cur != nullptr) {
    uint64_t cap = now + SLICE_US;
    if (cur->paying != nullptr && cur->paying->remaining_us > 0) {
      const uint64_t rem =
          now + static_cast<uint64_t>(cur->paying->remaining_us);
      if (rem < cap) {
        cap = rem;
      }
    }
    if (cap < until) {
      until = cap;
    }
  }
  return us_to_deadline(until);
}

extern "C" uint64_t sched_run_entry(Capability arg) {
  (void)arg;
  print(s_gate_invoke, s_uart, "[sched]    Dispatcher running\n");
  using FnRun = decltype(&sys_thread_run);
  for (;;) {
    busy_begin();
    if (!any_on_node()) {
      busy_end();
      break;
    }
    const uint64_t now = now_us();
    ThreadRec* cur = pick(now);
    uint64_t deadline = slice_deadline(cur, now);
    s_running = cur;
    s_slice_start_us = now;
    busy_end();

    irq::Event ev{};
    bool dead = false;
    for (;;) {
      const uint64_t st = syscall::call<FnRun>(
          s_gate_invoke, s_gate_run, cur != nullptr ? cur->thread : nullptr,
          deadline, reinterpret_cast<Capability>(&ev));
      if (st != 0) {
        dead = true;
        break;
      }
      if (ev.cause == irq::IRQ_M_EXT) {
        claim_and_wake();
      }
      if (cur == nullptr || ev.cause == irq::TRAP_EXIT ||
          !s_lock.held_by_this_hart()) {
        break;
      }
      deadline = us_to_deadline(now_us() + SLICE_US);
    }

    busy_begin();
    const uint64_t end = now_us();
    charge_running(end);
    s_running = nullptr;
    if (cur != nullptr && (dead || ev.cause == irq::TRAP_EXIT)) {
      reap(cur);
    } else if (cur != nullptr && ev.cause == irq::TRAP_FUTEX) {
      if (ev.aux2 != 0) {
        futex_wake_addr_locked(ev.aux2, 1);
      }
      if (ev.aux != 0) {
        cur->timed_out = false;
        cur->wake_at_us = end + TRAP_FUTEX_TIMEOUT_US;
        cur->lock_word = ev.aux;
        cur->lock_since_us = end;
        __atomic_store_n(&cur->state, T_FUTEX_WAIT, __ATOMIC_SEQ_CST);
      }
    }
    busy_end();
  }
  print(s_gate_invoke, s_uart,
        "[sched]    No thread left on a node; dispatcher exiting\n");
  return 0;
}

extern "C" int64_t compartment_main(Capability arg) {
  if (__atomic_exchange_n(&s_online, true, __ATOMIC_ACQ_REL)) {
    return -1;
  }
  Capability* rw = rw_table();

  s_self_comp = rw[compartment::SLOT_SELF];
  Capability vm_quota = rw[SLOT_VM_QUOTA];
  s_seal_auth = rw[SLOT_SEAL_AUTH];
  Capability gate_sentry = rw[SLOT_SYS_SENTRY];
  Capability naming_publish = rw[SLOT_NAMING_PUBLISH];
  s_gate_alloc = rw[SLOT_SYS_VM_ALLOC];
  s_gate_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  s_gate_run = rw[SLOT_SYS_THREAD_RUN];
  s_gate_yield = rw[SLOT_SYS_THREAD_YIELD];
  s_gate_thread_tid = rw[SLOT_SYS_THREAD_TID];
  s_gate_thread_kill = rw[SLOT_SYS_THREAD_KILL];
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];

  if (!sealing::is_sealed_as(OType::Compartment, s_self_comp) ||
      !is_global_sealed(OType::QuotaVm, vm_quota, perms::Load) ||
      !authority_ok(s_seal_auth, OType::QuotaSched) ||
      !sealing::is_sealed_as(OType::EntryPoint, naming_publish)) {
    __atomic_store_n(&s_online, false, __ATOMIC_RELEASE);
    return -1;
  }
  auto* iface = open_request<init::SchedInterface>(
      arg, perms::LoadCapability | perms::StoreCapability);
  if (iface == nullptr) {
    __atomic_store_n(&s_online, false, __ATOMIC_RELEASE);
    return -1;
  }
  if (iface->timebase_hz >= 1'000'000) {
    s_ticks_per_us = iface->timebase_hz / 1'000'000;
  }
  iface->root_quota = nullptr;
  iface->run = nullptr;
  iface->irq_route = nullptr;

  // 1. Root node: the whole machine, funded from our own VM quota.
  QuotaSched* root = alloc_node(vm_quota, nullptr, init::SCHED_ROOT_PERIOD_US,
                                init::SCHED_ROOT_PERIOD_US,
                                init::SCHED_PERMANENT);
  if (root == nullptr) {
    return -1;
  }

  // 2. Entry points, published by name; `run` goes back to init only.
  auto entry = [&](const void* fn) {
    return mint_entry(s_gate_invoke, gate_sentry, s_self_comp, fn);
  };
  auto publish = [&](const char* name, const void* fn) {
    publish_name(s_gate_invoke, naming_publish, name, entry(fn));
  };
  publish("sched.quota_derive",
          reinterpret_cast<const void*>(&sched_quota_derive_entry));
  publish("sched.quota_destroy",
          reinterpret_cast<const void*>(&sched_quota_destroy_entry));
  publish("sched.quota_query",
          reinterpret_cast<const void*>(&sched_quota_query_entry));
  publish("sched.thread_register",
          reinterpret_cast<const void*>(&sched_thread_register_entry));
  publish("sched.yield", reinterpret_cast<const void*>(&sched_yield_entry));
  publish("sched.block", reinterpret_cast<const void*>(&sched_block_entry));
  publish("sched.wake", reinterpret_cast<const void*>(&sched_wake_entry));
  publish("sched.thread_kill",
          reinterpret_cast<const void*>(&sched_thread_kill_entry));
  publish("sched.lock_wait",
          reinterpret_cast<const void*>(&sched_lock_wait_entry));
  publish("sched.lock_wake",
          reinterpret_cast<const void*>(&sched_lock_wake_entry));
  publish("sched.futex_wait",
          reinterpret_cast<const void*>(&sched_futex_wait_entry));
  publish("sched.futex_wake",
          reinterpret_cast<const void*>(&sched_futex_wake_entry));

  iface->root_quota = seal_node(root);
  iface->run = entry(reinterpret_cast<const void*>(&sched_run_entry));

  // Device interrupts: this hart's M-mode PLIC context from the device tree.
  const Capability plic = rw[SLOT_PLIC_MMIO];
  const uint64_t hart = this_hart();
  const uint64_t ctx = iface->plic_ndev == 0         ? 2 * hart
                       : hart < platform::MAX_HARTS ? iface->plic_m_context[hart]
                                                    : platform::PLIC_NO_CONTEXT;
  if (capability_is_valid(plic) &&
      capability_has_perms(plic, perms::Load | perms::Store) &&
      ctx != platform::PLIC_NO_CONTEXT &&
      capability_get_length(plic) >= platform::plic_window_for_context(ctx)) {
    s_plic = plic;
    s_plic_context = ctx;
    if (iface->plic_ndev != 0) {
      s_plic_ndev = iface->plic_ndev < platform::PLIC_MAX_SOURCE
                        ? iface->plic_ndev
                        : platform::PLIC_MAX_SOURCE;
    }
    *plic_reg(platform::PLIC_CONTEXT_BASE +
              ctx * platform::PLIC_CONTEXT_STRIDE) = 0;  // threshold
    iface->irq_route =
        entry(reinterpret_cast<const void*>(&sched_irq_route_entry));
  }

  rw[SLOT_NAMING_PUBLISH] = nullptr;
  print(s_gate_invoke, s_uart,
        "[sched]    Scheduler online: root quota minted, sched.* published\n");
  return 0;
}

}  // namespace signetos::user
