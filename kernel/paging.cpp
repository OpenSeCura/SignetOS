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
 * paging.cpp - SignetOS paging (vm.hpp, PAGING)
 *
 * Built only with SIGNETOS_PAGING. Decides which pageable pages are in RAM,
 * and carries a page's bytes and capabilities to swap and back. It reads page
 * entries and changes them only through `give_frame_locked` and
 * `take_frame_locked` (vm_pages.hpp).
 */

#include <signetos/debug/report.hpp>
#include <signetos/frame.hpp>
#include <signetos/lock.hpp>
#include <signetos/quota.hpp>
#include <signetos/revoke.hpp>
#include <signetos/sealing.hpp>
#include <signetos/syscall.hpp>
#include <signetos/vm.hpp>
#include <signetos/vm_pages.hpp>
#if defined(SIGNETOS_SWAP_HASH)
#include <signetos/lib/blake2b.hpp>
#endif

namespace signetos::vm {
namespace {

// Everything here runs under `s_lock`.

constexpr size_t CAPS_PER_PAGE = PAGE_SIZE / sizeof(Capability);
constexpr size_t TAG_BYTES = CAPS_PER_PAGE / 8;
constexpr size_t MAX_PENDING_FAULTS = 64;
constexpr uint8_t MAX_JOB_RETRIES = 3;

struct SlotInfo {
  uint8_t tags[TAG_BYTES];
#if defined(SIGNETOS_SWAP_HASH)
  uint8_t digest[blake2b::DIGEST_BYTES];
#endif
};

enum : uint64_t { JOB_NONE, JOB_IN, JOB_OUT, JOB_CHECK };
struct Job {
  uint64_t op;
  uint64_t slot;
  uint64_t va;
  uint64_t frame;
  uint8_t retries;
  bool reclaimed;
};

struct Paging {
  SlotInfo* slots;
  uint64_t* slot_used;
  uint64_t slot_hint;
  Capability scratch;
  PagerFutex* futex;
  size_t next_frame_to_check;
  bool refill;
  uint64_t pending_va[MAX_PENDING_FAULTS];
  size_t pending_count;
  Job job;
  uint64_t check_next;
#if defined(SIGNETOS_PAGE_TEST)
  uint64_t evict_next;
  uint64_t evict_end;
#endif
  uint64_t reads, writes, checks, digest_errors;
};
Paging s_paging;

// How many slots of swap there are (SWAP). 0 until paging is set up; set
// last, and once.
size_t s_slot_count = 0;
size_t slot_count() { return __atomic_load_n(&s_slot_count, __ATOMIC_ACQUIRE); }

// The boot root, kept by set_retag_root to build capabilities again, a
// seal-only authority (no Unseal!) for re-sealing swapped handles after
// `sealing::drop_user_authorities()`, and where the CT field sits in the upper
// word of a capability's bits.
Capability s_retag_root = nullptr;
Capability s_seal_root = nullptr;
uint64_t s_ct_shift = 0;
constexpr uint64_t CT_MASK = 0x1F;

bool in_pool(uint64_t va) { return va >= DYNAMIC_BASE && va < BITMAP_BASE; }

uint64_t request(uint64_t slot, uint64_t op) {
  return (slot << PAGE_SLOT_SHIFT) | op;
}

uint64_t futex_slot_for(uint64_t va) {
  return (va >> PAGE_SHIFT) % PAGE_FUTEX_SLOTS;
}
uint64_t page_ready_va(uint64_t va) {
  return capability_get_address(&s_paging.futex->page_ready[futex_slot_for(va)]);
}
uint64_t pager_work_va() {
  return capability_get_address(&s_paging.futex->pager_work);
}
void notify_pager_work_locked() {
  __atomic_fetch_add(&s_paging.futex->pager_work, 1ULL, __ATOMIC_RELEASE);
}
uint64_t notify_page_ready_locked(uint64_t va) {
  const uint64_t slot = futex_slot_for(va);
  __atomic_fetch_add(&s_paging.futex->page_ready[slot], 1ULL, __ATOMIC_RELEASE);
  return slot;
}

uint64_t* frame_words(uint64_t pa) {
  return reinterpret_cast<uint64_t*>(phys_view(pa, PAGE_SIZE));
}
Capability* frame_caps(uint64_t pa) {
  return reinterpret_cast<Capability*>(phys_view(pa, PAGE_SIZE));
}

bool has_tag(const SlotInfo& info, size_t i) {
  return ((info.tags[i / 8] >> (i % 8)) & 1) != 0;
}
bool has_tags(const SlotInfo& info) {
  for (const uint8_t b : info.tags) {
    if (b != 0) {
      return true;
    }
  }
  return false;
}

// FRAMES: the three marks, in free frames. Policy, and a guess.
size_t reserve_frames() { return frame::pool_pages() / 64; }
size_t low_frames() { return 2 * reserve_frames(); }
size_t high_frames() { return 3 * reserve_frames(); }

// Whether a pageable page may take a frame now.
bool frame_to_spare() { return frame::free_pages() > reserve_frames(); }

// SWAP: which slots hold a page.
bool slot_in_use(uint64_t slot) {
  return ((s_paging.slot_used[slot / 64] >> (slot % 64)) & 1) != 0;
}
void set_slot_in_use(uint64_t slot, bool on) {
  const uint64_t bit = 1ULL << (slot % 64);
  uint64_t& word = s_paging.slot_used[slot / 64];
  word = on ? (word | bit) : (word & ~bit);
}

uint64_t take_slot_locked() {
  const uint64_t count = slot_count();
  const size_t words = (count + 63) / 64;
  const size_t start = (s_paging.slot_hint % count) / 64;
  for (size_t step = 0; step < words; ++step) {
    const size_t w = (start + step) % words;
    const uint64_t free_bits = ~s_paging.slot_used[w];
    if (free_bits == 0) {
      continue;
    }
    const uint64_t slot = (static_cast<uint64_t>(w) * 64) +
                          static_cast<uint64_t>(__builtin_ctzll(free_bits));
    if (slot < count) {
      set_slot_in_use(slot, true);
      s_paging.slot_hint = (slot + 1 < count) ? slot + 1 : 0;
      return slot;
    }
  }
  debug::panic("paging: more pageable pages than slots of swap");
}

void free_slot_locked(uint64_t slot) {
  if (slot >= slot_count() || !slot_in_use(slot)) {
    debug::panic("paging: a slot freed that holds no page");
  }
  set_slot_in_use(slot, false);
}

#if defined(SIGNETOS_SWAP_HASH)
void digest_save(SlotInfo& info, const uint64_t* w) {
  blake2b::hash256(w, PAGE_SIZE, info.digest);
}

bool digest_matches(const SlotInfo& info, const uint64_t* w) {
  uint8_t now[blake2b::DIGEST_BYTES];
  blake2b::hash256(w, PAGE_SIZE, now);
  uint8_t differ = 0;
  for (size_t i = 0; i < blake2b::DIGEST_BYTES; ++i) {
    differ = static_cast<uint8_t>(differ | (now[i] ^ info.digest[i]));
  }
  return differ == 0;
}
#else
inline void digest_save(SlotInfo&, const uint64_t*) {}
inline bool digest_matches(const SlotInfo&, const uint64_t*) { return true; }
#endif

void copy_out_frame(uint64_t pa, Capability buf) {
  const uint64_t* w = frame_words(pa);
  auto* to = reinterpret_cast<volatile uint64_t*>(buf);
  for (size_t i = 0; i < PAGE_SIZE / sizeof(uint64_t); ++i) {
    to[i] = w[i];
  }
}

void rebuild_locked(volatile uint64_t* w, volatile Capability* c) {
  const uint64_t lo = w[0];
  const uint64_t hi = w[1];
  const Capability bits = *c;
  if (revoke::is_revoked(bits) ||
      (capability_get_perms(bits) & perms::Global) == 0) {
    return;
  }
  const uint64_t ct = (hi >> s_ct_shift) & CT_MASK;
  if (ct == static_cast<uint64_t>(OType::Sentry)) {
    alignas(16) const Capability gate =
        syscall::gate(syscall::Id::compartment_invoke);
    const auto* gw = reinterpret_cast<const uint64_t*>(&gate);
    if (lo == gw[0] && hi == gw[1]) {
      *c = gate;
      return;
    }
  }
  w[1] = hi & ~(CT_MASK << s_ct_shift);
  const Capability open = *c;
  Capability built = __builtin_cheri_cap_build(s_retag_root, (__uintcap_t)open);
  if (ct == static_cast<uint64_t>(OType::Sentry)) {
    built = sealing::seal_entry(built);
  } else if (ct != 0) {
    Capability auth = nullptr;
    if (ct >= kOTypeMin && ct <= kOTypeMax && capability_is_valid(s_seal_root)) {
      auth = capability_set_bounds(capability_set_address(s_seal_root, ct), 1);
    }
    built = sealing::seal_with(auth, built);
  }
  *c = built;
  if (!capability_is_valid(*c) || w[0] != lo || w[1] != hi) {
    w[0] = lo;
    w[1] = hi;
  }
}

bool bring_in_locked(uint64_t va, uint64_t pa, Capability src) {
  const uint64_t e = entry_locked(va);
  const bool swapped = pte_kind(e) == pte::KindSwapped;
  uint64_t* w = frame_words(pa);
  if (!swapped) {
    for (size_t i = 0; i < PAGE_SIZE / sizeof(uint64_t); ++i) {
      w[i] = 0;
    }
  } else {
    const auto* from = reinterpret_cast<const volatile uint64_t*>(src);
    for (size_t i = 0; i < PAGE_SIZE / sizeof(uint64_t); ++i) {
      w[i] = from[i];
    }
    const SlotInfo& info = s_paging.slots[pte_slot(e)];
    if (!digest_matches(info, w)) {
      s_paging.digest_errors += 1;
      return false;
    }
    volatile uint64_t* vw = w;
    volatile Capability* c = frame_caps(pa);
    for (size_t i = 0; i < CAPS_PER_PAGE; ++i) {
      if (has_tag(info, i)) {
        rebuild_locked(&vw[2 * i], &c[i]);
      }
    }
    s_paging.reads += 1;
  }
  give_frame_locked(va, pa);
  __asm__ volatile("fence.i" ::: "memory");
  if (swapped) {
    free_slot_locked(pte_slot(e));
  }
  return true;
}

uint64_t pick_victim_locked() {
  const size_t total = frame::pool_pages();
  for (size_t checked = 0; checked < 2 * total; ++checked) {
    const size_t idx = s_paging.next_frame_to_check;
    s_paging.next_frame_to_check = (idx + 1 == total) ? 0 : idx + 1;
    const uint64_t va = frame::owner_at(idx);
    if (va == 0) {
      continue;
    }
    const uint64_t e = entry_locked(va);
    if (!pte_resident(e)) {
      continue;
    }
    if ((e & pte::Quarantined) != 0) {
      return va;
    }
    if (test_and_clear_accessed_locked(va)) {
      continue;
    }
    return va;
  }
  return 0;
}

void send_out_locked(uint64_t va, Capability buf) {
  check_page_locked(va);
  const uint64_t slot = take_slot_locked();
  const uint64_t pa = take_frame_locked(va, slot);
  copy_out_frame(pa, buf);
  const uint64_t* w = frame_words(pa);
  const Capability* c = frame_caps(pa);
  SlotInfo& info = s_paging.slots[slot];
  for (size_t b = 0; b < TAG_BYTES; ++b) {
    uint8_t bits = 0;
    for (size_t k = 0; k < 8; ++k) {
      if (capability_is_valid(c[(b * 8) + k])) {
        bits = static_cast<uint8_t>(bits | (1u << k));
      }
    }
    info.tags[b] = bits;
  }
  digest_save(info, w);
  s_paging.job = Job{JOB_OUT, slot, va, pa, 0, false};
}

// Frees a frame by sending out the page the clock picks. False if no page
// may go.
bool free_a_frame_locked(Capability buf) {
  const uint64_t va = pick_victim_locked();
  if (va == 0) {
    return false;
  }
  send_out_locked(va, buf);
  return true;
}

// Whether page `va` is in use with no frame: what a thread waits for
// (FAULTS).
bool waits_for_frame_locked(uint64_t va) {
  const uint64_t kind = pte_kind(entry_locked(va));
  return kind == pte::KindFresh || kind == pte::KindSwapped;
}

// The first slot from `from` on that holds a page with capabilities in it,
// or the slot count if there is none (REVOCATION).
uint64_t next_check_locked(uint64_t from) {
  for (uint64_t slot = from; slot < slot_count(); ++slot) {
    if (slot_in_use(slot) && has_tags(s_paging.slots[slot])) {
      return slot;
    }
  }
  return slot_count();
}

void enqueue_fault_locked(uint64_t va) {
  for (size_t i = 0; i < s_paging.pending_count; ++i) {
    if (s_paging.pending_va[i] == va) {
      return;
    }
  }
  if (s_paging.pending_count < MAX_PENDING_FAULTS) {
    s_paging.pending_va[s_paging.pending_count++] = va;
  }
}

void pop_fault_locked(size_t idx) {
  for (size_t i = idx + 1; i < s_paging.pending_count; ++i) {
    s_paging.pending_va[i - 1] = s_paging.pending_va[i];
  }
  s_paging.pending_count -= 1;
}

void remove_fault_va_locked(uint64_t va) {
  for (size_t i = 0; i < s_paging.pending_count; ++i) {
    if (s_paging.pending_va[i] == va) {
      pop_fault_locked(i);
      return;
    }
  }
}

uint64_t next_job_locked(Capability buf) {
  Job& j = s_paging.job;
  if (j.op != JOB_NONE) {
    if (j.op == JOB_OUT) {
      copy_out_frame(j.frame, buf);
    }
    return request(j.slot, j.op == JOB_OUT ? PAGE_WRITE : PAGE_READ);
  }

  // Drop already-resident or reclaimed entries and wake their futex slot.
  while (s_paging.pending_count != 0 &&
         !waits_for_frame_locked(s_paging.pending_va[0])) {
    const uint64_t va = s_paging.pending_va[0];
    pop_fault_locked(0);
    return request(notify_page_ready_locked(va), PAGE_READY);
  }

  if (s_paging.pending_count != 0) {
    if (!frame_to_spare()) {
      if (free_a_frame_locked(buf)) {
        return request(j.slot, PAGE_WRITE);
      }
    }
    if (frame_to_spare()) {
      const uint64_t pa = frame::alloc(1);
      if (pa != 0) {
        const uint64_t va = s_paging.pending_va[0];
        const uint64_t e = entry_locked(va);
        if (pte_kind(e) == pte::KindSwapped) {
          j = Job{JOB_IN, pte_slot(e), va, pa, 0, false};
          return request(j.slot, PAGE_READ);
        }
        bring_in_locked(va, pa, nullptr);
        pop_fault_locked(0);
        return request(notify_page_ready_locked(va), PAGE_READY);
      }
    }
  }

  // FRAMES: once fewer than `low` frames are free, pages go out until `high`
  // are.
  const size_t free_frames = frame::free_pages();
  s_paging.refill = free_frames < low_frames() ||
                    (s_paging.refill && free_frames < high_frames());
  if (s_paging.refill && free_a_frame_locked(buf)) {
    return request(j.slot, PAGE_WRITE);
  }

#if defined(SIGNETOS_PAGE_TEST)
  // What a test asked to send out.
  while (s_paging.evict_next < s_paging.evict_end) {
    const uint64_t va = s_paging.evict_next;
    s_paging.evict_next += PAGE_SIZE;
    if (is_pageable_va(va) && pte_resident(entry_locked(va))) {
      send_out_locked(va, buf);
      return request(j.slot, PAGE_WRITE);
    }
  }
#endif

  // The checks a sweep waits for (REVOCATION).
  if (s_paging.check_next < slot_count()) {
    const uint64_t slot = next_check_locked(s_paging.check_next);
    s_paging.check_next = slot < slot_count() ? slot + 1 : slot_count();
    if (slot < slot_count()) {
      j = Job{JOB_CHECK, slot, 0, 0, 0, false};
      return request(slot, PAGE_READ);
    }
  }
  return PAGE_NONE;
}

uint64_t finish_job_locked(Capability buf, bool ok) {
  const Job j = s_paging.job;
  if (j.op == JOB_OUT) {
    if (!ok && !j.reclaimed) {
      if (j.retries < MAX_JOB_RETRIES) {
        s_paging.job.retries += 1;
        return PAGE_FUTEX_SLOTS;
      }
      give_frame_locked(j.va, j.frame);
      free_slot_locked(j.slot);
    } else {
      frame::free(j.frame, 1);
      if (j.reclaimed) {
        free_slot_locked(j.slot);
      } else {
        s_paging.writes += 1;
      }
    }
    s_paging.job = Job{};
    return PAGE_FUTEX_SLOTS;
  }

  if (j.op == JOB_IN) {
    const uint64_t e = entry_locked(j.va);
    if (pte_kind(e) != pte::KindSwapped || pte_slot(e) != j.slot) {
      frame::free(j.frame, 1);
      remove_fault_va_locked(j.va);
      s_paging.job = Job{};
      return notify_page_ready_locked(j.va);
    }
    if (!ok || !bring_in_locked(j.va, j.frame, buf)) {
      if (j.retries < MAX_JOB_RETRIES) {
        s_paging.job.retries += 1;
        return PAGE_FUTEX_SLOTS;
      }
      frame::free(j.frame, 1);
      remove_fault_va_locked(j.va);
      s_paging.job = Job{};
      return notify_page_ready_locked(j.va);
    }
    remove_fault_va_locked(j.va);
    s_paging.job = Job{};
    return notify_page_ready_locked(j.va);
  }

  if (j.op == JOB_CHECK && slot_in_use(j.slot)) {
    SlotInfo& info = s_paging.slots[j.slot];
    bool verified = false;
    uint64_t* w = reinterpret_cast<uint64_t*>(s_paging.scratch);
    if (ok) {
      const auto* from = reinterpret_cast<const volatile uint64_t*>(buf);
      for (size_t i = 0; i < PAGE_SIZE / sizeof(uint64_t); ++i) {
        w[i] = from[i];
      }
      verified = digest_matches(info, w);
      if (!verified) {
        s_paging.digest_errors += 1;
      }
    }
    if (!verified) {
      if (j.retries < MAX_JOB_RETRIES) {
        s_paging.job.retries += 1;
        return PAGE_FUTEX_SLOTS;
      }
      for (uint8_t& b : info.tags) {
        b = 0;
      }
    } else {
      const auto* c = reinterpret_cast<const Capability*>(w);
      for (size_t i = 0; i < CAPS_PER_PAGE; ++i) {
        if (has_tag(info, i) && revoke::is_revoked(c[i])) {
          info.tags[i / 8] =
              static_cast<uint8_t>(info.tags[i / 8] & ~(1u << (i % 8)));
        }
      }
      s_paging.checks += 1;
    }
  }
  s_paging.job = Job{};
  return PAGE_FUTEX_SLOTS;
}

bool is_pager_buffer_locked(Capability c) {
  if (!capability_is_valid(c) || sealing::is_sealed(c)) {
    return false;
  }
  const uint64_t base = capability_get_base(c);
  const uint64_t len = capability_get_length(c);
  const uint64_t addr = capability_get_address(c);
  return capability_has_perms(c, perms::Load | perms::Store) &&
         (addr % PAGE_SIZE) == 0 && addr >= base && (addr - base) <= len &&
         (len - (addr - base)) >= PAGE_SIZE && in_pool(addr) &&
         !is_pageable_va(addr) && pte_resident(entry_locked(addr));
}

}  // namespace

Status setup_paging(Capability mem_quota, size_t slots, Capability* out_futex) {
  if (!is_initialized() || !capability_is_valid(s_retag_root)) {
    return Status::NotInitialized;
  }
  if (slots == 0 || slots > (1ULL << pte::SlotBits)) {
    return Status::InvalidSize;
  }
  const size_t bit_bytes = ((slots + 63) / 64) * sizeof(uint64_t);
  const size_t bytes = (2 * PAGE_SIZE) + bit_bytes + (slots * sizeof(SlotInfo));
  const size_t pages = round_up_pages((bytes + PAGE_SIZE - 1) / PAGE_SIZE);
  if (pages == 0) {
    return Status::InvalidSize;
  }
  const uint64_t billed = pages * PAGE_SIZE;
  const Status charged = quota::charge(mem_quota, billed);
  if (charged != Status::Ok) {
    return charged;
  }
  const Capability mem = alloc_pages(pages);
  if (!capability_is_valid(mem)) {
    quota::refund(mem_quota, billed);
    return Status::NoMemory;
  }
  {
    Locked hold(s_lock);
    if (!paging_on()) {
      auto* p = reinterpret_cast<uint8_t*>(mem);
      s_paging.scratch = capability_set_bounds(mem, PAGE_SIZE);
      const Capability futex_cap = capability_set_bounds(
          capability_set_address(mem, capability_get_address(mem) + PAGE_SIZE),
          PAGE_SIZE);
      s_paging.futex = reinterpret_cast<PagerFutex*>(futex_cap);
      s_paging.slot_used = reinterpret_cast<uint64_t*>(p + (2 * PAGE_SIZE));
      s_paging.slots =
          reinterpret_cast<SlotInfo*>(p + (2 * PAGE_SIZE) + bit_bytes);
      s_paging.check_next = slots;
      __atomic_store_n(&s_slot_count, slots, __ATOMIC_RELEASE);
      if (out_futex != nullptr) {
        *out_futex = capability_and_perms(futex_cap, perms::Load);
      }
      return Status::Ok;
    }
  }
  quota::owe(mem_quota, free_pages(mem));
  return Status::Busy;
}

bool paging_on() { return slot_count() != 0; }

size_t swap_slots() { return slot_count(); }
size_t reserve_frames_count() { return paging_on() ? reserve_frames() : 0; }

void slot_reclaimed_locked(uint64_t slot) {
  if (s_paging.job.op == JOB_OUT && s_paging.job.slot == slot) {
    s_paging.job.reclaimed = true;
    return;
  }
  free_slot_locked(slot);
}

Fault fault(uint64_t addr, bool can_wait, uint64_t* out_wait_addr,
            uint64_t* out_wake_addr) {
  const uint64_t va = addr & ~(PAGE_SIZE - 1);
  if (!paging_on() || !is_pageable_va(va)) {
    return Fault::No;
  }
  Locked hold(s_lock);
  if (mark_accessed_locked(va)) {
    return Fault::Retry;
  }
  if (!waits_for_frame_locked(va)) {
    return Fault::No;
  }
  if (pte_kind(entry_locked(va)) == pte::KindFresh && frame_to_spare()) {
    const uint64_t pa = frame::alloc(1);
    if (pa != 0) {
      bring_in_locked(va, pa, nullptr);
      return Fault::Retry;
    }
  }
  if (!can_wait) {
    return Fault::No;
  }
  enqueue_fault_locked(va);
  notify_pager_work_locked();
  *out_wait_addr = page_ready_va(va);
  *out_wake_addr = pager_work_va();
  return Fault::Wait;
}

uint64_t page_next(Capability buf) {
  Locked hold(s_lock);
  if (!paging_on() || !is_pager_buffer_locked(buf)) {
    return PAGE_NONE;
  }
  return next_job_locked(buf);
}

uint64_t page_done(Capability buf, bool ok) {
  Locked hold(s_lock);
  if (paging_on() && is_pager_buffer_locked(buf)) {
    return finish_job_locked(buf, ok);
  }
  return PAGE_FUTEX_SLOTS;
}

bool start_checks() {
  if (!paging_on()) {
    return false;
  }
  Locked hold(s_lock);
  s_paging.check_next = next_check_locked(0);
  if (s_paging.check_next < slot_count()) {
    notify_pager_work_locked();
    return true;
  }
  return false;
}

bool checks_pending() {
  Locked hold(s_lock);
  return paging_on() &&
         (s_paging.check_next < slot_count() || s_paging.job.op == JOB_CHECK);
}

bool set_retag_root(Capability root) {
  s_retag_root = nullptr;
  s_seal_root = nullptr;
  if (!capability_is_valid(root) ||
      !capability_is_valid(sealing::g_type_root)) {
    return false;
  }
  // Where CT sits in the upper word of a capability's bits: sealing with the
  // type whose bits are all ones changes exactly those bits, all zero while
  // unsealed. Anything else that does not come back exactly is caught as
  // each capability is built (rebuild_locked).
  alignas(16) static Capability probe;
  volatile Capability* slot = &probe;
  const auto* w = reinterpret_cast<const volatile uint64_t*>(slot);
  const Capability data = capability_and_perms(
      capability_set_bounds(capability_set_address(root, DYNAMIC_BASE), 0x40),
      perms::DataRw);
  *slot = data;
  const uint64_t plain = w[1];
  *slot = sealing::seal_with(
      sealing::authority_for(static_cast<OType>(kOTypeMax)), data);
  const uint64_t diff = plain ^ w[1];
  *slot = nullptr;
  if (diff == 0 || (plain & diff) != 0 ||
      diff != (CT_MASK << __builtin_ctzll(diff))) {
    return false;
  }
  s_ct_shift = static_cast<uint64_t>(__builtin_ctzll(diff));
  s_seal_root = capability_and_perms(sealing::g_type_root, perms::Seal);
  s_retag_root = capability_and_perms(
      root, ~(perms::Seal | perms::Unseal | perms::AccessSystemRegs));
  return capability_is_valid(s_seal_root) && capability_is_valid(s_retag_root);
}

#if defined(SIGNETOS_PAGE_TEST)
uint64_t page_test(uint64_t op, Capability cap) {
  if (!paging_on()) {
    return ~0ULL;
  }
  Locked hold(s_lock);
  switch (op) {
    case PAGE_TEST_SLOTS:
      return slot_count();
    case PAGE_TEST_FREE_FRAMES:
      return frame::free_pages();
    case PAGE_TEST_RESERVE:
      return reserve_frames();
    case PAGE_TEST_READS:
      return s_paging.reads;
    case PAGE_TEST_WRITES:
      return s_paging.writes;
    case PAGE_TEST_CHECKS:
      return s_paging.checks;
    case PAGE_TEST_DIGEST_ERRORS:
      return s_paging.digest_errors;
    case PAGE_TEST_EVICTING:
      return ((s_paging.evict_end - s_paging.evict_next) / PAGE_SIZE) +
             (s_paging.job.op == JOB_OUT ? 1 : 0);
    case PAGE_TEST_EVICT: {
      // The pages `cap` covers, wherever its address is.
      if (!capability_is_valid(cap) || __builtin_cheri_type_get(cap) != 0) {
        return ~0ULL;
      }
      const uint64_t base = capability_get_base(cap);
      const uint64_t top = base + capability_get_length(cap);
      if (base >= top || !in_pool(base) || !in_pool(top - 1)) {
        return ~0ULL;
      }
      s_paging.evict_next = base & ~(PAGE_SIZE - 1);
      s_paging.evict_end = (top + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
      return (s_paging.evict_end - s_paging.evict_next) / PAGE_SIZE;
    }
    default:
      return ~0ULL;
  }
}
#else
uint64_t page_test(uint64_t, Capability) { return ~0ULL; }  // not built in
#endif

}  // namespace signetos::vm
