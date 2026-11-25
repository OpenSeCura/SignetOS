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
// compartment.hpp - SignetOS protection domains
//
// A compartment is a container of capabilities, not an execution context
// (threads are separate and move between compartments): one allocation,
// billed to its creator's quota, holding `struct Compartment` and then the
// capability table that is the domain's root of authority. Its handle is
// sealed under OTYPE_COMPARTMENT, which only the kernel can produce.
//
// WHO HOLDS WHICH HANDLE: a handle with Permit_Store can change what is in
//   the compartment; one without can only destroy it. The compartment's own
//   (slot 0) and the one `create` returns have it; the one
//   `create_from_image` returns does not.
// LOADING ITSELF: a compartment made from an image starts with one entry
//   point, the loader (loader.hpp), which its creator calls once to load the
//   image and get its entry point. Slots 1 to 6 hold what the kernel gives
//   the loader; it empties them on every call, so the image must not use
//   them.
// DESTROY WHILE THREADS ARE INSIDE: destroy does not wait for them. Freed
//   pages are quarantined, not unmapped (vm.hpp), so they run on until the
//   revocation sweep, and then unwind with Status::CompartmentDestroyed at
//   their next return into the compartment (unwind.hpp).
// WHO OWNS WHICH MEMORY: each compartment records its allocations in its own
//   chain of range pages, and being in the chain is the proof of ownership.
//   A range page holds records for one quota only, the one that paid for it.
//

#include <stdint.h>
#include <stddef.h>
#include <signetos/lock.hpp>
#include <signetos/sentry.hpp>
#include <signetos/types.hpp>
#include <signetos/vm.hpp>

namespace signetos::sentry {
struct Entry;  // sentry.hpp
}

namespace signetos::compartment {

// Pages in a compartment: one, or as many as its seed array needs slots for
// (pad the array with nulls to buy room). The cost is derived from the pages.
constexpr size_t   COMPARTMENT_PAGES     = 1;
constexpr size_t   MAX_COMPARTMENT_PAGES = 16;  // 64 KiB: 4080 slots
constexpr uint64_t COMPARTMENT_COST      = COMPARTMENT_PAGES * vm::PAGE_SIZE;

// Where the table starts; more than the struct needs, so it can grow.
constexpr size_t TABLE_OFFSET = 256;

// Bytes per capability, and the alignment one must be stored at.
constexpr size_t CAP_BYTES = 16;

// Slots in a table of `pages` pages.
constexpr size_t slots_in_pages(size_t pages) {
    return (pages * vm::PAGE_SIZE - TABLE_OFFSET) / CAP_BYTES;
}

// Pages a table of `slots` slots needs (at least one).
constexpr size_t pages_for_slots(size_t slots) {
    const size_t pages =
        (TABLE_OFFSET + slots * CAP_BYTES + vm::PAGE_SIZE - 1) / vm::PAGE_SIZE;
    return pages < COMPARTMENT_PAGES ? COMPARTMENT_PAGES : pages;
}

// Slots in the smallest and the largest table.
constexpr size_t CAP_SLOTS     = slots_in_pages(COMPARTMENT_PAGES);
constexpr size_t MAX_CAP_SLOTS = slots_in_pages(MAX_COMPARTMENT_PAGES);

// The creator's `initial_capabilities` are copied in from RW_SLOT_SEED_BASE,
// in order and uninterpreted (user/manifest.hpp says what each is).
constexpr size_t SLOT_SELF                 = 0;  // this compartment's sealed handle
constexpr size_t SLOT_LOADER_INVOKE        = 1;  // the switcher
constexpr size_t SLOT_LOADER_VM_ALLOCATE   = 2;  // the kernel entries the
constexpr size_t SLOT_LOADER_SENTRY        = 3;  //   loader calls
constexpr size_t SLOT_LOADER_FAULT_INSTALL = 4;
constexpr size_t SLOT_LOADER_IMAGE         = 5;  // the image, read-only
constexpr size_t SLOT_LOADER_QUOTA         = 6;  // pays for the image's memory
constexpr size_t RW_SLOT_SEED_BASE         = 7;  // first seed slot in the table

// Cleared by destroy. This is what refuses a stale handle, whose page stays
// mapped until the revocation sweep.
constexpr uint32_t FLAG_LIVE = (1u << 0);

// Fixed at creation: what the compartment allocates may go to swap (vm.hpp,
// PAGING).
constexpr uint32_t FLAG_PAGEABLE = (1u << 1);

using Status = signetos::Status;
using signetos::status_name;

// The header of a compartment's allocation. `self_page` is first so that the
// handle, bounded to this struct, leads the kernel to the whole allocation.
struct Compartment {
    Capability self_page;      // the whole allocation, writable (kernel only)
    Capability quota;          // the quota that paid for it, for the refund
    Capability ranges;         // chain of range pages; null until first used
    Capability entries;        // chain of entry pages; null until first used
    Capability fault_handler;  // fault.hpp; null if none
    uint64_t   uid;            // never reused; 0 is never issued
    uint64_t   table_slots;    // slots in the table behind this header
    uint32_t   flags;
    SpinLock   lock;           // protects the chains and `fault_handler`
};

static_assert(sizeof(Compartment) <= TABLE_OFFSET,
              "the struct must fit in the header, ahead of the table");
static_assert(TABLE_OFFSET + CAP_SLOTS * CAP_BYTES == COMPARTMENT_COST,
              "the header plus the table must exactly fill the allocation");
static_assert(pages_for_slots(CAP_SLOTS) == COMPARTMENT_PAGES &&
                  pages_for_slots(CAP_SLOTS + 1) == COMPARTMENT_PAGES + 1,
              "pages_for_slots must round up exactly at the page boundary");

struct alignas(16) Range {
    Capability cap;  // the allocation; null if the record is free
};

// What a range page and an entry page (sentry.hpp, EntryRecord) start with.
struct PageHeader {
    Capability next;    // next page in the chain, null at the end
    Capability funder;  // the quota that paid for this page
};

// TODO: a chain only grows; an emptied page is reused, and freed at destroy.
constexpr size_t RANGES_PER_PAGE =
    (vm::PAGE_SIZE - sizeof(PageHeader)) / sizeof(Range);
constexpr size_t ENTRIES_PER_PAGE =
    (vm::PAGE_SIZE - sizeof(PageHeader)) / sizeof(sentry::EntryRecord);

static_assert(sizeof(Range) == 16, "a range record must be exactly 16 bytes");
static_assert(sizeof(PageHeader) + RANGES_PER_PAGE * sizeof(Range) ==
                  vm::PAGE_SIZE,
              "the header plus the records must exactly fill a page");

// Needs the sealing authority and vm up already.
void init();

// Makes a compartment paid for by `mem_quota` (needs Permit_Load) and returns
// its full handle. `initial_capabilities` (or null) seeds the table; its
// bounds are its length. `flags` is 0 or COMPARTMENT_PAGEABLE (syscall.hpp).
Capability create(Capability mem_quota, Capability initial_capabilities,
                  uint32_t flags, Status* out_status = nullptr);

// As create(), for a compartment that loads `image` itself (LOADING ITSELF):
// gives the loader's entry point and returns a handle that can only destroy.
Capability create_from_image(Capability mem_quota,
                             Capability initial_capabilities, Capability image,
                             uint32_t flags, Capability* out_loader,
                             Status* out_status = nullptr);

// The capability table, or null. Kernel use only: it accepts a destroy-only
// handle, so it must never be passed a caller's.
Capability table_writable(Capability handle);

// Records `code` as an entry point of `comp` (needs Permit_Store) and returns
// a capability to its sentry::EntryRecord, for sentry::create to seal.
// `require_owned`: `code` must lie inside one of `comp`'s allocations. Only
// the kernel, for its own text and the loader, passes false.
Capability add_entry(Capability comp, Capability code, bool require_owned,
                     uint64_t min_stack, Status* out_status = nullptr);

// The live compartment behind `handle`, or null. How kernel code outside this
// file reads one, so that the liveness check is never skipped.
const Compartment* open(Capability handle);

// Makes `code`, which must lie inside one of `comp`'s allocations, `comp`'s
// fault handler (fault.hpp), replacing any other. Needs Permit_Store.
Status install_fault_handler(Capability comp, Capability code);

// What the trap dispatcher enters `comp`'s fault handler with. False if
// `comp` is not live or has none.
bool fault_entry(Capability comp, sentry::Entry* out);

// Entry pages in `comp`'s chain. 0 for a bad handle.
size_t entry_pages(Capability comp);

// Allocates `size` bytes, rounded up to pages (vm::round_up_pages), zeroed,
// charged to `mem_quota` and recorded in `comp`'s chain. Needs Permit_Store.
// With FLAG_DMA (syscall.hpp) it is one physically contiguous run with its
// physical base in its first 8 bytes; with FLAG_REVOCABLE it has a
// revocation bitmap (vm.hpp, REVOCATION BITMAP).
Capability allocate(Capability comp, Capability mem_quota, size_t size,
                    uint32_t flags, Status* out_status = nullptr);

// Frees the allocation that starts at `mem_capability`'s base, always whole,
// and refunds `mem_quota`, which must be the quota that paid for it. Needs
// Permit_Store.
Status deallocate(Capability comp, Capability mem_quota,
                  Capability mem_capability);

// Copies `len` bytes (whole pages) at `src_memory`'s address into a new
// allocation of `comp`'s, paid for by `mem_quota`. Not yet copy-on-write.
Capability cow(Capability comp, Capability mem_quota, Capability src_memory,
               size_t len, Status* out_status = nullptr);

// Frees everything the compartment has and then the compartment, refunding
// each quota what it paid for. Any handle will do. Does not wait for threads
// inside (DESTROY WHILE THREADS ARE INSIDE) and cannot fail partway.
Status destroy(Capability handle);

// A copy of the struct, for the kernel. False if the handle is not genuine.
bool query(Capability handle, Compartment* out_copy);

// The record of the allocation based at `va`, and the quota that paid for it.
bool query_range(Capability comp, uint64_t va, Range* out_copy,
                 Capability* out_funder = nullptr);

// True if `[base, base + len)` lies inside one of `comp`'s allocations and
// excludes its first byte: what revoke::revoke may queue (revoke.hpp, WHO MAY
// REVOKE). Needs Permit_Store.
bool owns_inside(Capability comp, uint64_t base, uint64_t len,
                 Status* out_status = nullptr);

// Diagnostics for tests.
size_t live_count();
size_t range_count(Capability comp);       // records in use
size_t range_pages(Capability comp);       // pages in the chain

} // namespace signetos::compartment
