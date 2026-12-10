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
 * init.cpp - SignetOS Initial User-Space Compartment (`init`)
 *
 * Compiled as a standalone user compartment (`boot/init.bin`) and loaded by
 * `signetos::init::launch()` in `kernel/init.cpp`.
 *
 * `init` is the launcher of the system's services, the way the shell's `run`
 * is the launcher of programs (shell.cpp, "Programs"): every service image
 * carries a manifest (user/manifest.hpp) saying what it needs, and `init`
 * meets each entry from what it holds -- the kernel entries and interrupt
 * authorities the kernel seeded it with, the device windows it carved out of
 * the device tree, the quotas it derives from the roots, the entry points
 * services hand back to it -- or, for an entry it cannot meet, leaves the slot
 * null, and does not start the image at all if the entry was REQUIRED. No
 * service's seed list is written here: the image says, `init` grants
 * (`Launcher::grant` below). What is written here is the order the services
 * come up in, since each one's entry points are what the next one asks for,
 * and the handshakes where two of them have to meet.
 *
 * Bootstrap sequence:
 *   0. Receives a read-only `BootManifest*` in `arg` (`ca0`) carrying a copy
 *      of the device tree, one capability over the whole device MMIO range,
 *      and read-only capabilities to the boot-set images packaged in the
 *      kernel: `uart`, `dma`, `blk` and `fs` -- what it takes to reach the
 *      disk, and nothing more. Reads the board out of the device tree (`hw.hpp`) and
 *      carves one MMIO window per device.
 *   1. Starts `uart`: the console, and the one-shot handshake that mints
 *      `uart.read`.
 *   2. `dma`: its manifest asks for the virtio window and a DMA arena, which
 *      `init` allocates with FLAG_DMA. Run once: it sets up the device on a
 *      fixed descriptor table and returns views for `blk` that cannot reach
 *      a physical address.
 *   3. `blk`: gets those views in its handshake, and keeps any swap region
 *      at the end of the disk to itself (blk.cpp, SWAP). Only `blk` gets the
 *      pager's system calls.
 *   4. `fs`: asks for `blk.read`/`blk.write`; its VM quota is sized to the
 *      disk; its handshake returns handles on `/` and on the root quota, and
 *      its entry points. From here on every image is a file read off the disk.
 *   5. `naming`: `init` publishes `uart` and `fs.*` on their behalf.
 *   6. `sealer`: the one holder of the `TypeKey` and `SealedObject`
 *      authorities, which publishes `seal.*` (user/vseal.hpp).
 *   7. `sched`: the scheduler, and the interrupt handler's thread, created
 *      on its interrupt entry and installed with the kernel.
 *   8. Device interrupts: the UART's and the block device's PLIC sources are
 *      routed through the scheduler, and their drivers sleep on them from
 *      then on (the disk is polled until then).
 *   9. `shell`: its manifest asks for its own quotas (VM, thread memory, a
 *      `quota_sched` node, the disk), `/home`, `/bin` and `/apps`, which it
 *      holds from then on; its thread is made from those quotas and
 *      registered with the scheduler. Then, if `blk` found swap, the pager's
 *      thread, and paging on. No compartment `init` starts is pageable
 *      (vm.hpp, PAGING): what pages is what the shell runs. Before the
 *      shell, `sweeper` and its thread, which finishes revocation sweeps
 *      (the shell asks for `sweeper.stop`, for its `shutdown`), and then
 *      `heap`, the one holder of the `QuotaHeap` and `HeapAllocation`
 *      authorities, which publishes `heap.*`.
 *  10. Records every handle in its own table for the kernel's tests, then
 *  11. scrubs every authority out of that table and exits: `init` is
 *      transient, and what it held must not outlive it in a table nothing
 *      runs on.
 */

#include <assert.h>

#include <signetos/hw/platform.hpp>

#include "hw.hpp"
#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

using FnInvoke = decltype(&sys_compartment_invoke);

constexpr uint32_t kAdminPerms = perms::Load | perms::Store;

template <typename T>
Capability bounded(T* p) {
  return capability_set_bounds(reinterpret_cast<Capability>(p), sizeof(T));
}

// Compartments link no C library: a struct too large for the compiler to
// zero inline (`T x{}`) would otherwise become a call to `memset`. This loop
// stays a loop under -ffreestanding.
void zero_bytes(void* p, size_t n) {
  auto* d = static_cast<volatile uint8_t*>(p);
  for (size_t i = 0; i < n; ++i) {
    d[i] = 0;
  }
}

bool str_eq(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return *a == *b;
}

// The seed array of the compartment being started: entry i of its manifest
// in element i. In `.bss`, not on the stack -- `sys_compartment_create`
// refuses a seed array that overlaps the stack it runs on -- and one array
// for every launch in turn, since the kernel copies the seeds at creation.
alignas(16) Capability s_seeds[init::MANIFEST_MAX];

// A started compartment: what funds it, the handle, the entry sentry. Any of
// them null if that step failed.
struct Started {
  Capability quota;
  Capability comp;
  Capability sentry;
};

// --- The launcher -------------------------------------------------------------
//
// Everything `init` can grant, gathered as it comes to hold it, and how each
// kind of manifest entry is met from it. The policy is the simplest one for a
// launcher of system images: a service gets whatever it declares, if `init`
// has it. The manifest is then the complete record of what a service holds,
// in the service's own source, and this struct is the complete record of what
// `init` was prepared to hand out. Kept in `.bss` (`s_launcher`): it is
// bigger than a stack frame should be, and zero is the right initial value of
// everything in it.
struct Launcher {
  Capability* rw;          // init's table: kernel entries, IRQ authorities
  Capability invoke;       // the switcher
  Capability uart;         // the console, once there is one
  Capability self_comp;
  Capability mem_quota;    // the root QuotaVm: every VM quota is a slice of it
  Capability thread_quota; // the root QuotaThreadMem
  Capability gate_q_derive;
  Capability gate_q_destroy;
  Capability gate_tq_derive;
  Capability gate_vm_alloc;
  Capability gate_vm_dealloc;
  Capability gate_comp_create;
  Capability gate_comp_destroy;

  // Device windows (step 0), one per MMIO name a manifest can use.
  Capability uart_mmio;
  Capability plic_mmio;
  Capability virtio_mmio;

  // The DMA arenas, one per DMA entry of `dma`'s manifest: blk, nic and npu.
  static constexpr size_t DMA_ARENAS_MAX = 3;
  Capability dma_arenas[DMA_ARENAS_MAX];
  size_t dma_arena_count;

  // Entry points by name: what `init` was handed in handshakes, offered to
  // SERVICE entries. Once `naming` is up, anything published is found too.
  struct Named {
    const char* name;
    Capability cap;
  };
  static constexpr size_t NAMED_MAX = 24;
  Named named[NAMED_MAX];
  size_t named_count;
  Capability naming_lookup;

  // The disk (step 4): `/`, the root quota, fs entry points.
  Capability fs_root_dir;
  Capability fs_root_quota;
  Capability fs_calls[init::FS_CALLS];

  // The network (step 8c): root reach, root quota, net entry points.
  Capability net_root_reach;
  Capability net_root_quota;
  Capability net_calls[init::NET_CALLS];

  // The scheduler (step 7), for ROOT_SCHED and QUOTA_SCHED entries: its root
  // quota, `sched.quota_derive`, and the QuotaVm that pays for the nodes.
  Capability root_sched;
  Capability sched_derive;
  Capability sched_node_funding;

  // Recorded for step 10 (the kernel's exec tests tear the system down through
  // `init`'s table): the thread-memory quota and the `quota_sched` node the
  // shell asked for, which are also what the shell's thread is paid from and
  // registered under (step 9).
  Capability shell_t_quota;
  Capability shell_sched_quota;

  void say(const char* msg) const { print(invoke, uart, msg); }
  void say_dec(const char* p, uint64_t v, const char* s) const {
    print_dec(invoke, uart, p, v, s);
  }
  void warn(const char* who, const char* what) const {
    say("[init]     WARNING: ");
    say(who);
    say(": ");
    say(what);
    say("\n");
  }

  void offer(const char* name, Capability cap) {
    if (named_count < NAMED_MAX && capability_is_valid(cap)) {
      named[named_count].name = name;
      named[named_count].cap = cap;
      named_count += 1;
    }
  }

  void unoffer(const char* name) {
    for (size_t i = 0; i < named_count; ++i) {
      if (str_eq(named[i].name, name)) {
        named[i].cap = nullptr;
      }
    }
  }

  Capability service(const char* name) const {
    for (size_t i = 0; i < named_count; ++i) {
      if (str_eq(named[i].name, name)) {
        return named[i].cap;
      }
    }
    return capability_is_valid(naming_lookup)
               ? lookup_name(invoke, naming_lookup, name)
               : nullptr;
  }

  Capability vm_quota(size_t bytes) const {
    using Fn = decltype(&sys_quota_vm_derive);
    return syscall::call<Fn>(invoke, gate_q_derive, mem_quota, bytes,
                             kAdminPerms);
  }

  Capability vm_quota_spend(size_t bytes) const {
    using Fn = decltype(&sys_quota_vm_derive);
    return syscall::call<Fn>(invoke, gate_q_derive, mem_quota, bytes,
                             static_cast<uint32_t>(perms::Load));
  }

  // Gives back a VM quota of `vm_quota`'s that nothing came to use.
  void drop_vm_quota(Capability q) const {
    using Fn = decltype(&sys_quota_vm_destroy);
    if (capability_is_valid(q)) {
      syscall::call<Fn>(invoke, gate_q_destroy, q);
    }
  }

  Capability tmem_quota(size_t bytes) const {
    using Fn = decltype(&sys_quota_thread_mem_derive);
    return syscall::call<Fn>(invoke, gate_tq_derive, thread_quota, bytes,
                             kAdminPerms);
  }

  Capability alloc(size_t bytes) const {
    using Fn = decltype(&sys_vm_allocate);
    return syscall::call<Fn>(invoke, gate_vm_alloc, self_comp, mem_quota, bytes,
                             0);
  }

  void release(Capability mem) const {
    using Fn = decltype(&sys_vm_deallocate);
    if (capability_is_valid(mem)) {
      syscall::call<Fn>(invoke, gate_vm_dealloc, self_comp, mem_quota, mem);
    }
  }

  // DMA: an allocation of `init`'s own with FLAG_DMA, so it is one
  // contiguous run and arrives with its physical base in its first word,
  // which is for `dma` to read. One arena per system, sized by the first
  // image to ask; none on a board without a device window to DMA for, and
  // none once `dma` has run (step 2).
  Capability dma_arena(uint64_t bytes) {
    if (!capability_is_valid(virtio_mmio) || bytes == 0 ||
        dma_arena_count >= DMA_ARENAS_MAX) {
      return nullptr;
    }
    using Fn = decltype(&sys_vm_allocate);
    Capability dma = syscall::call<Fn>(invoke, gate_vm_alloc, self_comp,
                                       mem_quota, static_cast<size_t>(bytes),
                                       FLAG_DMA);
    const size_t slot = dma_arena_count++;
    dma_arenas[slot] = capability_is_valid(dma) ? dma : nullptr;
    return dma_arenas[slot];
  }

  template <typename Result = int64_t, typename... Args>
  Result call_net(uint32_t which, Args... args) const {
    return ::signetos::user::invoke<Result>(invoke, net_calls[which], args...);
  }

  Capability open_net_handle(const init::ManifestEntry& entry,
                             Capability image_quota) {
    if (entry.kind == init::MANIFEST_NET_REACH) {
      if (!capability_is_valid(net_root_reach) ||
          !capability_is_valid(net_calls[init::NET_CALL_DERIVE])) {
        return nullptr;
      }
      init::NetReach reach{};
      if (!init::parse_reach(entry.name, &reach)) return nullptr;
      return call_net<Capability>(init::NET_CALL_DERIVE, net_root_reach,
                                  bounded(&reach), entry.perms, image_quota);
    }
    if (!capability_is_valid(net_root_quota)) return nullptr;
    if (entry.amount == 0 && entry.param == 0 && entry.count == 0) {
      return call_net<Capability>(init::NET_CALL_DERIVE, net_root_quota,
                                  nullptr, entry.perms, image_quota);
    }
    init::NetQuotaSpec spec{entry.amount, entry.param, entry.count, entry.perms, 0};
    return call_net<Capability>(init::NET_CALL_QUOTA, net_root_quota,
                                bounded(&spec), image_quota);
  }

  // Calls fs entry point `which` (FS_CALL_*).
  template <typename Result = int64_t, typename... Args>
  Result call_fs(uint32_t which, Args... args) const {
    return ::signetos::user::invoke<Result>(invoke, fs_calls[which], args...);
  }

  // DIR/FILE: `/<name>`, making a missing directory. QUOTA_DISK: the root
  // quota. With the rights asked for, paid for by `image_quota`.
  Capability open_fs_handle(const init::ManifestEntry& entry,
                            Capability image_quota) {
    const bool is_quota = entry.kind == init::MANIFEST_QUOTA_DISK;
    const Capability from = is_quota ? fs_root_quota : fs_root_dir;
    const Capability name = ro_str(is_quota ? "" : entry.name);
    Capability handle = call_fs<Capability>(init::FS_CALL_OPEN, from, name,
                                            entry.perms, image_quota);
    if (entry.kind == init::MANIFEST_DIR &&
        init::cap_error(handle, 0) == init::FS_NOT_FOUND) {
      call_fs(init::FS_CALL_CLOSE,
              call_fs<Capability>(init::FS_CALL_CREATE, fs_root_dir, name,
                                  fs_root_quota, init::FS_CREATE_DIR,
                                  mem_quota));
      handle = call_fs<Capability>(init::FS_CALL_OPEN, fs_root_dir, name,
                                   entry.perms, image_quota);
    }
    return handle;
  }

  // Closes the fs and net handles granted into `s_seeds` for `manifest`.
  void close_fs_seeds(const init::Manifest& manifest) {
    for (uint32_t i = 0; i < manifest.count; ++i) {
      if (init::manifest_is_fs(manifest.entries[i].kind) &&
          s_seeds[i] != nullptr) {
        call_fs(init::FS_CALL_CLOSE, s_seeds[i]);
      } else if (init::manifest_is_net(manifest.entries[i].kind) &&
                 s_seeds[i] != nullptr) {
        call_net(init::NET_CALL_CLOSE, s_seeds[i]);
      }
    }
  }

  // QUOTA_SCHED: a node under the scheduler's root with the bandwidth asked
  // for -- so not before the scheduler is up (step 7). The node page is paid
  // from `sched_node_funding`.
  Capability sched_node(const init::ManifestEntry& e) {
    if (!capability_is_valid(root_sched) || !capability_is_valid(sched_derive) ||
        !capability_is_valid(sched_node_funding) || e.amount > UINT32_MAX) {
      return nullptr;
    }
    init::SchedDeriveRequest req{};
    req.parent = root_sched;
    req.node_funding = sched_node_funding;
    req.budget_us = static_cast<uint32_t>(e.amount);
    req.period_us = e.count;
    // Permanent: `init` is gone once the system is up, so nobody would be
    // left to take it back.
    req.term_us = init::SCHED_PERMANENT;
    req.status = init::SCHED_BAD_REQUEST;
    reinterpret_cast<FnInvoke>(invoke)(sched_derive, bounded(&req));
    if (req.status != init::SCHED_OK) {
      say_dec("[init]     WARNING: sched.quota_derive failed, status -",
              static_cast<uint64_t>(-req.status), "\n");
      return nullptr;
    }
    return req.out_quota;
  }

  // The policy: one manifest entry, met from what `init` holds, or null.
  // `funding` is the VM quota the image is being started on.
  Capability grant_one(const init::ManifestEntry& e, Capability funding) {
    switch (e.kind) {
      case init::MANIFEST_SYSCALL:
        return e.count < syscall::kSyscallCount
                   ? rw[init::syscall_slot(static_cast<syscall::Id>(e.count))]
                   : nullptr;
      case init::MANIFEST_MMIO:
        if (str_eq(e.name, "uart")) return uart_mmio;
        if (str_eq(e.name, "plic")) return plic_mmio;
        if (str_eq(e.name, "virtio")) return virtio_mmio;
        return nullptr;
      case init::MANIFEST_DMA:
        return dma_arena(e.amount);
      case init::MANIFEST_SERVICE:
        return service(e.name);
      case init::MANIFEST_QUOTA_VM:
        return funding;
      case init::MANIFEST_QUOTA_THREAD: {
        Capability q = tmem_quota(static_cast<size_t>(e.amount));
        if (capability_is_valid(q)) {
          shell_t_quota = q;
        }
        return q;
      }
      case init::MANIFEST_QUOTA_SCHED: {
        Capability q = sched_node(e);
        if (capability_is_valid(q)) {
          shell_sched_quota = q;
        }
        return q;
      }
      case init::MANIFEST_ROOT:
        // Never grant ambient unbounded root quotas via manifest requests.
        return nullptr;
      case init::MANIFEST_DIR:
      case init::MANIFEST_FILE:
      case init::MANIFEST_QUOTA_DISK:
        return open_fs_handle(e, funding);
      case init::MANIFEST_NET_REACH:
      case init::MANIFEST_QUOTA_NET:
        return open_net_handle(e, funding);
      case init::MANIFEST_OTYPE:
        switch (static_cast<OType>(e.count)) {
          case OType::QuotaSched:
            return rw[init::RW_SLOT_SEAL_SCHED];
          case OType::FsFile:
            return rw[init::RW_SLOT_SEAL_FS_FILE];
          case OType::FsDir:
            return rw[init::RW_SLOT_SEAL_FS_DIR];
          case OType::FsQuota:
            return rw[init::RW_SLOT_SEAL_FS_QUOTA];
          case OType::TypeKey:
            return rw[init::RW_SLOT_SEAL_TYPE_KEY];
          case OType::SealedObject:
            return rw[init::RW_SLOT_SEAL_OBJECT];
          case OType::QuotaHeap:
            return rw[init::RW_SLOT_SEAL_QUOTA_HEAP];
          case OType::HeapAllocation:
            return rw[init::RW_SLOT_SEAL_HEAP_ALLOC];
          case OType::NetQuota:
            return rw[init::RW_SLOT_SEAL_NET_QUOTA];
          case OType::NetReach:
            return rw[init::RW_SLOT_SEAL_NET_REACH];
          case OType::NetSocket:
            return rw[init::RW_SLOT_SEAL_NET_SOCKET];
          default:
            return nullptr;
        }
      default:
        return nullptr;  // kinds this init does not know
    }
  }

  // The manifest, entry by entry, into `s_seeds`. True if every REQUIRED
  // entry was met; each that was not is named on the console. fs handles are
  // paid for by `funding`.
  bool grant(const char* who, const init::Manifest& m, Capability funding) {
    bool ok = true;
    for (uint32_t i = 0; i < m.count; ++i) {
      const init::ManifestEntry& e = m.entries[i];
      s_seeds[i] = grant_one(e, funding);
      if (!capability_is_valid(s_seeds[i])) {
        s_seeds[i] = nullptr;  // no error codes in seeds
      }
      if (!capability_is_valid(s_seeds[i]) &&
          (e.flags & init::MANIFEST_REQUIRED) != 0) {
        ok = false;
        say("[init]     WARNING: ");
        say(who);
        say(" needs ");
        print_manifest_entry(invoke, uart, e);
        say(", which init cannot give\n");
      }
    }
    return ok;
  }

  // Starts the compartment image `image` (`who` for the console): reads its
  // manifest, funds it with the VM it asks for plus `extra_vm`, grants it,
  // and creates and loads it via `create_compartment`. An image that is not
  // one, whose manifest is malformed, or that requires what `init` cannot
  // give is not started.
  Started start(const char* who, Capability image, size_t extra_vm) {
    Started r{};
    const init::CompartmentImageHeader* hdr = init::image_header(image);
    init::Manifest m;
    if (hdr == nullptr || !init::manifest_of(image, hdr, &m)) {
      warn(who, "not a compartment image, or its manifest is malformed");
      return r;
    }
    // The VM quota comes first: it is what a QUOTA_VM entry is given.
    const size_t base_vm =
        m.vm_bytes != 0 ? static_cast<size_t>(m.vm_bytes) : 64 * 1024;
    if (extra_vm > ~size_t{0} - base_vm) {
      warn(who, "VM quota request overflows");
      return r;
    }
    const size_t vm_bytes = base_vm + extra_vm;
    r.quota = vm_quota(vm_bytes);
    if (!capability_is_valid(r.quota)) {
      warn(who, "no VM quota for it");
      return r;
    }
    if (!grant(who, m, r.quota)) {
      warn(who, "not started");
      close_fs_seeds(m);
      drop_vm_quota(r.quota);
      r.quota = nullptr;
      return r;
    }
    const Capability seeds =
        m.count == 0 ? nullptr
                     : capability_set_bounds(
                           reinterpret_cast<Capability>(&s_seeds[0]),
                           static_cast<size_t>(m.count) * sizeof(Capability));
    // Flags 0: not pageable (vm.hpp, PAGING, WHAT MUST NOT WAIT).
    if (!create_compartment(invoke, gate_comp_create, gate_comp_destroy,
                            r.quota, seeds, image, 0, &r.comp, &r.sentry)) {
      warn(who, "could not be loaded");
      close_fs_seeds(m);
      drop_vm_quota(r.quota);
      r.quota = nullptr;
    }
    return r;
  }

  // Reads service image `/<name>` into a zeroed, page-rounded allocation,
  // shaped like a packaged image (`kernel/boot_images.S`).
  Capability read_file(const char* name) {
    if (!sealing::is_sealed_as(OType::FsDir, fs_root_dir)) {
      warn(name, "no file system to load it from");
      return nullptr;
    }
    const Capability file = call_fs<Capability>(init::FS_CALL_OPEN, fs_root_dir,
                                                ro_str(name), init::FS_READ,
                                                mem_quota);
    if (!capability_is_valid(file)) {
      warn(name, "not on the disk");
      return nullptr;
    }
    init::FsStat stat{};
    bool ok = call_fs(init::FS_CALL_STAT, file, bounded(&stat)) == init::FS_OK &&
              stat.size >= sizeof(init::CompartmentImageHeader) &&
              stat.size <= ~uint64_t{0} - vm::PAGE_SIZE;  // rounds up to pages
    Capability buf = nullptr;
    if (ok) {
      const size_t bytes = (static_cast<size_t>(stat.size) + vm::PAGE_SIZE - 1) &
                           ~(vm::PAGE_SIZE - 1);
      buf = alloc(bytes);
      ok = capability_is_valid(buf);
    }
    if (ok) {
      const int64_t bytes_read =
          call_fs(init::FS_CALL_READ, file, buf, 0ULL, stat.size);
      ok = bytes_read >= 0 && static_cast<uint64_t>(bytes_read) == stat.size;
    }
    call_fs(init::FS_CALL_CLOSE, file);
    if (!ok) {
      warn(name, "could not be read, or is not a compartment image");
      release(buf);
      return nullptr;
    }
    return buf;
  }

  // `start` for an image that is a file: read, started, released.
  Started start_file(const char* name) {
    Capability buf = read_file(name);
    if (!capability_is_valid(buf)) {
      return Started{};
    }
    Started r = start(name, buf, 0);
    release(buf);
    return r;
  }
};

Launcher s_launcher;

// init has no manifest; these are the names its manifest would give the
// switcher and the console in its fixed table (init.hpp, abi.hpp).
constexpr size_t SLOT_SYS_COMP_INVOKE =
    init::syscall_slot(syscall::Id::compartment_invoke);
constexpr size_t SLOT_UART_SENTRY = init::RW_SLOT_UART_SENTRY;

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("init")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  Launcher& L = s_launcher;

  L.rw = rw;
  L.mem_quota = rw[init::RW_SLOT_VM_QUOTA];
  L.self_comp = rw[compartment::SLOT_SELF];
  L.thread_quota = rw[init::RW_SLOT_THREAD_QUOTA];
  L.invoke = rw[init::syscall_slot(syscall::Id::compartment_invoke)];
  L.gate_q_derive = rw[init::syscall_slot(syscall::Id::quota_vm_derive)];
  L.gate_q_destroy = rw[init::syscall_slot(syscall::Id::quota_vm_destroy)];
  L.gate_tq_derive = rw[init::syscall_slot(syscall::Id::quota_thread_mem_derive)];
  L.gate_vm_alloc = rw[init::syscall_slot(syscall::Id::vm_allocate)];
  L.gate_vm_dealloc = rw[init::syscall_slot(syscall::Id::vm_deallocate)];
  L.gate_comp_create = rw[init::syscall_slot(syscall::Id::compartment_create)];
  L.gate_comp_destroy = rw[init::syscall_slot(syscall::Id::compartment_destroy)];
  Capability gate_thread_create =
      rw[init::syscall_slot(syscall::Id::thread_create)];
  Capability gate_thread_exit = rw[init::syscall_slot(syscall::Id::thread_exit)];
  // Installs the interrupt handler's thread (irq.hpp, THE INTERRUPT HANDLER).
  // Only `init` holds this gate: clear it from the table immediately along
  // with boot-only / unused gates so no service can request them.
  const Capability gate_trap_install =
      rw[init::syscall_slot(syscall::Id::trap_install)];
  rw[init::syscall_slot(syscall::Id::trap_install)] = nullptr;
  rw[init::syscall_slot(syscall::Id::quota_vm_create_root)] = nullptr;
  rw[init::syscall_slot(syscall::Id::quota_thread_mem_create_root)] = nullptr;
  rw[init::syscall_slot(syscall::Id::cow)] = nullptr;
#if defined(SIGNETOS_PAGING)
  // Turns paging on, once the shell is up. Out of the table at once, so that
  // no image can ask for it.
  const Capability gate_page_setup =
      rw[init::syscall_slot(syscall::Id::page_setup)];
  rw[init::syscall_slot(syscall::Id::page_setup)] = nullptr;
#endif
  auto install_irq = [&](Capability thread) -> bool {
    using Fn = decltype(&sys_trap_install);
    return sealing::is_sealed_as(OType::Thread, thread) &&
           syscall::call<Fn>(L.invoke, gate_trap_install, thread) ==
               static_cast<uint64_t>(Status::Ok);
  };

  assert(sealing::is_sealed(L.gate_vm_alloc));

  // Every kernel entry is an `OType::EntryPoint` handle passed to the
  // switcher (`invoke`, the only sentry a compartment jumps to). A local copy:
  // the launcher is scrubbed in step 11, and the exit comes after.
  const Capability invoke = L.invoke;
  auto comp_invoke = reinterpret_cast<FnInvoke>(invoke);
  auto thread_create = [&](auto... a) {
    using Fn = decltype(&sys_thread_create);
    return syscall::call<Fn>(invoke, gate_thread_create, a...);
  };
  auto thread_exit = [&](auto... a) {
    using Fn = decltype(&sys_thread_exit);
    return syscall::call<Fn>(invoke, gate_thread_exit, a...);
  };
  auto say = [&](const char* msg) { L.say(msg); };

  if (!capability_is_valid(arg) ||
      capability_get_length(arg) < sizeof(init::BootManifest)) {
    thread_exit(-1);
    return -1;
  }
  const auto* manifest = reinterpret_cast<const init::BootManifest*>(arg);

  // =========================================================================
  // 0. The board: what the device tree says, and one MMIO window per device
  // =========================================================================
  // `manifest->mmio` covers every device. It is narrowed here, once, to
  // exactly the registers each driver needs -- the windows a manifest's MMIO
  // entry can name -- and the wide window is used for nothing else (the
  // kernel reclaims the manifest after `init` exits).
  hw::Board board;
  hw::discover(reinterpret_cast<const uint8_t*>(manifest->dtb),
               capability_is_valid(manifest->dtb)
                   ? capability_get_length(manifest->dtb)
                   : 0,
               &board);
  auto window = [&](uint64_t base, uint64_t len) -> Capability {
    const Capability all = manifest->mmio;
    if (!capability_is_valid(all) || len == 0 ||
        base < capability_get_base(all) || base + len < base ||
        base + len > capability_get_base(all) + capability_get_length(all)) {
      return nullptr;
    }
    Capability c = capability_set_address(all, base);
    c = capability_set_bounds(c, len);
    if (!capability_is_valid(c) || capability_get_base(c) != base ||
        capability_get_length(c) != len) {
      return nullptr;
    }
    return c;
  };
  L.uart_mmio = window(board.uart_base, board.uart_size);
  L.plic_mmio = window(board.plic_base, board.plic_size);
  L.virtio_mmio = window(board.virtio_window_base, board.virtio_window_size);

  assert(board.uart_base != 0);
  assert(capability_is_valid(L.uart_mmio));
  assert(capability_is_valid(L.plic_mmio));

  // =========================================================================
  // 1. `uart`: the console
  // =========================================================================
  // Its manifest asks for the UART window, `sentry` and the switcher: it
  // drives the device and nothing else. From step 8 on it sleeps on its
  // interrupt, through the scheduler.
  const Started uart = L.start("uart", manifest->uart_img, 0);
  L.uart_mmio = nullptr;
  // The first word to `uart` must be the console-input handshake: it mints
  // `uart.read` and `uart.irq` for whoever calls first and never again
  // (abi.hpp, `UartInterface`), and only the shell's manifest asks for
  // `read`; `irq` is how step 8 hands it the wait for its interrupt.
  init::UartInterface uart_if{};
  if (capability_is_valid(uart.sentry)) {
    comp_invoke(uart.sentry, bounded(&uart_if));
  }
  L.uart = uart.sentry;
  L.offer("uart", uart.sentry);
  L.offer("uart.read", uart_if.read);
  const Capability uart_irq = uart_if.irq;

  say("[init]     UART compartment online; bootstrapping core services...\n");

  // =========================================================================
  // 2. `dma`: the only compartment that knows a physical address
  // =========================================================================
  // Its manifest is the only one that asks for the virtio window and a DMA
  // arena, so `dma` is the only compartment that sees either. Run once: it
  // sets up the device on a fixed descriptor table in the arena and returns
  // what `blk` may hold -- the rest of the arena and the notify registers --
  // and it is never entered again (dma.cpp).
  const Started dma = L.start("dma", manifest->dma_img, 0);
  init::DmaInterface dma_if;
  zero_bytes(&dma_if, sizeof(dma_if));
  dma_if.virtio_slot_bytes = board.virtio_slot_bytes;
  dma_if.virtio_count = static_cast<uint32_t>(board.virtio_count);
  dma_if.status = init::BLK_NO_DEVICE;
  dma_if.net_status = init::NIC_NO_DEVICE;
  dma_if.npu_status = init::NPU_NO_DEVICE;
  if (capability_is_valid(dma.sentry)) {
    comp_invoke(dma.sentry, bounded(&dma_if));
  }
  // Nobody after `dma` gets the device window or an arena. Release unused DMA
  // arenas and tear down the one-shot `dma` compartment now that descriptors
  // are configured.
  L.virtio_mmio = nullptr;
  if (dma_if.status == init::BLK_NO_DEVICE && L.dma_arena_count > 0) {
    L.release(L.dma_arenas[0]);
  }
  if (dma_if.net_status == init::NIC_NO_DEVICE && L.dma_arena_count > 1) {
    L.release(L.dma_arenas[1]);
  }
  if (dma_if.npu_status == init::NPU_NO_DEVICE && L.dma_arena_count > 2) {
    L.release(L.dma_arenas[2]);
  }
  for (size_t i = 0; i < Launcher::DMA_ARENAS_MAX; ++i) {
    L.dma_arenas[i] = nullptr;
  }
  L.dma_arena_count = Launcher::DMA_ARENAS_MAX;
  if (capability_is_valid(dma.comp)) {
    using FnDestroy = decltype(&sys_compartment_destroy);
    syscall::call<FnDestroy>(invoke, L.gate_comp_destroy, dma.comp);
  }
  L.drop_vm_quota(dma.quota);

  // =========================================================================
  // 3. `blk`: the block driver
  // =========================================================================
  // There is no scheduler for it to sleep in yet (that is a file on its own
  // disk): it polls until step 8 hands it the scheduler's entries and the
  // wait for its device's interrupt.
  const Started blk = L.start("blk", manifest->blk_img, 0);
#if defined(SIGNETOS_PAGING)
  // Nobody after `blk` gets the pager's calls: with them, whoever holds them
  // reads every page that goes to swap, and says what comes back.
  rw[init::syscall_slot(syscall::Id::page_next)] = nullptr;
  rw[init::syscall_slot(syscall::Id::page_done)] = nullptr;
#endif
  // One-shot handshake (abi.hpp, `BlkInterface`): the driver gets what `dma`
  // set up for it and hands back `read` and `write`, the pager's entries,
  // and how much of the disk is swap.
  init::BlkInterface blk_if;
  zero_bytes(&blk_if, sizeof(blk_if));  // too big for `{}` (zero_bytes)
  blk_if.buf = dma_if.buf;
  blk_if.notify = dma_if.notify;
  blk_if.capacity_sectors = dma_if.capacity_sectors;
  blk_if.slot = dma_if.slot;
  blk_if.status = init::BLK_NO_DEVICE;
  if (dma_if.status == init::BLK_OK && capability_is_valid(blk.sentry)) {
    comp_invoke(blk.sentry, bounded(&blk_if));
  }
  if (blk_if.status != init::BLK_OK) {
    L.say_dec("[init]     WARNING: no block device (blk status -",
              static_cast<uint64_t>(-blk_if.status),
              "); the file system will not be mounted\n");
  }
  // Offered to whoever asks -- and only `fs`'s manifest does: the disk is
  // reachable through `fs` handles and through nothing else.
  L.offer("blk.read", blk_if.read);
  L.offer("blk.write", blk_if.write);
#if defined(SIGNETOS_PAGING)
  // For the shell's `shutdown`: the machine stops once no thread is left.
  L.offer("blk.paging_stop", blk_if.paging_stop);
#endif

  // =========================================================================
  // 4. `fs`: the file system
  // =========================================================================
  // Extra VM for fs's free-block bitmap: 1 bit per disk block.
  const uint64_t disk_blocks = blk_if.capacity_sectors / 8;
  const uint64_t block_map_bytes = ((disk_blocks + 7) / 8 + vm::PAGE_SIZE - 1) &
                                   ~(vm::PAGE_SIZE - 1);
  const Started fs = L.start("fs", manifest->fs_img,
                             static_cast<size_t>(block_map_bytes));
  // Nobody after `fs` gets raw block-device access or `fs`'s sealing
  // authorities. Every image from here on is read off the disk.
  L.unoffer("blk.read");
  L.unoffer("blk.write");
  rw[init::RW_SLOT_SEAL_FS_FILE] = nullptr;
  rw[init::RW_SLOT_SEAL_FS_DIR] = nullptr;
  rw[init::RW_SLOT_SEAL_FS_QUOTA] = nullptr;
  // fs mounts, and returns its entry points and handles on `/` and the root
  // quota, paid for by a tiny Load-only sub-quota (never the root VM quota).
  init::FsInterface fs_if;
  zero_bytes(&fs_if, sizeof(fs_if));  // too big for `{}` (see zero_bytes)
  fs_if.memory_quota = L.vm_quota_spend(64 * 1024);
  fs_if.capacity_sectors = blk_if.capacity_sectors;
  fs_if.status = init::FS_NOT_MOUNTED;
  if (capability_is_valid(fs.sentry)) {
    comp_invoke(fs.sentry, bounded(&fs_if));
  }
  if (fs_if.status != init::FS_OK || !capability_is_valid(fs_if.root_dir)) {
    L.say_dec("[init]     WARNING: fs handshake returned status -",
              static_cast<uint64_t>(-fs_if.status),
              "; nothing can be loaded from the disk\n");
  }
  L.fs_root_dir = fs_if.root_dir;
  L.fs_root_quota = fs_if.root_quota;
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    L.fs_calls[i] = fs_if.call[i];
  }
  L.offer("fs", fs.sentry);

  // From here on every service is a file on the disk.

  // =========================================================================
  // 5. `naming`
  // =========================================================================
  const Started naming = L.start_file("naming.bin");
  // `naming` hands back its two operation entry points; from here on a
  // manifest can ask for `naming.lookup` or `naming.publish`, and `service`
  // finds anything published as well.
  init::NamingInterface naming_if{};
  if (capability_is_valid(naming.sentry)) {
    comp_invoke(naming.sentry, bounded(&naming_if));
  }
  const Capability naming_publish = naming_if.publish;
  const Capability naming_lookup = naming_if.lookup;
  const bool have_naming =
      sealing::is_sealed_as(OType::EntryPoint, naming_publish) &&
      sealing::is_sealed_as(OType::EntryPoint, naming_lookup);
  if (!have_naming) {
    say("[init]     WARNING: no naming service; nothing will be published\n");
  }
  L.offer("naming.publish", naming_publish);
  L.offer("naming.lookup", naming_lookup);
  L.naming_lookup = have_naming ? naming_lookup : nullptr;
  auto publish = [&](const char* name, Capability entry) {
    if (have_naming) {
      publish_name(L.invoke, naming_publish, name, entry);
    }
  };
  auto lookup = [&](const char* name) -> Capability {
    return have_naming ? lookup_name(L.invoke, naming_lookup, name) : nullptr;
  };

  publish("uart", uart.sentry);
  // `fs` entry points are published right after step 7 installs `fs`'s
  // scheduler lock entries.

  // =========================================================================
  // 6. `sealer`
  // =========================================================================
  // Its manifest is the only one that asks for the `TypeKey` and
  // `SealedObject` authorities: it is the one compartment that can mint type
  // keys and open sealed objects (user/vseal.hpp). It publishes `seal.*`
  // itself and hands nothing back; the shell grants those entries to the
  // programs that ask for them.
  const Started sealer = L.start_file("sealer.bin");
  if (capability_is_valid(sealer.sentry)) {
    if (comp_invoke(sealer.sentry, nullptr) != 0) {
      say("[init]     WARNING: the sealer did not come up; compartment-minted "
          "sealing is unavailable\n");
    }
  }
  // The authorities go to nobody else: once the sealer has them, `init`'s
  // copies are inert until the scrub (step 11), which clears them.
  rw[init::RW_SLOT_SEAL_TYPE_KEY] = nullptr;
  rw[init::RW_SLOT_SEAL_OBJECT] = nullptr;

  // =========================================================================
  // 7. `sched`
  // =========================================================================
  // Its manifest is the only one that asks for the PLIC: it owns device
  // interrupts as well as the CPU.
  const Started sched = L.start_file("sched.bin");
  // Nobody after `sched` gets its sealing authority, PLIC window, or exclusive
  // thread-dispatch / interrupt-wait gates.
  rw[init::RW_SLOT_SEAL_SCHED] = nullptr;
  L.plic_mmio = nullptr;
  rw[init::syscall_slot(syscall::Id::thread_switch)] = nullptr;
  rw[init::syscall_slot(syscall::Id::thread_tid)] = nullptr;
  rw[init::syscall_slot(syscall::Id::trap_wait)] = nullptr;
  // `sched` hands back the root `quota_sched` handle, its dispatcher entry
  // point, its interrupt entry and `irq_route`; it publishes its operations
  // ("sched.*") itself.
  init::SchedInterface sched_if;
  zero_bytes(&sched_if, sizeof(sched_if));  // too big for `{}` (zero_bytes)
  sched_if.timebase_hz = board.timebase_hz;
  sched_if.plic_ndev = board.plic_ndev;
  for (size_t h = 0; h < platform::MAX_HARTS; ++h) {
    sched_if.plic_m_context[h] = board.plic_m_context[h];
  }
  if (capability_is_valid(sched.sentry)) {
    comp_invoke(sched.sentry, bounded(&sched_if));
  }
  L.root_sched = sched_if.root_quota;
  // Every interrupt goes to the scheduler, and to nobody else: it wakes a
  // thread of its own on its interrupt entry, which this hart holds from the
  // install on, so nothing ever switches to it (thread.hpp, THE INTERRUPT
  // HANDLER).
  const Capability irq_quota = L.tmem_quota(64 * 1024);
  const Capability irq_thread =
      capability_is_valid(irq_quota) &&
              sealing::is_sealed_as(OType::EntryPoint, sched_if.interrupt)
          ? thread_create(irq_quota, 16 * 1024, sched_if.interrupt, nullptr)
          : nullptr;
  if (!install_irq(irq_thread)) {
    say("[init]     WARNING: the scheduler's interrupt handler is not "
        "installed; threads will not be preempted\n");
  }
  Capability sched_run = sched_if.run;
  L.sched_derive = lookup("sched.quota_derive");
  const Capability sched_thread_register = lookup("sched.thread_register");
  if (!capability_is_valid(L.root_sched) || !capability_is_valid(sched_run)) {
    say("[init]     WARNING: sched handshake returned no root quota / run "
        "entry\n");
  }
  if (!capability_is_valid(L.sched_derive) ||
      !capability_is_valid(sched_thread_register)) {
    say("[init]     WARNING: sched.* entry points not found in naming\n");
  }

  // Scheduler nodes are paid for by their creator: this quota funds the
  // nodes `init` derives for QUOTA_SCHED entries (the shell's, step 9).
  L.sched_node_funding = L.vm_quota_spend(64 * 1024);

  // `fs` waits for its lock in the scheduler from now on (fs.cpp, ONE CALLER
  // AT A TIME); until now `init` was its only caller. This is the one call
  // `fs` takes the lock's entries from, so it is made even if they are
  // missing: nobody else can make it later.
  if (capability_is_valid(fs.sentry)) {
    const int64_t st = ::signetos::user::invoke<int64_t>(
        invoke, fs.sentry, lookup("sched.lock_wait"),
        lookup("sched.lock_wake"));
    if (st != init::FS_OK) {
      say("[init]     WARNING: fs has no scheduler lock entries; a second "
          "caller will get FS_BUSY\n");
    }
  }
  // Publish `fs.*` only once its lock entries are installed.
  publish("fs", fs.sentry);
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    publish(init::FS_CALL_NAMES[i], fs_if.call[i]);
  }

  // =========================================================================
  // 8. Device interrupts
  // =========================================================================
  // Platform wiring: a device's PLIC source is routed through the scheduler,
  // and its driver -- and nobody else -- gets the `irq_wait` it sleeps on
  // (sched.cpp, DEVICE INTERRUPTS). `irq_route` is not published by name.
  // Null if the source is not routed; the driver then polls.
  auto route_irq = [&](uint32_t source) -> Capability {
    if (!sealing::is_sealed_as(OType::EntryPoint, sched_if.irq_route) ||
        source == 0) {
      return nullptr;
    }
    return ::signetos::user::invoke<Capability>(
        invoke, sched_if.irq_route, static_cast<uint64_t>(source));
  };
  // The UART's, which is what lets console input sleep.
  const Capability uart_wait = route_irq(board.uart_irq);
  if (!sealing::is_sealed_as(OType::EntryPoint, uart_wait) ||
      !sealing::is_sealed_as(OType::EntryPoint, uart_irq)) {
    say("[init]     WARNING: the UART interrupt is not routed; console input "
        "will be polled\n");
  } else {
    ::signetos::user::invoke<uint64_t>(invoke, uart_irq, uart_wait);
  }
  // The block device's, with the scheduler's entries: now that there is a
  // scheduler, `blk` can sleep in it instead of polling. Without them the
  // disk still works, polled.
  if (blk_if.status == init::BLK_OK) {
    const uint32_t source = (blk_if.slot < platform::MAX_VIRTIO_SLOTS)
                                ? board.virtio_irq[blk_if.slot]
                                : 0;
    const Capability blk_wait = route_irq(source);
    const Capability s_futex_wait = lookup("sched.futex_wait");
    const Capability s_futex_wake = lookup("sched.futex_wake");
    const Capability s_lock_wait = lookup("sched.lock_wait");
    const Capability s_lock_wake = lookup("sched.lock_wake");
    int64_t st = init::BLK_BAD_REQUEST;
    if (sealing::is_sealed_as(OType::EntryPoint, s_futex_wait) &&
        sealing::is_sealed_as(OType::EntryPoint, s_futex_wake)) {
      st = ::signetos::user::invoke<int64_t>(invoke, blk.sentry, s_futex_wait,
                                             s_futex_wake, s_lock_wait,
                                             s_lock_wake, blk_wait);
    }
    if (st != init::BLK_OK ||
        !sealing::is_sealed_as(OType::EntryPoint, blk_wait)) {
      say("[init]     WARNING: blk has no scheduler entries or no interrupt; "
          "the block device will poll\n");
    }
  }

  // -------------------------------------------------------------------------
  // The sweeper
  // -------------------------------------------------------------------------
  // The thread that finishes revocation sweeps (sweeper.cpp; revoke.hpp, A
  // SWEEP), on a node of its own: a tenth of the machine, and that is all
  // the time sweeping in the background can take. Without it a sweep that
  // is started is never complete, and freed memory does not come back.
  {
    const Started sweeper = L.start_file("sweeper.bin");
    rw[init::syscall_slot(syscall::Id::revoke_step)] = nullptr;
    Capability sweeper_stop = nullptr;
    const bool up = capability_is_valid(sweeper.sentry) &&
                    comp_invoke(sweeper.sentry, bounded(&sweeper_stop)) == 0 &&
                    sealing::is_sealed_as(OType::EntryPoint, sweeper_stop);
    if (up) {
      L.offer("sweeper.stop", sweeper_stop);
    }
    init::ManifestEntry node;
    zero_bytes(&node, sizeof(node));
    node.kind = init::MANIFEST_QUOTA_SCHED;
    node.amount = 10'000;  // budget, us
    node.count = 100'000;  // period, us
    const Capability sweeper_quota = up ? L.tmem_quota(64 * 1024) : nullptr;
    const Capability sweeper_node = up ? L.sched_node(node) : nullptr;
    const Capability sweeper_thread =
        capability_is_valid(sweeper_quota)
            ? thread_create(sweeper_quota, 32 * 1024, sweeper.sentry, nullptr)
            : nullptr;
    const bool running =
        capability_is_valid(sweeper_thread) &&
        capability_is_valid(sweeper_node) &&
        capability_is_valid(sched_thread_register) &&
        ::signetos::user::invoke<int64_t>(invoke, sched_thread_register,
                                          sweeper_thread, sweeper_node) > 0;
    if (!running) {
      say("[init]     WARNING: no sweeper; freed memory will not come back\n");
    }
  }

  // -------------------------------------------------------------------------
  // The heap
  // -------------------------------------------------------------------------
  // `heap` (external/services/heap.cpp) sets up its arena, publishes
  // `heap.*` and returns. It needs the scheduler and the sweeper (for
  // revocation sweeps and `sched.block`), so it starts after them. Only its
  // manifest asks for the `QuotaHeap` and `HeapAllocation` authorities. The
  // shell, started next, grants `heap.*` to programs that ask for it.
  {
    const Started heap = L.start_file("heap.bin");
    if (capability_is_valid(heap.sentry)) {
      if (comp_invoke(heap.sentry, nullptr) != 0) {
        say("[init]     WARNING: the heap service did not come up\n");
      }
    }
  }
  // The authorities and `revoke` gate go to nobody else.
  rw[init::RW_SLOT_SEAL_QUOTA_HEAP] = nullptr;
  rw[init::RW_SLOT_SEAL_HEAP_ALLOC] = nullptr;
  rw[init::syscall_slot(syscall::Id::revoke)] = nullptr;

  // -------------------------------------------------------------------------
  // The network (`nic` and `net`)
  // -------------------------------------------------------------------------
  const Started nic = L.start_file("nic.bin");
  init::NicInterface nic_if;
  zero_bytes(&nic_if, sizeof(nic_if));
  nic_if.status = init::NIC_NO_DEVICE;
  if (dma_if.net_status == init::NIC_OK && capability_is_valid(nic.sentry)) {
    const uint32_t source = (dma_if.net_slot < platform::MAX_VIRTIO_SLOTS)
                                ? board.virtio_irq[dma_if.net_slot]
                                : 0;
    nic_if.buf = dma_if.net_buf;
    nic_if.notify = dma_if.net_notify;
    nic_if.irq_wait = route_irq(source);
    nic_if.features = dma_if.net_features;
    nic_if.queues = dma_if.net_queues;
    for (size_t i = 0; i < 6; ++i) nic_if.mac[i] = dma_if.mac[i];
    nic_if.slot = dma_if.net_slot;
    comp_invoke(nic.sentry, bounded(&nic_if));
  }
  L.offer("nic.send", nic_if.send);
  L.offer("nic.recv", nic_if.recv);

  const Started net = L.start_file("net.bin");
  L.unoffer("nic.send");
  L.unoffer("nic.recv");
  rw[init::RW_SLOT_SEAL_NET_QUOTA] = nullptr;
  rw[init::RW_SLOT_SEAL_NET_REACH] = nullptr;
  rw[init::RW_SLOT_SEAL_NET_SOCKET] = nullptr;
  init::NetInterface net_if;
  zero_bytes(&net_if, sizeof(net_if));
  net_if.memory_quota = L.vm_quota_spend(64 * 1024);
  net_if.timebase_hz = board.timebase_hz;
  net_if.ip = 0x0a00020f;       // 10.0.2.15 (QEMU user network)
  net_if.netmask = 0xffffff00;  // /24
  net_if.gateway = 0x0a000202;  // 10.0.2.2
  net_if.features = dma_if.net_features;
  net_if.queues = dma_if.net_queues;
  for (size_t i = 0; i < 6; ++i) net_if.mac[i] = dma_if.mac[i];
  net_if.status = init::NET_NO_DEVICE;
  if (capability_is_valid(net.sentry)) {
    comp_invoke(net.sentry, bounded(&net_if));
  }
  L.net_root_reach = net_if.root_reach;
  L.net_root_quota = net_if.root_quota;
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    L.net_calls[i] = net_if.call[i];
  }
  L.offer("net", net.sentry);
  L.offer("net.stop", net_if.stop);
  publish("net", net.sentry);
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    publish(init::NET_CALL_NAMES[i], net_if.call[i]);
  }
  if (net_if.status == init::NET_OK &&
      sealing::is_sealed_as(OType::EntryPoint, net_if.rx_thread)) {
    const uint32_t nq = (net_if.queues >= 1 && net_if.queues <= init::NET_MAX_QUEUES)
                            ? net_if.queues
                            : 1;
    init::ManifestEntry node;
    zero_bytes(&node, sizeof(node));
    node.kind = init::MANIFEST_QUOTA_SCHED;
    node.amount = 10'000 / nq;
    node.count = 100'000;
    for (uint32_t q = 0; q < nq; ++q) {
      const Capability rx_quota = L.tmem_quota(64 * 1024);
      const Capability rx_node = L.sched_node(node);
      Capability th = capability_is_valid(rx_quota)
                          ? thread_create(rx_quota, 32 * 1024, net_if.rx_thread,
                                          nullptr)
                          : nullptr;
      if (!capability_is_valid(th) || !capability_is_valid(rx_node) ||
          !capability_is_valid(sched_thread_register) ||
          ::signetos::user::invoke<int64_t>(invoke, sched_thread_register, th,
                                            rx_node) <= 0) {
        say("[init]     WARNING: no net RX thread; nothing will be received\n");
      }
    }
  }

  // -------------------------------------------------------------------------
  // The HTTP policy service (`http`)
  // -------------------------------------------------------------------------
  // Built on `net` and `sealer`; publishes `http.*` via naming.
  {
    const Started http = L.start_file("http.bin");
    if (capability_is_valid(http.sentry)) {
      if (comp_invoke(http.sentry, nullptr) != 0) {
        say("[init]     WARNING: the http service did not come up\n");
      }
    }
  }

  // -------------------------------------------------------------------------
  // The paravirtualized NPU accelerator (`npu`, optional virtio-serial)
  // -------------------------------------------------------------------------
  if (dma_if.npu_status == init::NPU_OK) {
    const Started npu = L.start_file("npu.bin");
    if (capability_is_valid(npu.sentry)) {
      init::NpuInterface npu_if;
      zero_bytes(&npu_if, sizeof(npu_if));
      const uint32_t source = (dma_if.npu_slot < platform::MAX_VIRTIO_SLOTS)
                                  ? board.virtio_irq[dma_if.npu_slot]
                                  : 0;
      npu_if.buf = dma_if.npu_buf;
      npu_if.notify = dma_if.npu_notify;
      npu_if.irq_wait = route_irq(source);
      npu_if.slot = dma_if.npu_slot;
      npu_if.status = init::NPU_NO_DEVICE;
      comp_invoke(npu.sentry, bounded(&npu_if));
      if (npu_if.status == init::NPU_OK && capability_is_valid(npu_if.open) &&
          capability_is_valid(npu_if.close) && capability_is_valid(npu_if.rpc)) {
        publish("npu.open", npu_if.open);
        publish("npu.close", npu_if.close);
        publish("npu.rpc", npu_if.rpc);
      }
    }
  }

  // =========================================================================
  // 9. `shell`
  // =========================================================================
  // The shell's manifest asks for its own quotas -- the VM it lives on, the
  // thread memory it and its workers run on, and its CPU bandwidth (most of
  // the machine, shell.cpp SHELL_BUDGET_US, as an ADMIN node so it can
  // sub-divide it for its own threads) -- the root disk quota, `/home`,
  // `/apps` and read-only `/bin`. `init` exits in a moment and scrubs its own
  // table (step 11), so the shell is their long-lived holder. All of it is
  // granted by `Launcher::grant` as the image starts; what is left here is
  // its one-time setup and its thread.
  // All services are started; nobody else gets `naming.publish`.
  L.unoffer("naming.publish");
  const Started shell = L.start_file("shell.bin");
  const uint64_t timebase_hz = board.timebase_hz;
  Capability hz_cap = capability_and_perms(
      capability_set_bounds(
          reinterpret_cast<Capability>(const_cast<uint64_t*>(&timebase_hz)),
          sizeof(timebase_hz)),
      perms::Load);
  if (capability_is_valid(shell.sentry)) {
    comp_invoke(shell.sentry, hz_cap);
  }

  // The shell's initial thread: paid from the shell's own thread memory and
  // registered under its own `quota_sched` node, both of them its grants
  // above. It starts with no argument -- the call with the timebase was the
  // one-time setup -- and the scheduler runs it once `init` has exited and
  // the kernel starts driving the dispatcher.
  Capability shell_thread = nullptr;
  if (capability_is_valid(shell.sentry) &&
      capability_is_valid(L.shell_t_quota)) {
    shell_thread = thread_create(L.shell_t_quota, 64 * 1024, shell.sentry,
                                 nullptr);
  }
  if (capability_is_valid(shell_thread) &&
      capability_is_valid(sched_thread_register) &&
      capability_is_valid(L.shell_sched_quota)) {
    const int64_t tid = ::signetos::user::invoke<int64_t>(
        invoke, sched_thread_register, shell_thread, L.shell_sched_quota);
    if (tid <= 0) {
      say("[init]     WARNING: sched.thread_register(shell) failed\n");
    }
  } else {
    say("[init]     WARNING: no shell thread or no scheduler; nothing to "
        "dispatch\n");
    sched_run = nullptr;  // nothing to dispatch: let the kernel return
  }

  // -------------------------------------------------------------------------
  // Paging
  // -------------------------------------------------------------------------
  // If `blk` found swap: the pager's thread, on a node of its own (blk.cpp,
  // PAGING), then paging on. Nothing started above is pageable (`start`), as
  // none of it may be (vm.hpp, PAGING, WHAT MUST NOT WAIT).
#if defined(SIGNETOS_PAGING)
  if (blk_if.swap_pages != 0) {
    init::ManifestEntry node;
    zero_bytes(&node, sizeof(node));
    node.kind = init::MANIFEST_QUOTA_SCHED;
    node.amount = 25'000;  // budget, us
    node.count = 100'000;  // period, us
    const Capability pager_quota = L.tmem_quota(64 * 1024);
    const Capability pager_node = L.sched_node(node);
    Capability pager_futex = nullptr;
    using FnSetup = decltype(&sys_page_setup);
    const bool ready =
        capability_is_valid(pager_quota) && capability_is_valid(pager_node) &&
        capability_is_valid(sched_thread_register) &&
        syscall::call<FnSetup>(invoke, gate_page_setup, L.mem_quota,
                               static_cast<size_t>(blk_if.swap_pages),
                               bounded(&pager_futex)) ==
            static_cast<uint64_t>(Status::Ok);
    const Capability pager =
        ready ? thread_create(pager_quota, 32 * 1024, blk_if.paging,
                              pager_futex)
              : nullptr;
    const bool on =
        ready && capability_is_valid(pager) &&
        ::signetos::user::invoke<int64_t>(invoke, sched_thread_register, pager,
                                          pager_node) > 0;
    if (on) {
      L.say_dec("[init]     Paging on: ",
                blk_if.swap_pages * vm::PAGE_SIZE / (1024 * 1024),
                " MiB of swap\n");
    } else {
      say("[init]     WARNING: paging is off; all memory stays in RAM\n");
    }
  }
#endif

  // =========================================================================
  // 10. Hand the scheduler's dispatcher entry to the kernel and scrub `init`
  // =========================================================================
  // Read back and cleared by the kernel once this thread exits
  // (`kernel/init.cpp` step 6). Every other slot in `init`'s table and static
  // scratch buffers is wiped before exiting.
  say("[init]     All core compartments provisioned and verified.\n");

  const size_t total_slots =
      capability_get_length(reinterpret_cast<Capability>(rw)) /
      sizeof(Capability);
  for (size_t s = compartment::RW_SLOT_SEED_BASE; s < total_slots; ++s) {
    rw[s] = nullptr;
  }
  rw[init::RW_SLOT_SCHED_RUN] = sched_run;
  zero_bytes(&s_launcher, sizeof(s_launcher));
  zero_bytes(&s_seeds[0], sizeof(s_seeds));

  thread_exit(0);
  return 0;
}

}  // namespace signetos::user
