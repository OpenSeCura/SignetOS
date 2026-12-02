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
 * shell.cpp - SignetOS Initial User Shell Compartment
 *
 * Receives application-level VM and thread-memory sub-quotas plus service
 * sentries from `init`; the shell's thread starts with its `quota_sched`
 * handle as the argument.
 *
 * Two ways in:
 *   compartment_main(timebase) `init`, once, before the shell's thread first
 *                              runs: records the timer frequency.
 *   compartment_main(nullptr)  the shell's own thread, dispatched by the
 *                              scheduler. A console on the UART.
 *
 * CONSOLE
 *   The shell waits for keystrokes without spending a cycle on it:
 *   `uart.read` sleeps in the scheduler until the UART interrupts (sched.cpp,
 *   DEVICE INTERRUPTS) and hands over what was typed. Commands:
 *     help       list commands
 *     ls [dir], cat, write, append, mkdir, rm, mv, freeze, df
 *                files (FILES below)
 *     run <prog> [<request>=<path> ...] [args], link, unlink, quota
 *                programs from /bin (Programs below, launch.hpp)
 *     pagetest [fill <MiB>]
 *                paging self-test (PAGE TEST below)
 *     sealtest   compartment-minted sealing self-test: the sealer service,
 *                from the shell and from a program (`run sealtest.bin`)
 *     heapstress [N] [shared] [SCALE] [ITER]
 *                N instances of mstress.bin at once, own heaps or one shared
 *     fpstress [N] [ROUNDS]
 *                N instances of fptest.bin at once: the floating-point
 *                registers across compartment calls and preemption
 *     shutdown   stop the pager and exit. Nothing is registered after that,
 *                so the dispatcher exits too and the kernel powers the
 *                machine off.
 *   In a build where `init` could not seed `uart.read` nobody is at the
 *   keyboard: the shell then just exits.
 */

#include "launch.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

uint64_t s_ticks_per_us = 10;  // `time` ticks per us (/cpus timebase-frequency)

// TODO This obviously isn't a real shell or a good shell, it's just enough to
// kind of test some things for now

// --- What the shell asks `init` for (user/manifest.hpp) -----------------------
// Its own quotas: the VM it lives on, thread memory for its programs' threads,
// and its CPU bandwidth -- half the machine, as an ADMIN `quota_sched` node it
// sub-divides for its programs; the kernel entries a console that starts
// threads and runs programs is made of; the services it talks to; and the
// disk quota, /home, /apps (programs' own) and /bin (read-only), all with
// LINK, so that what is in them can be linked for a program (launch.hpp).
#if defined(SIGNETOS_PAGING)
#define SHELL_PAGING_MANIFEST(X)                                               \
  M_SYSCALL(X, SYS_PAGE_TEST, page_test)                                       \
  M_SERVICE_OPT(X, PAGING_STOP, "blk.paging_stop")
#else
#define SHELL_PAGING_MANIFEST(X)
#endif
// The shell's CPU node, which its programs' nodes come out of
// (launch.hpp, BUDGET_MAX_US): what the sweeper's tenth, the network RX
// thread's tenth, and (with paging) the pager's quarter of the machine leave.
#if defined(SIGNETOS_PAGING)
#define SHELL_BUDGET_US 55'000
#else
#define SHELL_BUDGET_US 80'000
#endif
#define SHELL_MANIFEST(X)                                                      \
  M_QUOTA_VM(X, VM_QUOTA)                                                      \
  M_QUOTA_THREAD(X, THREAD_QUOTA, 256ULL * 1024 * 1024)                        \
  M_QUOTA_SCHED(X, SCHED_QUOTA, SHELL_BUDGET_US, 100'000)                      \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)                                      \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)                                  \
  M_SYSCALL(X, SYS_QUOTA_VM_DERIVE, quota_vm_derive)                           \
  M_SYSCALL(X, SYS_QUOTA_VM_DESTROY, quota_vm_destroy)                         \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)                            \
  M_SYSCALL(X, SYS_SENTRY, sentry)                                             \
  M_SYSCALL(X, SYS_COMP_CREATE, compartment_create)                            \
  M_SYSCALL(X, SYS_COMP_DESTROY, compartment_destroy)                          \
  M_SYSCALL(X, SYS_THREAD_CREATE, thread_create)                               \
  M_SYSCALL(X, SYS_THREAD_KILL, thread_kill)                                   \
  M_SYSCALL(X, SYS_REVOKE_QUERY, revoke_query)                                 \
  M_SYSCALL(X, SYS_REVOKE_START, revoke_start)                                 \
  M_SERVICE_OPT(X, SWEEPER_STOP, "sweeper.stop")                               \
  M_SERVICE_OPT(X, NET_STOP, "net.stop")                                       \
  SHELL_PAGING_MANIFEST(X)                                                     \
  M_SERVICE(X, UART_SENTRY, "uart")                                            \
  M_SERVICE_OPT(X, UART_READ, "uart.read")                                     \
  M_SERVICE(X, NAMING_LOOKUP, "naming.lookup")                                 \
  M_QUOTA_DISK(X, DISK, 0, ::signetos::init::FS_ALL, "disk")                   \
  M_DIR(X, HOME, 0, ::signetos::init::FS_ALL | ::signetos::init::FS_LINK,      \
        "home")                                                                \
  M_DIR(X, BIN, 0, ::signetos::init::FS_READ | ::signetos::init::FS_LINK,      \
        "bin")                                                                 \
  M_DIR(X, APPS, 0, ::signetos::init::FS_ALL | ::signetos::init::FS_LINK,      \
        "apps")                                                                \
  M_NET_REACH(X, NET_REACH, 0, ::signetos::init::NET_RIGHT_REACH_ALL, "any")   \
  M_QUOTA_NET(X, NET_QUOTA, 0, ::signetos::init::NET_RIGHT_QUOTA_ALL, 0, 0, 0)
// 3.5 GiB of address space: the shell's own image and tables, its programs'
// scheduler nodes, and -- `run <file>` -- the buffer a program is read into
// plus the VM sub-quota its compartment lives on while it runs (at most
// launch::VM_MAX). A program's thread is paid from THREAD_QUOTA. Freed
// memory stays charged until a sweep reclaims it, so both are sized for many
// programs, not one. A quota is a budget, not memory: on a machine with less
// RAM than a program's quota allows, its allocations are what fail.
SIGNETOS_MANIFEST(SHELL_MANIFEST, 3584ULL * 1024 * 1024)

// Console state. One shell thread, so plain globals.
Capability s_gate_invoke = nullptr;
Capability s_gate_thread_create = nullptr;
Capability s_gate_revoke_query = nullptr;
Capability s_gate_revoke_start = nullptr;
Capability s_uart = nullptr;
Capability s_uart_read = nullptr;
Capability s_vm_quota = nullptr;
Capability s_thread_quota = nullptr;
Capability s_my_quota = nullptr;  // SLOT_SCHED_QUOTA: this compartment's node
Capability s_sched_derive = nullptr;
Capability s_sched_destroy = nullptr;
Capability s_sched_query = nullptr;
Capability s_sched_register = nullptr;
Capability s_sched_yield = nullptr;
Capability s_sched_block = nullptr;
launch::Starter s_starter{};  // what `run` starts programs with (launch.hpp)

[[maybe_unused]] inline uint64_t now_us() {  // `pagetest`, `heapstress`
  uint64_t t;
  __asm__ volatile("csrr %0, time" : "=r"(t));
  return t / s_ticks_per_us;
}

template <typename T>
Capability bounded(T* p) {
  return capability_set_bounds(reinterpret_cast<Capability>(p), sizeof(T));
}

bool str_eq(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return *a == *b;
}

void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }

void out_dec(const char* prefix, uint64_t value, const char* suffix) {
  print_dec(s_gate_invoke, s_uart, prefix, value, suffix);
}

void yield() { invoke<int64_t>(s_gate_invoke, s_sched_yield); }

// Runs `attempt` until `ok` accepts what it returns, letting what the shell
// freed come back first (launch.hpp).
template <typename Attempt, typename Ok>
auto with_reclaim(Attempt attempt, Ok ok) {
  return launch::with_reclaim(s_starter, attempt, ok);
}

// --- Files: clients of fs.* ----------------------------------------------------

// FILES: paths start at /home, /bin, /apps or /disk (the disk quota); paths
// without a leading '/' are under /home. The disk quota pays for what the
// shell writes. Commands close the handles they open.
struct Root {
  const char* name;
  Capability handle;
};
Root s_roots[] = {{"home", nullptr}, {"bin", nullptr}, {"apps", nullptr},
                  {"disk", nullptr}};
constexpr size_t ROOT_HOME = 0;
constexpr size_t ROOT_BIN = 1;
constexpr size_t ROOT_APPS = 2;
constexpr size_t ROOT_DISK = 3;
Capability s_fs[init::FS_CALLS];  // fs entry points, indexed by FS_CALL_*
bool s_fs_ready = false;

// The sealer's entry points (abi.hpp, "Sealing service"), resolved by name:
// what a program that asks for `seal.*` is granted, and what `sealtest`
// uses. Null if the sealer did not come up; programs that require them are
// then not started.
Capability s_seal_mint = nullptr;
Capability s_seal_derive = nullptr;
Capability s_seal_seal = nullptr;
Capability s_seal_unseal = nullptr;

// The heap service's entries (abi.hpp, "Heap service"), resolved by name:
// for programs that ask for `heap.*`, and for `heapstress shared`. Null if
// the service did not come up; programs that require them are not started.
Capability s_heap_calls[init::HEAP_CALLS];

// The network service: separate reach (access) and quota (budget) handles.
Capability s_net[init::NET_CALLS];
Capability s_net_reach = nullptr;
Capability s_net_quota = nullptr;
bool s_net_ready = false;

// The HTTP policy service (`http.*`), built on `net` and `sealer`.
Capability s_http[init::HTTP_CALLS];
bool s_http_ready = false;

// The paravirtualized NPU service (`npu.*`, optional virtio-serial).
Capability s_npu[init::NPU_CALLS];
bool s_npu_ready = false;

bool s_run_ready = false;

// Buffers that cross into `fs` live here rather than on the (narrowed) stack:
// a chunk of a file for `cat`, a page of a directory for `ls`.
constexpr size_t DATA_MAX = 8192;
alignas(16) uint8_t s_data[DATA_MAX];

// Zeroed memory of the shell's, `bytes` of it at least, or null; for what
// does not fit in `s_data`.
char* alloc_bytes(size_t bytes) {
  using FnAlloc = decltype(&sys_vm_allocate);
  const size_t size = (bytes + vm::PAGE_SIZE - 1) & ~(vm::PAGE_SIZE - 1);
  const Capability memory = with_reclaim(
      [&] {
        return syscall::call<FnAlloc>(s_starter.invoke, s_starter.vm_allocate,
                                      s_starter.self, s_starter.vm_quota, size,
                                      0);
      },
      [](Capability result) { return capability_is_valid(result); });
  return capability_is_valid(memory) ? static_cast<char*>(memory) : nullptr;
}

void free_bytes(char* memory) { launch::release(s_starter, memory); }

// Calls fs entry point `call` (FS_CALL_*).
template <typename R = int64_t, typename... A>
R fs(uint32_t call, A... args) {
  return invoke<R>(s_gate_invoke, s_fs[call], args...);
}

// FS_OK if `handle` is valid, else the error it carries.
int64_t status_of(Capability handle) {
  return capability_is_valid(handle) ? init::FS_OK
                                     : init::cap_error(handle, init::FS_INVALID);
}

Capability region(void* start, size_t length) {
  return capability_set_bounds(reinterpret_cast<Capability>(start), length);
}

// A handle the shell opened, closed when this goes out of scope.
struct ScopedHandle {
  Capability handle = nullptr;
  ~ScopedHandle() {
    if (capability_is_valid(handle)) {
      fs(init::FS_CALL_CLOSE, handle);
    }
  }
};

const char* fs_status_name(int64_t status) {
  return launch::status_name(status);
}

void fs_fail(const char* what, int64_t status) {
  out("[shell]    ");
  out(what);
  out(": ");
  out(fs_status_name(status));
  out("\n");
}

// The root handle `path` starts at, with the rest of the path in `*rest`.
Capability resolve(const char* path, const char** rest) {
  *rest = path;
  if (*path != '/') {
    return s_roots[ROOT_HOME].handle;
  }
  for (const Root& root : s_roots) {
    size_t length = 0;
    while (root.name[length] != '\0' && root.name[length] == path[1 + length]) {
      ++length;
    }
    if (root.name[length] == '\0' &&
        (path[1 + length] == '\0' || path[1 + length] == '/')) {
      *rest = path[1 + length] == '/' ? path + 2 + length : path + 1 + length;
      return root.handle;
    }
  }
  return nullptr;
}

// Opens `path` with `rights`, paid for by the shell's memory quota.
int64_t open_path(const char* path, uint32_t rights, Capability* handle) {
  const char* rest = nullptr;
  const Capability from = resolve(path, &rest);
  if (from == nullptr) {
    return init::FS_NOT_FOUND;
  }
  *handle = fs<Capability>(init::FS_CALL_OPEN, from, ro_str(rest), rights,
                           s_vm_quota);
  return status_of(*handle);
}

// Creates a file (or a directory with FS_CREATE_DIR), paid by the disk quota.
int64_t create_path(const char* path, uint32_t flags, Capability* handle) {
  const char* rest = nullptr;
  const Capability dir = resolve(path, &rest);
  if (dir == nullptr) {
    return init::FS_NOT_FOUND;
  }
  *handle = fs<Capability>(init::FS_CALL_CREATE, dir, ro_str(rest),
                           s_roots[ROOT_DISK].handle, flags, s_vm_quota);
  return status_of(*handle);
}

// --- File commands -------------------------------------------------------------

// Splits `line` at the first blank: returns the first word (NUL-terminated in
// place) and leaves `*rest` on the remainder, leading blanks skipped.
char* first_word(char* line, char** rest) {
  while (*line == ' ') {
    ++line;
  }
  char* word = line;
  while (*line != '\0' && *line != ' ') {
    ++line;
  }
  if (*line != '\0') {
    *line++ = '\0';
    while (*line == ' ') {
      ++line;
    }
  }
  *rest = line;
  return word;
}

bool fs_available() {
  if (!s_fs_ready) {
    out("[shell]    no file system available\n");
  }
  return s_fs_ready;
}

// `ls /` lists the roots, `ls /disk` the quotas; the default is /home. A
// buffer-full of entries at a time, until fs has given them all.
void cmd_ls(const char* path) {
  if (!fs_available()) {
    return;
  }
  if (str_eq(path, "/")) {
    for (const Root& root : s_roots) {
      out("  ");
      out(root.name);
      out("/\n");
    }
    return;
  }
  const char* rest = nullptr;
  const Capability from = resolve(path, &rest);
  char* buf = reinterpret_cast<char*>(s_data);
  uint64_t bytes = DATA_MAX;
  char* big = nullptr;  // for an entry whose name does not fit in `s_data`
  uint64_t total = 0;
  int64_t status = from == nullptr ? init::FS_NOT_FOUND : init::FS_OK;
  while (status == init::FS_OK) {
    const int64_t count = fs(init::FS_CALL_LIST, from, ro_str(rest),
                             region(buf, bytes), bytes, total);
    if (count == init::FS_TOO_LARGE) {  // fs wrote what the entry needs
      bytes = init::fs_dir_entry_bytes(
          reinterpret_cast<const init::FsDirEntry*>(buf)->name_length);
      free_bytes(big);
      big = alloc_bytes(bytes);
      buf = big;
      status = big == nullptr ? init::FS_NO_MEMORY : init::FS_OK;
      continue;
    }
    if (count <= 0) {
      status = count;
      break;
    }
    const char* at = buf;
    for (int64_t i = 0; i < count; ++i) {
      const auto& entry = *reinterpret_cast<const init::FsDirEntry*>(at);
      out("  ");
      out(at + sizeof(init::FsDirEntry));
      if ((entry.flags & init::FS_ENTRY_DIR) != 0) {
        out("/");
      } else if ((entry.flags & init::FS_ENTRY_LINK) != 0) {
        out("  link");
      } else if ((entry.flags & init::FS_ENTRY_QUOTA) != 0) {
        out_dec("  quota of ", entry.size, " bytes");
      } else {
        out_dec("  ", entry.size, " bytes");
      }
      out((entry.flags & init::FS_ENTRY_FROZEN) != 0 ? " (frozen)\n" : "\n");
      at += init::fs_dir_entry_bytes(entry.name_length);
    }
    total += static_cast<uint64_t>(count);
  }
  free_bytes(big);
  if (status != init::FS_OK) {
    fs_fail("ls", status);
    return;
  }
  out_dec("[shell]    ", total, " entries\n");
}

void cmd_mkdir(const char* path) {
  if (!fs_available()) {
    return;
  }
  if (*path == '\0') {
    out("[shell]    usage: mkdir <dir>\n");
    return;
  }
  ScopedHandle dir;
  const int64_t status = create_path(path, init::FS_CREATE_DIR, &dir.handle);
  if (status != init::FS_OK) {
    fs_fail("mkdir", status);
  }
}

void cmd_cat(const char* path) {
  if (!fs_available()) {
    return;
  }
  if (*path == '\0') {
    out("[shell]    usage: cat <file>\n");
    return;
  }
  ScopedHandle file;
  int64_t status = open_path(path, init::FS_READ, &file.handle);
  for (uint64_t offset = 0; status == init::FS_OK;) {
    const int64_t bytes_read =
        fs(init::FS_CALL_READ, file.handle, region(s_data, DATA_MAX - 1),
           offset, uint64_t{DATA_MAX - 1});
    if (bytes_read <= 0) {
      status = bytes_read;
      break;
    }
    s_data[bytes_read] = '\0';
    out(reinterpret_cast<const char*>(s_data));
    offset += static_cast<uint64_t>(bytes_read);
  }
  if (status != init::FS_OK) {
    fs_fail("cat", status);
  }
}

// `write` replaces the file with a line of text; `append` adds the line. The
// text is written from the command line itself, its NUL made the newline.
void cmd_write(const char* path, char* text, bool append) {
  if (!fs_available()) {
    return;
  }
  if (*path == '\0') {
    out(append ? "[shell]    usage: append <file> <text>\n"
               : "[shell]    usage: write <file> <text>\n");
    return;
  }
  ScopedHandle file;
  int64_t status =
      open_path(path, append ? init::FS_ADD : init::FS_CHANGE, &file.handle);
  if (status == init::FS_OK && !append) {
    // a new one takes its place
    status = fs(init::FS_CALL_REMOVE, file.handle, ro_str(""));
    status = status == init::FS_OK ? init::FS_NOT_FOUND : status;
  }
  ScopedHandle created;
  if (status == init::FS_NOT_FOUND) {
    status = create_path(path, 0, &created.handle);
  }
  size_t length = 0;
  while (text[length] != '\0') {
    ++length;
  }
  text[length++] = '\n';
  const int64_t written =
      status != init::FS_OK
          ? status
          : fs(init::FS_CALL_WRITE,
               capability_is_valid(created.handle) ? created.handle
                                                   : file.handle,
               region(text, length), init::FS_APPEND, uint64_t{length},
               s_roots[ROOT_DISK].handle);
  text[length - 1] = '\0';
  if (written < 0) {
    fs_fail(append ? "append" : "write", written);
  } else {
    out_dec("[shell]    ", static_cast<uint64_t>(written), " bytes written\n");
  }
}

// True for the shell's roots ("/home", "/apps", ...), which rm and mv refuse.
bool is_root(const char* path) {
  const char* rest = nullptr;
  return resolve(path, &rest) != nullptr && *rest == '\0';
}

// Removes a file, a directory and its contents, a quota, or a link (not what
// it names).
void cmd_rm(const char* path) {
  if (!fs_available()) {
    return;
  }
  if (*path == '\0' || is_root(path)) {
    out("[shell]    usage: rm <path>, not one of the shell's roots\n");
    return;
  }
  const char* rest = nullptr;
  const Capability from = resolve(path, &rest);
  const int64_t status = from == nullptr
                             ? init::FS_NOT_FOUND
                             : fs(init::FS_CALL_REMOVE, from, ro_str(rest));
  if (status != init::FS_OK) {
    fs_fail("rm", status);
  }
}

void cmd_mv(const char* from, const char* to) {
  if (!fs_available()) {
    return;
  }
  if (*from == '\0' || *to == '\0' || is_root(from)) {
    out("[shell]    usage: mv <from> <to>, not one of the shell's roots\n");
    return;
  }
  const char* from_rest = nullptr;
  const Capability from_dir = resolve(from, &from_rest);
  const char* rest = nullptr;
  const Capability dir = resolve(to, &rest);
  // The disk quota pays for a long new name (fs.move, abi.hpp).
  const int64_t status =
      from_dir == nullptr || dir == nullptr
          ? init::FS_NOT_FOUND
          : fs(init::FS_CALL_MOVE, from_dir, ro_str(from_rest), dir,
               ro_str(rest), s_roots[ROOT_DISK].handle);
  if (status != init::FS_OK) {
    fs_fail("mv", status);
  }
}

void cmd_freeze(const char* path) {
  if (!fs_available()) {
    return;
  }
  ScopedHandle file;
  int64_t status = open_path(path, init::FS_CHANGE, &file.handle);
  if (status == init::FS_OK) {
    status = fs(init::FS_CALL_FREEZE, file.handle);
  }
  if (status != init::FS_OK) {
    fs_fail("freeze", status);
  }
}

void cmd_df() {
  if (!fs_available()) {
    return;
  }
  init::FsStat stat{};
  const int64_t status =
      fs(init::FS_CALL_STAT, s_roots[ROOT_DISK].handle, bounded(&stat));
  if (status != init::FS_OK) {
    fs_fail("df", status);
    return;
  }
  out_dec("[shell]    disk quota: ", stat.used / 1024, " KiB used of ");
  out_dec("", stat.size / 1024, " KiB (quotas made out of it count as used)\n");
}

// What `quota` pays for, or ~0 if it cannot be asked.
uint64_t quota_used(Capability quota) {
  init::FsStat stat{};
  return fs(init::FS_CALL_STAT, quota, bounded(&stat)) == init::FS_OK
             ? stat.used
             : ~uint64_t{0};
}

// `quotatest`: disk quota accounting, close-and-drain, fs.pay, ancestor
// writes, and table growth, checked against the disk quota. Leaves the disk
// as it was.
void cmd_quotatest() {
  if (!fs_available()) {
    return;
  }
  constexpr uint64_t LIMIT = 64 * 1024;
  constexpr uint64_t BLOCK = init::FS_BLOCK_BYTES;
  // What a quota costs the quota it is made out of.
  constexpr uint64_t QUOTA_COST = LIMIT + init::FS_QUOTA_COST;
  constexpr uint64_t FILE_COST = init::FS_ENTRY_COST + BLOCK;
  static const char TAKEN[] = "quotatest.taken";
  static const char LEFT[] = "quotatest.left";
  const Capability disk = s_roots[ROOT_DISK].handle;
  const Capability home = s_roots[ROOT_HOME].handle;
  const Capability no_name = nullptr;
  uint32_t failed = 0;
  auto check = [&](bool ok, const char* what) {
    out(ok ? "[quotatest] ok:   " : "[quotatest] FAIL: ");
    out(what);
    out("\n");
    failed += ok ? 0 : 1;
  };
  char text[] = "kept\n";
  const uint64_t length = sizeof(text) - 1;
  // A file `name` in /home that `payer` pays for, with a line in it.
  auto make_file = [&](const char* name, Capability payer, Capability* file) {
    *file = fs<Capability>(init::FS_CALL_CREATE, home, ro_str(name), payer, 0u,
                           s_vm_quota);
    return status_of(*file) == init::FS_OK &&
           fs(init::FS_CALL_WRITE, *file, region(text, length), init::FS_APPEND,
              length, payer) == static_cast<int64_t>(length);
  };
  fs(init::FS_CALL_REMOVE, home, ro_str(TAKEN));  // any a failed run left
  fs(init::FS_CALL_REMOVE, home, ro_str(LEFT));
  const uint64_t before = quota_used(disk);

  // Two temporary quotas out of the disk quota.
  const Capability temp = fs<Capability>(init::FS_CALL_QUOTA, disk, no_name,
                                         LIMIT, s_vm_quota);
  const Capability other = fs<Capability>(init::FS_CALL_QUOTA, disk, no_name,
                                          LIMIT, s_vm_quota);
  check(status_of(temp) == init::FS_OK && status_of(other) == init::FS_OK,
        "fs.quota with no name makes a quota");
  check(quota_used(disk) == before + 2 * QUOTA_COST,
        "the disk quota pays the limit and a record for each");
  const Capability named = fs<Capability>(init::FS_CALL_QUOTA, temp,
                                          ro_str("part"), BLOCK, s_vm_quota);
  check(status_of(named) == init::FS_BAD_REQUEST,
        "no named quota out of a temporary one");
  if (capability_is_valid(named)) {
    fs(init::FS_CALL_CLOSE, named);
  }

  // Two files the first one pays for.
  ScopedHandle taken;
  ScopedHandle left;
  check(make_file(TAKEN, temp, &taken.handle) &&
            make_file(LEFT, temp, &left.handle),
        "two files the temporary quota pays for");
  check(quota_used(temp) == 2 * FILE_COST,
        "it pays for an entry and a block for each");

  // fs.pay: only a quota above the one that pays.
  check(fs(init::FS_CALL_PAY, taken.handle, other) == init::FS_PERMISSION,
        "fs.pay: a quota beside the payer cannot take a file over");
  check(fs(init::FS_CALL_PAY, taken.handle, disk) == init::FS_OK,
        "fs.pay: the quota the payer was made out of can");
  check(quota_used(temp) == FILE_COST &&
            quota_used(disk) == before + 2 * QUOTA_COST + FILE_COST,
        "the disk quota pays for it, and the temporary one no longer does");
  check(fs(init::FS_CALL_PAY, taken.handle, temp) == init::FS_PERMISSION,
        "fs.pay: a quota below the payer cannot take it back");
  check(fs(init::FS_CALL_WRITE, taken.handle, region(text, length),
           init::FS_APPEND, length, temp) == init::FS_PERMISSION,
        "growing it takes the quota that pays for it now");

  // Closing a temporary quota ends it; what it still pays for is handed up.
  check(fs(init::FS_CALL_CLOSE, temp) == init::FS_OK &&
            fs(init::FS_CALL_CLOSE, other) == init::FS_OK,
        "closing their handles ends them");
  check(quota_used(temp) == ~uint64_t{0}, "a closed handle is dead");
  check(quota_used(disk) == before + 2 * FILE_COST,
        "the disk quota pays for the file left, and has the rest back");
  check(fs(init::FS_CALL_REMOVE, home, ro_str(TAKEN)) == init::FS_OK &&
            fs(init::FS_CALL_REMOVE, home, ro_str(LEFT)) == init::FS_OK &&
            quota_used(disk) == before,
        "removing the files leaves the disk quota as it was");

  // Handles on one quota share its node, in whichever order they close.
  static const char PART[] = "quotatest";
  static const char SHARED[] = "quotatest.shared";
  fs(init::FS_CALL_REMOVE, home, ro_str(SHARED));  // any a failed run left
  fs(init::FS_CALL_REMOVE, disk, ro_str(PART));
  const Capability one = fs<Capability>(init::FS_CALL_QUOTA, disk, ro_str(PART),
                                        LIMIT, s_vm_quota);
  const Capability two = fs<Capability>(init::FS_CALL_OPEN, disk, ro_str(PART),
                                        init::FS_ALL, s_vm_quota);
  ScopedHandle shared;
  check(status_of(one) == init::FS_OK && status_of(two) == init::FS_OK &&
            make_file(SHARED, two, &shared.handle),
        "a named quota opened twice, and a file it pays for");
  check(quota_used(one) == FILE_COST && quota_used(two) == FILE_COST,
        "both handles see what it pays for");
  check(fs(init::FS_CALL_CLOSE, one) == init::FS_OK &&
            quota_used(two) == FILE_COST,
        "closing the first leaves the second with the same sums");
  const Capability three = fs<Capability>(
      init::FS_CALL_OPEN, disk, ro_str(PART), init::FS_ALL, s_vm_quota);
  check(fs(init::FS_CALL_CLOSE, two) == init::FS_OK &&
            quota_used(three) == FILE_COST,
        "and a third, opened since, when the second closes");
  // Removing a non-empty named quota closes it: kills open handles, frees its
  // name immediately, returns unused headroom to the parent, and reclaims it
  // once its last file is gone.
  check(fs(init::FS_CALL_REMOVE, disk, ro_str(PART)) == init::FS_OK &&
            quota_used(three) == ~uint64_t{0},
        "removing a non-empty quota closes it and kills handles on it");
  check(quota_used(disk) == before + FILE_COST + init::FS_QUOTA_COST,
        "unused headroom returns to the parent immediately");
  fs(init::FS_CALL_CLOSE, three);

  // Its name is free immediately: a bigger quota with the same name works,
  // and stale handles on the cleared slot stay dead even when the slot is reused.
  const Capability bigger = fs<Capability>(
      init::FS_CALL_QUOTA, disk, ro_str(PART), 2 * LIMIT, s_vm_quota);
  check(status_of(bigger) == init::FS_OK,
        "the closed quota's name can be reused right away for a bigger one");
  check(fs(init::FS_CALL_REMOVE, disk, ro_str(PART)) == init::FS_OK,
        "removing an empty quota reclaims it immediately");
  const Capability reused = fs<Capability>(
      init::FS_CALL_QUOTA, disk, ro_str(PART), LIMIT, s_vm_quota);
  check(status_of(reused) == init::FS_OK && quota_used(bigger) == ~uint64_t{0},
        "a stale handle stays dead after its quota slot is reused");
  fs(init::FS_CALL_REMOVE, disk, ro_str(PART));
  fs(init::FS_CALL_CLOSE, reused);
  fs(init::FS_CALL_CLOSE, bigger);

  // Renaming a long-named file to another long name under a full quota needs
  // no extra quota headroom.
  static const char LONG_A[] = "quotatest_long_name_first_version";
  static const char LONG_B[] = "quotatest_long_name_second_version";
  fs(init::FS_CALL_REMOVE, home, ro_str(LONG_A));
  fs(init::FS_CALL_REMOVE, home, ro_str(LONG_B));
  const Capability tight = fs<Capability>(
      init::FS_CALL_QUOTA, disk, no_name, init::FS_ENTRY_COST + BLOCK, s_vm_quota);
  ScopedHandle long_f;
  long_f.handle = fs<Capability>(init::FS_CALL_CREATE, home, ro_str(LONG_A),
                                 tight, 0u, s_vm_quota);
  check(status_of(long_f.handle) == init::FS_OK &&
            quota_used(tight) == init::FS_ENTRY_COST + BLOCK &&
            fs(init::FS_CALL_MOVE, home, ro_str(LONG_A), home, ro_str(LONG_B),
               tight) == init::FS_OK &&
            quota_used(tight) == init::FS_ENTRY_COST + BLOCK,
        "renaming a long-named file to another long name works at 0 free bytes");
  fs(init::FS_CALL_REMOVE, home, ro_str(LONG_B));
  fs(init::FS_CALL_CLOSE, tight);

  // Removing the last file billed to the closed quota reclaims it too.
  check(fs(init::FS_CALL_REMOVE, home, ro_str(SHARED)) == init::FS_OK &&
            quota_used(disk) == before,
        "removing the closed quota's file reclaims it and restores disk");

  // Ancestor fs.write (live child and closed child) and fs.pay without
  // double-charging when a parent delegated all its space to a child.
  static const char OUTER[] = "quotatest.outer";
  static const char INNER[] = "quotatest.inner";
  static const char GROW[] = "quotatest.grow";
  fs(init::FS_CALL_REMOVE, home, ro_str(GROW));
  fs(init::FS_CALL_REMOVE, disk, ro_str(OUTER));
  const uint64_t INNER_LIM = 2 * FILE_COST;
  const uint64_t OUTER_LIM = INNER_LIM + init::FS_QUOTA_COST;
  const Capability outer = fs<Capability>(
      init::FS_CALL_QUOTA, disk, ro_str(OUTER), OUTER_LIM, s_vm_quota);
  const Capability inner = fs<Capability>(
      init::FS_CALL_QUOTA, outer, ro_str(INNER), INNER_LIM, s_vm_quota);
  ScopedHandle grow;
  check(status_of(outer) == init::FS_OK && status_of(inner) == init::FS_OK &&
            quota_used(outer) == OUTER_LIM &&
            make_file(GROW, inner, &grow.handle),
        "full outer quota delegates all its space to inner, which creates a file");
  // Ancestor `outer` extends `grow` while `inner` is live -> charges `inner`.
  check(fs(init::FS_CALL_WRITE, grow.handle, region(text, length), BLOCK,
           length, outer) == static_cast<int64_t>(length) &&
            quota_used(inner) == FILE_COST + BLOCK,
        "ancestor fs.write on a live child charges the child");
  // Close `inner` -> unused headroom returns to `outer`, `inner` drains.
  check(fs(init::FS_CALL_REMOVE, outer, ro_str(INNER)) == init::FS_OK &&
            quota_used(outer) == FILE_COST + BLOCK + init::FS_QUOTA_COST,
        "closing inner refunds its unused headroom to outer");
  fs(init::FS_CALL_CLOSE, inner);
  // `outer` takes over `grow` with fs.pay -> no double-charging, `inner` reclaimed.
  check(fs(init::FS_CALL_PAY, grow.handle, outer) == init::FS_OK &&
            quota_used(outer) == FILE_COST + BLOCK,
        "fs.pay from a closed child drains without double-charging and reclaims it");
  // Close `outer` while it still pays for `grow`, then let ancestor `disk`
  // extend `grow` -> `disk` takes over `grow` and reclaims `outer`.
  check(fs(init::FS_CALL_REMOVE, disk, ro_str(OUTER)) == init::FS_OK &&
            quota_used(disk) == before + FILE_COST + BLOCK + init::FS_QUOTA_COST,
        "closing outer leaves it draining");
  fs(init::FS_CALL_CLOSE, outer);
  check(fs(init::FS_CALL_WRITE, grow.handle, region(text, length), 2 * BLOCK,
           length, disk) == static_cast<int64_t>(length) &&
            quota_used(disk) == before + FILE_COST + 2 * BLOCK,
        "ancestor fs.write on a closed quota takes over, extends, and reclaims it");
  check(fs(init::FS_CALL_REMOVE, home, ro_str(GROW)) == init::FS_OK &&
            quota_used(disk) == before,
        "cleaning up leaves disk as it was");

  // More quotas at once than two blocks of the quota table hold: it grows.
  constexpr uint32_t MANY = 2 * 64 + 6;
  static Capability many[MANY];
  uint32_t made = 0;
  for (; made < MANY; ++made) {
    many[made] = fs<Capability>(init::FS_CALL_QUOTA, disk, no_name, BLOCK,
                                s_vm_quota);
    if (status_of(many[made]) != init::FS_OK) {
      break;
    }
  }
  check(made == MANY, "more quotas at once than the quota table had room for");
  check(quota_used(disk) == before + made * (BLOCK + init::FS_QUOTA_COST),
        "each costs its limit and a record");
  for (uint32_t i = 0; i < made; ++i) {
    fs(init::FS_CALL_CLOSE, many[i]);
    many[i] = nullptr;
  }
  check(quota_used(disk) == before,
        "ending them leaves the disk quota as it was");

  // More files than one entry block holds: the entry table grows, and
  // removing the directory refunds every entry cleanly.
  static const char MANY_DIR[] = "quotatest.dir";
  fs(init::FS_CALL_REMOVE, home, ro_str(MANY_DIR));
  constexpr uint32_t MANY_FILES = 40;
  ScopedHandle dir;
  dir.handle = fs<Capability>(init::FS_CALL_CREATE, home, ro_str(MANY_DIR),
                              disk, init::FS_CREATE_DIR, s_vm_quota);
  uint32_t files_made = 0;
  if (status_of(dir.handle) == init::FS_OK) {
    char fname[8] = "f00";
    for (; files_made < MANY_FILES; ++files_made) {
      fname[1] = static_cast<char>('0' + (files_made / 10));
      fname[2] = static_cast<char>('0' + (files_made % 10));
      const Capability fh = fs<Capability>(init::FS_CALL_CREATE, dir.handle,
                                           ro_str(fname), disk, 0u, s_vm_quota);
      if (status_of(fh) != init::FS_OK) break;
      fs(init::FS_CALL_CLOSE, fh);
    }
  }
  check(files_made == MANY_FILES &&
            quota_used(disk) == before + (1 + MANY_FILES) * init::FS_ENTRY_COST,
        "entry table grows past one block and charges each entry");
  check(fs(init::FS_CALL_REMOVE, home, ro_str(MANY_DIR)) == init::FS_OK &&
            quota_used(disk) == before,
        "removing the directory refunds every entry");
  out_dec(failed == 0 ? "[quotatest] PASS, " : "[quotatest] FAILED, ", failed,
          " checks failed\n");
}

// --- Network: clients of net.* -----------------------------------------------

template <typename R = int64_t, typename... A>
R net_call(uint32_t call, A... args) {
  return invoke<R>(s_gate_invoke, s_net[call], args...);
}

struct ScopedNetHandle {
  Capability handle = nullptr;
  ~ScopedNetHandle() {
    if (capability_is_valid(handle)) {
      net_call(init::NET_CALL_CLOSE, handle);
    }
  }
};

void cmd_net() {
  if (!s_net_ready) {
    out("[shell]    no network service\n");
    return;
  }
  init::NetStat rstat{}, qstat{};
  if (net_call(init::NET_CALL_STAT, s_net_reach, bounded(&rstat)) != init::NET_OK ||
      net_call(init::NET_CALL_STAT, s_net_quota, bounded(&qstat)) != init::NET_OK) {
    out("[shell]    net: stat failed\n");
    return;
  }
  char reach_str[init::NET_REACH_STR_MAX];
  init::format_reach(rstat.reach, reach_str);
  out("[shell]    net reach: ");
  out(reach_str);
  out_dec("\n[shell]    net quota: tx ", qstat.tx_used, " / ");
  out_dec("", qstat.tx_limit, " B, rx ");
  out_dec("", qstat.rx_used, " / ");
  out_dec("", qstat.rx_limit, " B, sockets ");
  out_dec("", qstat.sock_used, " / ");
  out_dec("", qstat.sock_limit, "\n");
}

void cmd_nettest() {
  if (!s_net_ready) {
    out("[nettest]  no network service\n");
    return;
  }
  uint32_t failed = 0;
  auto check = [&](bool ok, const char* msg) {
    out(ok ? "[nettest]  ok:   " : "[nettest]  FAIL: ");
    out(msg);
    out("\n");
    if (!ok) failed += 1;
  };
  auto err_of = [](Capability c) {
    return capability_is_valid(c) ? init::NET_OK
                                  : init::cap_error(c, init::NET_INVALID);
  };
  auto qstat_of = [&](Capability q) {
    init::NetStat st{};
    net_call(init::NET_CALL_STAT, q, bounded(&st));
    return st;
  };

  const init::NetStat base = qstat_of(s_net_quota);

  // 1. Strict separation: quota grants zero access; reach cannot pay.
  check(err_of(net_call<Capability>(init::NET_CALL_OPEN, s_net_quota,
                                    s_net_quota, uint64_t{0}, s_vm_quota)) ==
            init::NET_INVALID,
        "NetQuota refused as access handle on net.open");
  check(err_of(net_call<Capability>(init::NET_CALL_CONNECT, s_net_quota,
                                    s_net_quota, uint64_t{0x0a000202},
                                    uint64_t{8080}, s_vm_quota)) ==
            init::NET_INVALID,
        "NetQuota refused as access handle on net.connect");
  check(err_of(net_call<Capability>(init::NET_CALL_OPEN, s_net_reach,
                                    s_net_reach, uint64_t{0}, s_vm_quota)) ==
            init::NET_INVALID,
        "NetReach refused as payer on net.open");
  init::NetQuotaSpec sp1{512, 512, 2, init::NET_RIGHT_QUOTA_ALL, 0};
  check(err_of(net_call<Capability>(init::NET_CALL_QUOTA, s_net_reach,
                                    bounded(&sp1), s_vm_quota)) ==
            init::NET_INVALID,
        "NetReach refused as parent on net.quota");
  init::NetReach dummy = init::reach_any();
  check(err_of(net_call<Capability>(init::NET_CALL_DERIVE, s_net_quota,
                                    bounded(&dummy), init::NET_RIGHT_PAY,
                                    s_vm_quota)) == init::NET_BAD_REQUEST,
        "net.derive on NetQuota refuses a reach");

  // 2. Budget-only quota hierarchy & unused refund.
  ScopedNetHandle q1;
  q1.handle = net_call<Capability>(init::NET_CALL_QUOTA, s_net_quota,
                                   bounded(&sp1), s_vm_quota);
  check(sealing::is_sealed_as(OType::NetQuota, q1.handle), "derive child NetQuota");
  const init::NetStat after_q1 = qstat_of(s_net_quota);
  check(after_q1.tx_used == base.tx_used + 512 &&
            after_q1.rx_used == base.rx_used + 512 &&
            after_q1.sock_used == base.sock_used + 2,
        "child quota reserves tx, rx and sockets from parent");
  init::NetQuotaSpec sp2{256, 256, 1, init::NET_RIGHT_PAY, 0};
  Capability q2 = net_call<Capability>(init::NET_CALL_QUOTA, q1.handle,
                                       bounded(&sp2), s_vm_quota);
  check(sealing::is_sealed_as(OType::NetQuota, q2), "derive pay-only grandchild");
  init::NetQuotaSpec sp_over{300, 0, 0, init::NET_RIGHT_PAY, 0};
  check(err_of(net_call<Capability>(init::NET_CALL_QUOTA, q1.handle,
                                    bounded(&sp_over), s_vm_quota)) ==
            init::NET_QUOTA,
        "over-budget child quota refused");
  init::NetQuotaSpec sp_tiny{64, 64, 1, init::NET_RIGHT_PAY, 0};
  check(err_of(net_call<Capability>(init::NET_CALL_QUOTA, q2,
                                    bounded(&sp_tiny), s_vm_quota)) ==
            init::NET_PERMISSION,
        "pay-only quota (no DERIVE) cannot sub-derive");
  net_call(init::NET_CALL_CLOSE, q1.handle);
  q1.handle = nullptr;
  init::NetStat dead{};
  check(net_call(init::NET_CALL_STAT, q2, bounded(&dead)) == init::NET_INVALID,
        "closing parent quota cascades to grandchild");
  const init::NetStat after_close = qstat_of(s_net_quota);
  check(after_close.tx_used == base.tx_used &&
            after_close.rx_used == base.rx_used &&
            after_close.sock_used == base.sock_used,
        "closing unused quota refunds parent exactly");

  // 3. Monotonic reach narrowing & rights attenuation (AI agent isolation).
  init::NetReach r_tcp{}, r_wide{}, r_udp{};
  init::parse_reach("10.0.2.2/32:8080@49152-65535/tcp", &r_tcp);
  init::parse_reach("10.0.2.0/24:8080@49152-65535/tcp", &r_wide);
  init::parse_reach("10.0.2.2/32:8080@49152-65535/udp", &r_udp);
  ScopedNetHandle h_tcp;
  h_tcp.handle = net_call<Capability>(
      init::NET_CALL_DERIVE, s_net_reach, bounded(&r_tcp),
      init::NET_RIGHT_CLIENT | init::NET_RIGHT_DERIVE, s_vm_quota);
  check(sealing::is_sealed_as(OType::NetReach, h_tcp.handle),
        "narrow NetReach to single TCP endpoint");
  check(err_of(net_call<Capability>(init::NET_CALL_DERIVE, h_tcp.handle,
                                    bounded(&r_wide), init::NET_RIGHT_CLIENT,
                                    s_vm_quota)) == init::NET_REACH,
        "cannot widen IP prefix");
  check(err_of(net_call<Capability>(init::NET_CALL_DERIVE, h_tcp.handle,
                                    bounded(&r_udp), init::NET_RIGHT_CLIENT,
                                    s_vm_quota)) == init::NET_REACH,
        "cannot widen protocol mask");
  check(err_of(net_call<Capability>(init::NET_CALL_LISTEN, h_tcp.handle,
                                    s_net_quota, uint64_t{50000}, s_vm_quota)) ==
            init::NET_PERMISSION,
        "client-only reach cannot listen");
  ScopedNetHandle h_leaf;
  h_leaf.handle = net_call<Capability>(init::NET_CALL_DERIVE, h_tcp.handle,
                                       nullptr, init::NET_RIGHT_CONNECT | init::NET_RIGHT_RECV,
                                       s_vm_quota);
  check(err_of(net_call<Capability>(init::NET_CALL_DERIVE, h_leaf.handle,
                                    nullptr, init::NET_RIGHT_RECV, s_vm_quota)) ==
            init::NET_PERMISSION,
        "reach without DERIVE cannot sub-delegate");

  // 4. Independent composition + attenuated socket handles + tombstone quota.
  init::NetQuotaSpec sp_shared{1024, 1024, 2, init::NET_RIGHT_PAY, 0};
  ScopedNetHandle q_shared;
  q_shared.handle = net_call<Capability>(init::NET_CALL_QUOTA, s_net_quota,
                                         bounded(&sp_shared), s_vm_quota);
  init::NetReach ra{}, rb{}, rpin{};
  init::parse_reach("10.0.2.2/32:5555-5556@50001/udp", &ra);
  init::parse_reach("10.0.2.2/32:5555-5556@50002/udp", &rb);
  init::parse_reach("10.0.2.2/32:5555@50001/udp", &rpin);
  ScopedNetHandle ha, hb;
  ha.handle = net_call<Capability>(
      init::NET_CALL_DERIVE, s_net_reach, bounded(&ra),
      init::NET_RIGHT_SERVER | init::NET_RIGHT_DERIVE, s_vm_quota);
  hb.handle = net_call<Capability>(init::NET_CALL_DERIVE, s_net_reach,
                                   bounded(&rb), init::NET_RIGHT_SERVER, s_vm_quota);
  Capability sa = net_call<Capability>(init::NET_CALL_OPEN, ha.handle,
                                       q_shared.handle, uint64_t{50001}, s_vm_quota);
  Capability sb = net_call<Capability>(init::NET_CALL_OPEN, hb.handle,
                                       q_shared.handle, uint64_t{50002}, s_vm_quota);
  check(sealing::is_sealed_as(OType::NetSocket, sa) &&
            sealing::is_sealed_as(OType::NetSocket, sb),
        "one NetQuota funds sockets on two distinct NetReaches");
  check(err_of(net_call<Capability>(init::NET_CALL_OPEN, ha.handle,
                                    q_shared.handle, uint64_t{50001}, s_vm_quota)) ==
            init::NET_QUOTA,
        "3rd socket rejected by 2-socket budget");

  // Attenuate socket: recv-only (anti-exfiltration) and pinned send-only (anti-injection).
  char msg[8] = "hi";
  Capability msg_ro = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(msg), 2), perms::Load);
  Capability msg_rw = capability_set_bounds(reinterpret_cast<Capability>(msg), 2);
  Capability s_ro = net_call<Capability>(init::NET_CALL_DERIVE, sa, nullptr,
                                         init::NET_RIGHT_RECV, s_vm_quota);
  check(sealing::is_sealed_as(OType::NetSocket, s_ro),
        "derive recv-only NetSocket handle");
  check(net_call(init::NET_CALL_SENDTO, s_ro, msg_ro, uint64_t{2},
                 uint64_t{0x0a000202}, uint64_t{5555}) == init::NET_PERMISSION,
        "recv-only socket handle blocks sendto");
  check(net_call(init::NET_CALL_CLOSE, s_ro) == init::NET_OK &&
            net_call(init::NET_CALL_STAT, s_ro, bounded(&dead)) == init::NET_INVALID &&
            net_call(init::NET_CALL_STAT, sa, bounded(&dead)) == init::NET_OK,
        "closing attenuated socket handle leaves parent socket alive");

  Capability s_wo = net_call<Capability>(init::NET_CALL_DERIVE, sa, bounded(&rpin),
                                         init::NET_RIGHT_SEND, s_vm_quota);
  check(sealing::is_sealed_as(OType::NetSocket, s_wo),
        "derive destination-pinned send-only NetSocket handle");
  check(net_call(init::NET_CALL_RECVFROM, s_wo, msg_rw, uint64_t{2}, nullptr,
                 uint64_t{1000}) == init::NET_PERMISSION,
        "send-only socket handle blocks recvfrom");
  check(net_call(init::NET_CALL_SENDTO, s_wo, msg_ro, uint64_t{2},
                 uint64_t{0x0a000202}, uint64_t{5556}) == init::NET_REACH,
        "pinned socket handle blocks other port (5556)");
  check(net_call(init::NET_CALL_SENDTO, s_wo, msg_ro, uint64_t{2},
                 uint64_t{0x0a000203}, uint64_t{5555}) == init::NET_REACH,
        "pinned socket handle blocks other IP");

  // Close quota while sockets are live: tombstone blocks further spending!
  net_call(init::NET_CALL_CLOSE, q_shared.handle);
  q_shared.handle = nullptr;
  check(net_call(init::NET_CALL_SENDTO, s_wo, msg_ro, uint64_t{2},
                 uint64_t{0x0a000202}, uint64_t{5555}) == init::NET_QUOTA,
        "closing quota immediately blocks further sends on its sockets");

  // Instant hierarchical revocation via closing reach handles.
  net_call(init::NET_CALL_CLOSE, ha.handle);
  ha.handle = nullptr;
  check(net_call(init::NET_CALL_STAT, sa, bounded(&dead)) == init::NET_INVALID &&
            net_call(init::NET_CALL_STAT, s_wo, bounded(&dead)) == init::NET_INVALID,
        "closing NetReach immediately revokes its sockets and child handles");
  net_call(init::NET_CALL_CLOSE, hb.handle);
  hb.handle = nullptr;
  // 5. Shared app ring security: data-only view, rights/reach/quota checks,
  //    hostile index corruption, and instant revocation on close.
  {
    init::NetQuotaSpec sp_ring{4096, 4096, 3, init::NET_RIGHT_PAY, 0};
    ScopedNetHandle qr;
    qr.handle = net_call<Capability>(init::NET_CALL_QUOTA, s_net_quota,
                                     bounded(&sp_ring), s_vm_quota);
    init::NetReach rr{}, r_pin{}, r_tcp_l{};
    init::parse_reach("10.0.2.2/32:5555-5556@50010/udp", &rr);
    init::parse_reach("10.0.2.2/32:5555@50010/udp", &r_pin);
    init::parse_reach("10.0.2.2/32:0-65535@50011/tcp", &r_tcp_l);
    ScopedNetHandle hr, h_tcp_l;
    hr.handle = net_call<Capability>(
        init::NET_CALL_DERIVE, s_net_reach, bounded(&rr),
        init::NET_RIGHT_SERVER | init::NET_RIGHT_DERIVE, s_vm_quota);
    h_tcp_l.handle = net_call<Capability>(
        init::NET_CALL_DERIVE, s_net_reach, bounded(&r_tcp_l),
        init::NET_RIGHT_SERVER, s_vm_quota);
    Capability s_udp = net_call<Capability>(init::NET_CALL_OPEN, hr.handle,
                                            qr.handle, uint64_t{50010}, s_vm_quota);
    Capability s_lis = net_call<Capability>(init::NET_CALL_LISTEN, h_tcp_l.handle,
                                            qr.handle, uint64_t{50011}, s_vm_quota);
    check(err_of(net_call<Capability>(init::NET_CALL_RING, s_lis, s_vm_quota)) ==
              init::NET_BAD_REQUEST,
          "net.ring refuses TCP listener socket");
    check(err_of(net_call<Capability>(init::NET_CALL_RING, qr.handle, s_vm_quota)) ==
              init::NET_INVALID,
          "net.ring refuses non-socket handle");

    Capability s_ro2 = net_call<Capability>(init::NET_CALL_DERIVE, s_udp, nullptr,
                                            init::NET_RIGHT_RECV, s_vm_quota);
    Capability s_pin = net_call<Capability>(init::NET_CALL_DERIVE, s_udp, bounded(&r_pin),
                                            init::NET_RIGHT_SEND, s_vm_quota);
    Capability ring_ro_cap = net_call<Capability>(init::NET_CALL_RING, s_ro2, s_vm_quota);
    Capability ring_pin_cap = net_call<Capability>(init::NET_CALL_RING, s_pin, s_vm_quota);
    const bool caps_ok = capability_is_valid(ring_ro_cap) &&
                         capability_is_valid(ring_pin_cap);
    check(caps_ok, "net.ring allocates per-handle shared rings");
    if (caps_ok) {
      const bool data_only =
          capability_has_perms(ring_pin_cap, perms::Load | perms::Store) &&
          !capability_has_perms(ring_pin_cap, perms::LoadCapability) &&
          !capability_has_perms(ring_pin_cap, perms::StoreCapability);
      check(data_only, "shared ring capability is strictly data-only (no caps)");
      check(err_of(net_call<Capability>(init::NET_CALL_RING, s_pin, s_vm_quota)) ==
                init::NET_BUSY,
            "second net.ring on same handle refused");

      auto* ring_ro = static_cast<init::NetRing*>(ring_ro_cap);
      ring_ro->tx[0].ip = 0x0a000202;
      ring_ro->tx[0].port = 5555;
      ring_ro->tx[0].len = 2;
      ring_ro->tx[0].data[0] = 'a';
      ring_ro->tx[0].data[1] = 'b';
      __atomic_store_n(&ring_ro->tx_prod, uint32_t{1}, __ATOMIC_RELEASE);
      net_call(init::NET_CALL_RING_SYNC, s_ro2, uint64_t{0});
      check(ring_ro->tx[0].status == init::NET_PERMISSION,
            "recv-only ring rejects TX slot with NET_PERMISSION");

      auto* ring_pin = static_cast<init::NetRing*>(ring_pin_cap);
      // Slot 0: disallowed port (5556); Slot 1: oversized len.
      ring_pin->tx[0].ip = 0x0a000202;
      ring_pin->tx[0].port = 5556;
      ring_pin->tx[0].len = 4;
      ring_pin->tx[1].ip = 0x0a000202;
      ring_pin->tx[1].port = 5555;
      ring_pin->tx[1].len = init::NET_RING_DATA_MAX + 1;
      __atomic_store_n(&ring_pin->tx_prod, uint32_t{2}, __ATOMIC_RELEASE);
      net_call(init::NET_CALL_RING_SYNC, s_pin, uint64_t{0});
      check(ring_pin->tx[0].status == init::NET_REACH &&
                ring_pin->tx[1].status == init::NET_TOO_LARGE,
            "pinned ring enforces reach and max length per slot");

      // Hostile index corruption: bogus tx_prod / tx_cons / rx_cons must stay bounded.
      __atomic_store_n(&ring_pin->tx_cons, uint32_t{0xdeadbeefu}, __ATOMIC_RELEASE);
      __atomic_store_n(&ring_pin->rx_cons, uint32_t{0x12345678u}, __ATOMIC_RELEASE);
      for (size_t i = 0; i < init::NET_RING_SLOTS; ++i) {
        ring_pin->tx[i].ip = 0x0a000202;
        ring_pin->tx[i].port = 5556;  // blocked by reach -> fast rejection
        ring_pin->tx[i].len = 1;
      }
      __atomic_store_n(&ring_pin->tx_prod, uint32_t{0x7ffffffeu}, __ATOMIC_RELEASE);
      const int64_t synced = net_call(init::NET_CALL_RING_SYNC, s_pin, uint64_t{0});
      check(synced == static_cast<int64_t>(init::NET_RING_SLOTS) &&
                ring_pin->tx_cons == 2 + init::NET_RING_SLOTS,
            "hostile ring indices stay bounded and use net's private tx_cons");

      // Revoking handle immediately invalidates ring_sync.
      net_call(init::NET_CALL_CLOSE, s_pin);
      check(net_call(init::NET_CALL_RING_SYNC, s_pin, uint64_t{0}) == init::NET_INVALID,
            "closing socket handle immediately revokes ring_sync");
    }
    net_call(init::NET_CALL_CLOSE, hr.handle);
    hr.handle = nullptr;
    net_call(init::NET_CALL_CLOSE, h_tcp_l.handle);
    h_tcp_l.handle = nullptr;
    net_call(init::NET_CALL_CLOSE, qr.handle);
    qr.handle = nullptr;
  }

  // 6. Randomized ephemeral port allocation (not sequential).
  {
    init::NetQuotaSpec sp_ep{4096, 4096, 4, init::NET_RIGHT_PAY, 0};
    ScopedNetHandle q_ep, r_ep;
    q_ep.handle = net_call<Capability>(init::NET_CALL_QUOTA, s_net_quota,
                                       bounded(&sp_ep), s_vm_quota);
    init::NetReach re{};
    init::parse_reach("10.0.2.2/32:5555@1-65535/udp", &re);
    r_ep.handle = net_call<Capability>(init::NET_CALL_DERIVE, s_net_reach,
                                       bounded(&re), init::NET_RIGHT_CLIENT,
                                       s_vm_quota);
    uint16_t ports[4] = {0, 0, 0, 0};
    bool ok_open = true;
    for (int i = 0; i < 4; ++i) {
      Capability s = net_call<Capability>(init::NET_CALL_OPEN, r_ep.handle,
                                          q_ep.handle, uint64_t{0}, s_vm_quota);
      init::NetStat st{};
      if (!sealing::is_sealed_as(OType::NetSocket, s) ||
          net_call(init::NET_CALL_STAT, s, bounded(&st)) != init::NET_OK) {
        ok_open = false;
      } else {
        ports[i] = st.local_port;
      }
    }
    const bool seq = (ports[1] == ports[0] + 1) && (ports[2] == ports[1] + 1) &&
                     (ports[3] == ports[2] + 1);
    check(ok_open && !seq, "ephemeral ports are not allocated sequentially");
    net_call(init::NET_CALL_CLOSE, r_ep.handle);
    r_ep.handle = nullptr;
    net_call(init::NET_CALL_CLOSE, q_ep.handle);
    q_ep.handle = nullptr;
  }

  const init::NetStat end = qstat_of(s_net_quota);
  check(end.tx_used == base.tx_used && end.rx_used == base.rx_used &&
            end.sock_used == base.sock_used,
        "all budgets and tombstones reclaimed cleanly");

  out_dec(failed == 0 ? "[nettest]  PASS, " : "[nettest]  FAILED, ", failed,
          " checks failed\n");
}

template <typename R = int64_t, typename... A>
R http_call(uint32_t call, A... args) {
  return invoke<R>(s_gate_invoke, s_http[call], args...);
}

void cmd_httptest(char* args) {
  if (!s_http_ready || !s_net_ready) {
    out("[httptest] http or net service unavailable\n");
    return;
  }
  uint32_t live_port = 0;
  char* rest = nullptr;
  const char* port_arg = first_word(args, &rest);
  if (*port_arg != '\0') {
    uint64_t v = 0;
    for (const char* p = port_arg; *p != '\0'; ++p) {
      if (*p < '0' || *p > '9') { v = 0; break; }
      v = v * 10 + static_cast<uint64_t>(*p - '0');
    }
    if (v >= 1 && v <= 65535) live_port = static_cast<uint32_t>(v);
  }

  auto zero_mem = [](void* p, size_t n) {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
  };
  auto copy_str = [](char* dst, size_t cap, const char* src) {
    size_t i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i) dst[i] = src[i];
    dst[i] = '\0';
  };
  auto err_of = [](Capability c) {
    return capability_is_valid(c) ? init::HTTP_OK
                                  : init::cap_error(c, init::HTTP_INVALID);
  };
  auto has_substr = [](const char* buf, size_t len, const char* needle) {
    size_t nlen = 0;
    while (needle[nlen] != '\0') ++nlen;
    if (nlen == 0 || nlen > len) return false;
    for (size_t i = 0; i + nlen <= len; ++i) {
      bool m = true;
      for (size_t j = 0; j < nlen; ++j) {
        if (buf[i + j] != needle[j]) { m = false; break; }
      }
      if (m) return true;
    }
    return false;
  };

  uint32_t failed = 0;
  auto check = [&](bool ok, const char* what) {
    out(ok ? "[httptest] ok:   " : "[httptest] FAIL: ");
    out(what);
    out("\n");
    failed += ok ? 0 : 1;
  };

  const uint16_t target_port = static_cast<uint16_t>(live_port ? live_port : 8080);
  static const char SECRET_CRED[] = "Authorization: Bearer top-secret-agent-key-999";

  // 1. Mint a sealed HttpEndpoint with an attached secret credential header.
  alignas(16) init::HttpEndpointSpec spec;
  zero_mem(&spec, sizeof(spec));
  spec.ip = 0x0a000202;  // 10.0.2.2
  spec.port = target_port;
  spec.methods = init::HTTP_METHOD_GET | init::HTTP_METHOD_POST;
  spec.rights = init::HTTP_RIGHT_ALL;
  spec.max_req_bytes = 256;
  spec.max_resp_bytes = 512;
  copy_str(spec.host, sizeof(spec.host), "api.local");
  copy_str(spec.path_prefix, sizeof(spec.path_prefix), "/v1");

  // Reject unsafe credential headers (CRLF injection and Host smuggling).
  check(err_of(http_call<Capability>(
            init::HTTP_CALL_ENDPOINT, s_net_reach, s_net_quota, bounded(&spec),
            ro_str("Authorization: ok\r\nX-Evil: 1"), s_vm_quota)) ==
            init::HTTP_BAD_REQUEST,
        "http.endpoint rejects CRLF in credential header");
  check(err_of(http_call<Capability>(
            init::HTTP_CALL_ENDPOINT, s_net_reach, s_net_quota, bounded(&spec),
            ro_str("Host: evil.com"), s_vm_quota)) == init::HTTP_BAD_REQUEST,
        "http.endpoint rejects Host override in credential header");

  Capability root_ep = http_call<Capability>(
      init::HTTP_CALL_ENDPOINT, s_net_reach, s_net_quota, bounded(&spec),
      ro_str(SECRET_CRED), s_vm_quota);
  check(sealing::is_sealed_as(OType::SealedObject, root_ep),
        "http.endpoint mints sealed HttpEndpoint with secret credential");

  alignas(16) init::HttpStat st;
  zero_mem(&st, sizeof(st));
  check(http_call(init::HTTP_CALL_STAT, root_ep, bounded(&st)) == init::HTTP_OK &&
            st.ip == spec.ip && st.port == target_port &&
            st.methods == spec.methods && st.has_credential == 1 &&
            str_eq(st.host, "api.local") && str_eq(st.path_prefix, "/v1"),
        "http.stat reports metadata without exposing credential");

  // 2. Narrow via http.derive (prefix /v1/docs, GET-only, no DERIVE).
  alignas(16) init::HttpDeriveSpec dspec;
  zero_mem(&dspec, sizeof(dspec));
  dspec.methods = init::HTTP_METHOD_GET;
  dspec.rights = init::HTTP_RIGHT_CALL;
  dspec.max_req_bytes = 0;
  dspec.max_resp_bytes = 256;
  copy_str(dspec.path_prefix, sizeof(dspec.path_prefix), "/v1/docs");

  Capability docs_ep = http_call<Capability>(
      init::HTTP_CALL_DERIVE, root_ep, bounded(&dspec), s_vm_quota);
  check(sealing::is_sealed_as(OType::SealedObject, docs_ep),
        "http.derive narrows root endpoint to GET /v1/docs");

  // Widening and re-derivation must fail.
  alignas(16) init::HttpDeriveSpec bad_d;
  zero_mem(&bad_d, sizeof(bad_d));
  bad_d.methods = init::HTTP_METHOD_GET | init::HTTP_METHOD_DELETE;
  bad_d.rights = init::HTTP_RIGHT_CALL;
  bad_d.max_req_bytes = 0;
  bad_d.max_resp_bytes = 256;
  check(err_of(http_call<Capability>(init::HTTP_CALL_DERIVE, root_ep,
                                     bounded(&bad_d), s_vm_quota)) ==
            init::HTTP_PERMISSION,
        "http.derive refuses wider method bitmask");

  bad_d.methods = init::HTTP_METHOD_GET;
  bad_d.max_resp_bytes = 1024;
  check(err_of(http_call<Capability>(init::HTTP_CALL_DERIVE, root_ep,
                                     bounded(&bad_d), s_vm_quota)) ==
            init::HTTP_PERMISSION,
        "http.derive refuses larger max_resp_bytes");

  bad_d.max_resp_bytes = 256;
  copy_str(bad_d.path_prefix, sizeof(bad_d.path_prefix), "/v1_secret");
  check(err_of(http_call<Capability>(init::HTTP_CALL_DERIVE, root_ep,
                                     bounded(&bad_d), s_vm_quota)) ==
            init::HTTP_PATH,
        "http.derive refuses sibling prefix /v1_secret");

  copy_str(bad_d.path_prefix, sizeof(bad_d.path_prefix), "/v1/docs/sub");
  check(err_of(http_call<Capability>(init::HTTP_CALL_DERIVE, docs_ep,
                                     bounded(&bad_d), s_vm_quota)) ==
            init::HTTP_PERMISSION,
        "endpoint without DERIVE cannot sub-delegate");

  // 3. Offline policy enforcement on http.request (never touches wire).
  alignas(16) char resp_buf[512];
  alignas(16) init::HttpResponse resp;
  auto req_try = [&](Capability ep, uint32_t method, const char* path,
                     uint32_t req_len, const char* body_in,
                     uint32_t resp_cap) -> int64_t {
    alignas(16) init::HttpRequest rq;
    zero_mem(&rq, sizeof(rq));
    rq.method = method;
    rq.req_len = req_len;
    rq.resp_cap = resp_cap;
    copy_str(rq.path, sizeof(rq.path), path);
    Capability bcap = req_len > 0
        ? capability_and_perms(region(const_cast<char*>(body_in), req_len), perms::Load)
        : nullptr;
    Capability rcap = resp_cap > 0 ? region(resp_buf, resp_cap) : nullptr;
    zero_mem(&resp, sizeof(resp));
    return http_call(init::HTTP_CALL_REQUEST, ep, bounded(&rq), bcap, rcap,
                     bounded(&resp));
  };

  check(req_try(docs_ep, init::HTTP_METHOD_POST, "/v1/docs/a", 0, nullptr, 128) ==
            init::HTTP_METHOD,
        "GET-only handle blocks POST");
  check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/admin", 0, nullptr, 128) ==
            init::HTTP_PATH,
        "path outside /v1/docs blocked");
  check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs_secret", 0, nullptr, 128) ==
            init::HTTP_PATH,
        "sibling prefix /v1/docs_secret blocked");
  check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/../admin", 0, nullptr, 128) ==
            init::HTTP_PATH,
        "dot-dot path traversal blocked");
  check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/%2e%2e/admin", 0, nullptr, 128) ==
            init::HTTP_PATH,
        "percent-encoded traversal blocked");
  check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/a\r\nX-Evil: 1", 0, nullptr, 128) ==
            init::HTTP_PATH,
        "CRLF header injection in path blocked");
  check(req_try(root_ep, init::HTTP_METHOD_POST, "/v1/docs/a", 300, resp_buf, 128) ==
            init::HTTP_TOO_LARGE,
        "oversized request body blocked");

  // 4. Optional live end-to-end checks against host test server on 10.0.2.2:port.
  if (live_port != 0) {
    zero_mem(resp_buf, sizeof(resp_buf));
    const int64_t r1 = req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/hello",
                               0, nullptr, 256);
    check(r1 == init::HTTP_OK && resp.status_code == 200 &&
              has_substr(resp_buf, resp.body_len, "auth=ok"),
          "live GET /v1/docs/hello injects secret credential header on wire");

    // Derive a credential-dropped child and verify secret is NOT sent.
    alignas(16) init::HttpDeriveSpec drop_d;
    zero_mem(&drop_d, sizeof(drop_d));
    drop_d.methods = init::HTTP_METHOD_GET;
    drop_d.rights = init::HTTP_RIGHT_CALL;
    drop_d.max_req_bytes = 0;
    drop_d.max_resp_bytes = 256;
    drop_d.flags = init::HTTP_DERIVE_DROP_CRED;
    copy_str(drop_d.path_prefix, sizeof(drop_d.path_prefix), "/v1/docs");
    Capability nocred_ep = http_call<Capability>(
        init::HTTP_CALL_DERIVE, root_ep, bounded(&drop_d), s_vm_quota);
    zero_mem(resp_buf, sizeof(resp_buf));
    const int64_t r2 = req_try(nocred_ep, init::HTTP_METHOD_GET, "/v1/docs/hello",
                               0, nullptr, 256);
    check(r2 == init::HTTP_OK && resp.status_code == 401 &&
              has_substr(resp_buf, resp.body_len, "auth=missing"),
          "derived DROP_CRED handle withholds credential header");

    // Oversized server response (> 256 B) must be blocked by max_resp_bytes.
    check(req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/big", 0, nullptr, 512) ==
              init::HTTP_TOO_LARGE,
          "live response exceeding max_resp_bytes blocked");

    // Redirect (302) must NOT be followed automatically (prevents credential leak).
    zero_mem(resp_buf, sizeof(resp_buf));
    const int64_t r3 = req_try(docs_ep, init::HTTP_METHOD_GET, "/v1/docs/redirect",
                               0, nullptr, 256);
    check(r3 == init::HTTP_OK && resp.status_code == 302,
          "live 302 redirect is returned directly without following");

    // Launch isolated `agent.bin` with ZERO net.* handles and ONLY `docs_ep`.
    if (s_run_ready) {
      static launch::Slot s_agent_slot{};
      Capability caps[1] = {docs_ep};
      int64_t agent_status = launch::NOT_RUN;
      const bool ran =
          launch::start(s_starter, s_agent_slot, "agent", nullptr, 0, "", caps, 1) &&
          launch::finish(s_starter, s_agent_slot, &agent_status);
      check(ran && agent_status == 0,
            "isolated agent.bin (0 net.* handles) calls API via sealed HttpEndpoint");
    }
    http_call(init::HTTP_CALL_CLOSE, nocred_ep);
  }

  // 5. Hierarchical revocation: closing parent immediately revokes child.
  check(http_call(init::HTTP_CALL_CLOSE, root_ep) == init::HTTP_OK &&
            http_call(init::HTTP_CALL_STAT, root_ep, bounded(&st)) == init::HTTP_INVALID &&
            http_call(init::HTTP_CALL_STAT, docs_ep, bounded(&st)) == init::HTTP_INVALID,
        "http.close(parent) immediately revokes parent and derived child");

  out_dec(failed == 0 ? "[httptest] PASS, " : "[httptest] FAILED, ", failed,
          " checks failed\n");
}

void cmd_nputest() {
  if (!s_npu_ready) {
    out("[nputest]  npu service unavailable\n");
    return;
  }
  uint32_t failed = 0;
  auto zero_mem = [](void* dst, size_t n) {
    auto* volatile d = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = 0;
  };
  auto check = [&](bool ok, const char* msg) {
    out(ok ? "[nputest]  ok:   " : "[nputest]  FAIL: ");
    out(msg);
    out("\n");
    if (!ok) failed += 1;
  };
  auto npu_rpc = [&](Capability sess, init::NpuFrame* req,
                     init::NpuFrame* resp) -> int64_t {
    req->magic = init::NPU_WIRE_MAGIC;
    return invoke<int64_t>(
        s_gate_invoke, s_npu[init::NPU_CALL_RPC], sess,
        capability_and_perms(bounded(req), perms::Load),
        capability_and_perms(bounded(resp), perms::Store));
  };

  // 1. Open two independent sealed NpuSession handles.
  Capability sess_a = invoke<Capability>(s_gate_invoke,
                                         s_npu[init::NPU_CALL_OPEN], s_vm_quota);
  Capability sess_b = invoke<Capability>(s_gate_invoke,
                                         s_npu[init::NPU_CALL_OPEN], s_vm_quota);
  check(sealing::is_sealed_as(OType::SealedObject, sess_a) &&
            sealing::is_sealed_as(OType::SealedObject, sess_b),
        "open two sealed NpuSession handles");
  if (!capability_is_valid(sess_a) || !capability_is_valid(sess_b)) {
    if (capability_is_valid(sess_a))
      invoke<int64_t>(s_gate_invoke, s_npu[init::NPU_CALL_CLOSE], sess_a);
    if (capability_is_valid(sess_b))
      invoke<int64_t>(s_gate_invoke, s_npu[init::NPU_CALL_CLOSE], sess_b);
    out_dec("[nputest]  FAILED, ", failed, " checks failed\n");
    return;
  }

  alignas(16) init::NpuFrame req, resp;

  // 2. Reject invalid / wrong-type handles and forbidden opcodes.
  zero_mem(&req, sizeof(req));
  zero_mem(&resp, sizeof(resp));
  req.op = init::NPU_OP_PING;
  check(npu_rpc(nullptr, &req, &resp) == init::NPU_INVALID,
        "npu.rpc refuses null session handle");
  check(npu_rpc(s_roots[ROOT_HOME].handle, &req, &resp) == init::NPU_INVALID,
        "npu.rpc refuses non-NPU handle (/home)");
  req.op = init::NPU_OP_SESSION_CLOSE;
  check(npu_rpc(sess_a, &req, &resp) == init::NPU_BAD_REQUEST,
        "npu.rpc refuses SESSION_CLOSE opcode");

  // 3. Prefill 3 tokens on A; verify B remains at pos 0.
  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_PREFILL;
  req.flags = init::NPU_FLAG_FULL;
  req.count = 3;
  req.tokens[0] = 2;
  req.tokens[1] = 10;
  req.tokens[2] = 20;
  check(npu_rpc(sess_a, &req, &resp) == init::NPU_OK && resp.status == 0 &&
            resp.pos == 3 && resp.session_id == 0,
        "session A prefills 3 tokens (pos=3, session_id scrubbed)");

  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_PING;
  check(npu_rpc(sess_b, &req, &resp) == init::NPU_OK && resp.status == 0 &&
            resp.pos == 0,
        "session B remains isolated at pos=0");

  // 4. Prefill 1 token on B and reset B; verify A stays at pos 3.
  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_PREFILL;
  req.flags = init::NPU_FLAG_FULL;
  req.count = 1;
  req.tokens[0] = 2;
  check(npu_rpc(sess_b, &req, &resp) == init::NPU_OK && resp.status == 0 &&
            resp.pos == 1,
        "session B prefills 1 token independently (pos=1)");

  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_RESET;
  check(npu_rpc(sess_b, &req, &resp) == init::NPU_OK && resp.pos == 0,
        "session B resets to pos=0");

  // 5. Spoof session_id=2 from session A; driver must stamp A's sealed ID.
  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_PING;
  req.session_id = 2;
  check(npu_rpc(sess_a, &req, &resp) == init::NPU_OK && resp.status == 0 &&
            resp.pos == 3,
        "spoofed session_id ignored: session A still sees own pos=3");

  // 6. Close A -> A revoked immediately while B stays live.
  check(invoke<int64_t>(s_gate_invoke, s_npu[init::NPU_CALL_CLOSE], sess_a) ==
            init::NPU_OK,
        "close session A");
  zero_mem(&req, sizeof(req));
  req.op = init::NPU_OP_PING;
  check(npu_rpc(sess_a, &req, &resp) == init::NPU_INVALID,
        "closed session A rejected by npu.rpc");
  check(invoke<int64_t>(s_gate_invoke, s_npu[init::NPU_CALL_CLOSE], sess_a) ==
            init::NPU_INVALID,
        "double-close session A rejected");
  check(npu_rpc(sess_b, &req, &resp) == init::NPU_OK && resp.pos == 0,
        "session B remains usable after session A closed");

  check(invoke<int64_t>(s_gate_invoke, s_npu[init::NPU_CALL_CLOSE], sess_b) ==
            init::NPU_OK,
        "close session B");

  out_dec(failed == 0 ? "[nputest]  PASS, " : "[nputest]  FAILED, ", failed,
          " checks failed\n");
}

// --- Programs ------------------------------------------------------------------

// `run <prog> [<request>=<path> ...] [args]` starts /bin/<prog>.bin with
// launch.hpp and waits for it. Each `<request>=<path>` gives the program that
// file or directory for this run; `link <prog> <request>=<path>` gives it for
// good, and `unlink` takes it back. A program can be given only what the
// shell holds: its roots, its quotas, and the services in `s_services` --
// the console, fs.*, seal.*, heap.*, net.*, http.*, and `uart.read`: the
// keyboard, which is the program's while it runs, as the shell reads nothing
// until the program has ended. A program's grants are printed when it starts,
// `uart.read` among them. Not `naming.lookup`, `sched`: nothing it could reach
// further with.
Capability s_self_comp = nullptr;
Capability s_gate_vm_alloc = nullptr;
Capability s_gate_vm_dealloc = nullptr;
Capability s_gate_q_derive = nullptr;
Capability s_gate_q_destroy = nullptr;
Capability s_gate_comp_create = nullptr;
Capability s_gate_comp_destroy = nullptr;
Capability s_gate_thread_kill = nullptr;
Capability s_fs_grant = nullptr;    // on-demand single-file powerbox entry
Capability s_http_grant = nullptr;  // on-demand HTTP endpoint powerbox entry
launch::Service s_services[5 + init::FS_CALLS + 4 + init::HEAP_CALLS + init::NET_CALLS + init::HTTP_CALLS];
constexpr size_t PICKS_MAX = 8;

// Active foreground `run` slot eligible for `fs.grant`, and any `model` pick
// path that `fs.grant` must refuse to grant. Set only while `cmd_run` runs a
// single foreground program.
launch::Slot* s_grant_slot = nullptr;
char s_grant_deny_path[129] = {};
uint32_t s_grant_busy = 0;

// Sleeps until `us` have passed, or until something wakes the shell first
// (a keystroke); callers loop on whatever they are waiting for.
[[maybe_unused]] void sleep_us(uint64_t us) {  // only `pagetest` uses it
  invoke<int64_t>(s_gate_invoke, s_sched_block, us);
}

// Whether the word at `text` is `<request>=<path>[:r|:a|:ra|:rw]`.
bool is_pick(const char* text) {
  for (const char* cursor = text; *cursor != '\0' && *cursor != ' '; ++cursor) {
    if (*cursor == '/') {
      return false;
    }
    if (*cursor == '=') {
      return cursor != text && cursor[1] != '\0' && cursor[1] != ' ';
    }
  }
  return false;
}

// Splits `<request>=<value>[:<rights>]` in place: the request stays in `word`,
// `*path` gets the value (for FS paths, any recognized `:r`, `:a`, `:ra`, `:rw`
// suffix is stripped and returned in `*rights`; `http://...` URLs are left
// untouched for `parse_http_pick`).
bool split_pick(char* word, char** path, uint32_t* rights = nullptr) {
  if (!is_pick(word)) {
    return false;
  }
  char* cursor = word;
  while (*cursor != '=') {
    ++cursor;
  }
  *cursor = '\0';
  char* p = cursor + 1;
  uint32_t mask = init::FS_ALL;
  const bool is_http_url =
      p[0] == 'h' && p[1] == 't' && p[2] == 't' && p[3] == 'p' &&
      p[4] == ':' && p[5] == '/' && p[6] == '/';
  if (!is_http_url) {
    char* colon = nullptr;
    for (char* s = p; *s != '\0'; ++s) {
      if (*s == ':') {
        colon = s;
      }
    }
    if (colon != nullptr && colon > p) {
      const char* spec = colon + 1;
      if (str_eq(spec, "r")) {
        mask = init::FS_READ;
        *colon = '\0';
      } else if (str_eq(spec, "a")) {
        mask = init::FS_ADD;
        *colon = '\0';
      } else if (str_eq(spec, "ra")) {
        mask = init::FS_READ | init::FS_ADD;
        *colon = '\0';
      } else if (str_eq(spec, "rw")) {
        mask = init::FS_ALL;
        *colon = '\0';
      }
    }
  }
  *path = p;
  if (rights != nullptr) {
    *rights = mask;
  }
  return true;
}

struct ScopedHttpHandle {
  Capability handle = nullptr;
  ~ScopedHttpHandle() {
    if (capability_is_valid(handle)) {
      http_call(init::HTTP_CALL_CLOSE, handle);
    }
  }
};

void zero_mem(void* p, size_t n) {
  auto* volatile d = static_cast<volatile uint8_t*>(p);
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

// Strict validation helpers for HTTP endpoints (matching external/services/http.cpp).
bool safe_http_host(const char* s, size_t max) {
  size_t n = 0;
  while (n < max && s[n] != '\0') ++n;
  if (n == 0 || n == max) return false;
  for (size_t i = 0; i < n; ++i) {
    const char c = s[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.';
    if (!ok) return false;
  }
  return s[0] != '.' && s[n - 1] != '.';
}

bool safe_http_prefix(const char* s, size_t max) {
  size_t n = 0;
  while (n < max && s[n] != '\0') ++n;
  if (n == 0 || n == max || s[0] != '/') return false;
  auto is_hex = [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
  };
  auto hex_v = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    return static_cast<uint8_t>(c - 'A' + 10);
  };
  for (size_t i = 0; i < n; ++i) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x21 || c > 0x7e || c == '\\' || c == '#' || c == '?') return false;
  }
  size_t seg_start = 1;
  for (size_t i = 1; i <= n; ++i) {
    if (i < n && s[i] == '%') {
      if (i + 2 >= n || !is_hex(s[i + 1]) || !is_hex(s[i + 2])) return false;
      const uint8_t dec =
          static_cast<uint8_t>((hex_v(s[i + 1]) << 4) | hex_v(s[i + 2]));
      if (dec == '.' || dec == '/' || dec == '\\' || dec == 0 ||
          dec == '\r' || dec == '\n') {
        return false;
      }
    }
    if (i == n || s[i] == '/') {
      const size_t slen = i - seg_start;
      if (slen == 0 && i < n) return false;
      if (slen == 1 && s[seg_start] == '.') return false;
      if (slen == 2 && s[seg_start] == '.' && s[seg_start + 1] == '.') {
        return false;
      }
      seg_start = i + 1;
    }
  }
  return true;
}

bool parse_http_methods(const char* s, uint32_t* out_mask) {
  if (s == nullptr || *s == '\0') return false;
  uint32_t mask = 0;
  auto match_word = [&](const char* start, size_t len, const char* lit) {
    for (size_t i = 0; i < len; ++i) {
      if (lit[i] == '\0') return false;
      char c = start[i];
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
      if (c != lit[i]) return false;
    }
    return lit[len] == '\0';
  };
  while (*s != '\0') {
    const char* start = s;
    while (*s != '\0' && *s != ',') ++s;
    const size_t len = static_cast<size_t>(s - start);
    if (match_word(start, len, "get")) mask |= init::HTTP_METHOD_GET;
    else if (match_word(start, len, "head")) mask |= init::HTTP_METHOD_HEAD;
    else if (match_word(start, len, "post")) mask |= init::HTTP_METHOD_POST;
    else if (match_word(start, len, "put")) mask |= init::HTTP_METHOD_PUT;
    else if (match_word(start, len, "delete")) mask |= init::HTTP_METHOD_DELETE;
    else return false;
    if (*s == ',') {
      ++s;
      if (*s == '\0') return false;
    }
  }
  *out_mask = mask;
  return mask != 0;
}

void out_http_methods(uint32_t mask) {
  bool first = true;
  auto emit = [&](uint32_t bit, const char* name) {
    if ((mask & bit) != 0) {
      if (!first) out(",");
      out(name);
      first = false;
    }
  };
  emit(init::HTTP_METHOD_GET, "GET");
  emit(init::HTTP_METHOD_HEAD, "HEAD");
  emit(init::HTTP_METHOD_POST, "POST");
  emit(init::HTTP_METHOD_PUT, "PUT");
  emit(init::HTTP_METHOD_DELETE, "DELETE");
}

// Parses `http://<host>[:<port>][/<prefix>][:<methods>]`.
// Defaults: port 80, prefix "/", methods HTTP_METHOD_GET (read-only).
bool parse_http_pick(const char* url, char* host, size_t host_cap,
                     uint16_t* out_port, char* prefix, size_t prefix_cap,
                     uint32_t* out_methods) {
  if (url[0] != 'h' || url[1] != 't' || url[2] != 't' || url[3] != 'p' ||
      url[4] != ':' || url[5] != '/' || url[6] != '/') {
    return false;
  }
  const char* p = url + 7;
  const char* hstart = p;
  while (*p != '\0' && *p != ':' && *p != '/') ++p;
  const size_t hlen = static_cast<size_t>(p - hstart);
  if (hlen == 0 || hlen >= host_cap) return false;
  for (size_t i = 0; i < hlen; ++i) host[i] = hstart[i];
  host[hlen] = '\0';
  if (!safe_http_host(host, host_cap)) return false;

  uint16_t port = 80;
  uint32_t methods = init::HTTP_METHOD_GET;
  bool got_methods = false;

  if (*p == ':') {
    ++p;
    if (*p >= '0' && *p <= '9') {
      uint64_t v = 0;
      while (*p >= '0' && *p <= '9') {
        v = v * 10 + static_cast<uint64_t>(*p++ - '0');
        if (v > 65535) return false;
      }
      if (v == 0) return false;
      port = static_cast<uint16_t>(v);
      if (*p == ':') {
        // `http://host:port:methods` with implicit `/` prefix.
        ++p;
        if (!parse_http_methods(p, &methods)) return false;
        got_methods = true;
        while (*p != '\0') ++p;
      }
    } else {
      // `http://host:methods` with implicit port 80 and `/` prefix.
      if (!parse_http_methods(p, &methods)) return false;
      got_methods = true;
      while (*p != '\0') ++p;
    }
  }

  if (*p == '\0') {
    prefix[0] = '/';
    prefix[1] = '\0';
  } else if (*p == '/' && !got_methods) {
    // Look for an optional trailing `:<methods>` suffix in the path.
    const char* last_colon = nullptr;
    for (const char* s = p; *s != '\0'; ++s) {
      if (*s == ':') last_colon = s;
    }
    const char* pend = p;
    while (*pend != '\0') ++pend;
    if (last_colon != nullptr) {
      uint32_t m = 0;
      if (parse_http_methods(last_colon + 1, &m)) {
        methods = m;
        pend = last_colon;
      }
    }
    const size_t plen = static_cast<size_t>(pend - p);
    if (plen == 0 || plen >= prefix_cap) return false;
    for (size_t i = 0; i < plen; ++i) prefix[i] = p[i];
    prefix[plen] = '\0';
  } else {
    return false;
  }
  if (!safe_http_prefix(prefix, prefix_cap)) return false;
  *out_port = port;
  *out_methods = methods;
  return true;
}

// Resolves `host` to an IPv4 address (host byte order) inside the shell so
// sandboxed compartments never hold DNS or raw UDP authority. Accepts IPv4
// literals directly; otherwise sends a single RFC 1035 A-record query to
// QEMU's SLiRP DNS server (10.0.2.3:53) over a tightly pinned temporary socket.
bool dns_resolve_a(const char* host, uint32_t* out_ip) {
  if (init::parse_ip(host, out_ip)) {
    return *out_ip != 0;
  }
  if (!s_net_ready) return false;

  constexpr uint32_t DNS_SERVER_IP = 0x0a000203;  // 10.0.2.3 (QEMU user-net)
  constexpr uint16_t DNS_PORT = 53;
  constexpr uint64_t DNS_TIMEOUT_US = 2'000'000;

  alignas(16) uint8_t query[256];
  zero_mem(query, sizeof(query));
  const uint16_t txid = static_cast<uint16_t>((now_us() ^ 0x5a3cu) & 0xffffu);
  query[0] = static_cast<uint8_t>(txid >> 8);
  query[1] = static_cast<uint8_t>(txid & 0xff);
  query[2] = 0x01;  // RD = 1
  query[5] = 0x01;  // QDCOUNT = 1

  size_t qlen = 12;
  const char* p = host;
  while (*p != '\0') {
    const char* lstart = p;
    while (*p != '\0' && *p != '.') ++p;
    const size_t llen = static_cast<size_t>(p - lstart);
    if (llen == 0 || llen > 63 || qlen + 1 + llen + 5 > sizeof(query)) {
      return false;
    }
    query[qlen++] = static_cast<uint8_t>(llen);
    for (size_t i = 0; i < llen; ++i) {
      query[qlen++] = static_cast<uint8_t>(lstart[i]);
    }
    if (*p == '.') ++p;
  }
  query[qlen++] = 0x00;  // root label
  query[qlen++] = 0x00;
  query[qlen++] = 0x01;  // QTYPE = A
  query[qlen++] = 0x00;
  query[qlen++] = 0x01;  // QCLASS = IN

  ScopedNetHandle dns_quota;
  ScopedNetHandle dns_reach;
  ScopedNetHandle sock;
  init::NetQuotaSpec qspec{4096, 4096, 1, init::NET_RIGHT_PAY, 0};
  dns_quota.handle = net_call<Capability>(init::NET_CALL_QUOTA, s_net_quota,
                                          bounded(&qspec), s_vm_quota);
  if (!sealing::is_sealed_as(OType::NetQuota, dns_quota.handle)) return false;

  init::NetReach rspec{};
  if (!init::parse_reach("10.0.2.3/32:53@49152-65535/udp", &rspec)) return false;
  dns_reach.handle = net_call<Capability>(init::NET_CALL_DERIVE, s_net_reach,
                                          bounded(&rspec), init::NET_RIGHT_CLIENT,
                                          s_vm_quota);
  if (!sealing::is_sealed_as(OType::NetReach, dns_reach.handle)) return false;

  sock.handle = net_call<Capability>(init::NET_CALL_OPEN, dns_reach.handle,
                                     dns_quota.handle, uint64_t{0}, s_vm_quota);
  if (!sealing::is_sealed_as(OType::NetSocket, sock.handle)) return false;

  Capability qcap = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(query), qlen),
      perms::Load);
  if (net_call(init::NET_CALL_SENDTO, sock.handle, qcap, uint64_t{qlen},
               uint64_t{DNS_SERVER_IP}, uint64_t{DNS_PORT}) < 0) {
    return false;
  }

  alignas(16) uint8_t resp[512];
  alignas(16) init::NetAddr from{};
  Capability rcap = capability_set_bounds(reinterpret_cast<Capability>(resp),
                                          sizeof(resp));
  const int64_t rlen_i = net_call(init::NET_CALL_RECVFROM, sock.handle, rcap,
                                  uint64_t{sizeof(resp)}, bounded(&from),
                                  DNS_TIMEOUT_US);
  if (rlen_i < 12) return false;
  const size_t rlen = static_cast<size_t>(rlen_i);
  const uint16_t r_txid =
      static_cast<uint16_t>((uint16_t{resp[0]} << 8) | resp[1]);
  if (r_txid != txid || (resp[2] & 0x80) == 0 || (resp[3] & 0x0f) != 0) {
    return false;
  }
  const uint16_t qdcount =
      static_cast<uint16_t>((uint16_t{resp[4]} << 8) | resp[5]);
  const uint16_t ancount =
      static_cast<uint16_t>((uint16_t{resp[6]} << 8) | resp[7]);

  auto skip_name = [&](size_t off, size_t* next) -> bool {
    size_t steps = 0;
    while (off < rlen && steps++ < 128) {
      const uint8_t b = resp[off];
      if (b == 0) {
        *next = off + 1;
        return true;
      }
      if ((b & 0xc0) == 0xc0) {
        if (off + 2 > rlen) return false;
        *next = off + 2;
        return true;
      }
      if ((b & 0xc0) != 0) return false;
      off += 1 + static_cast<size_t>(b);
    }
    return false;
  };

  size_t off = 12;
  for (uint16_t i = 0; i < qdcount; ++i) {
    if (!skip_name(off, &off) || off + 4 > rlen) return false;
    off += 4;
  }
  for (uint16_t i = 0; i < ancount; ++i) {
    if (!skip_name(off, &off) || off + 10 > rlen) return false;
    const uint16_t rtype =
        static_cast<uint16_t>((uint16_t{resp[off]} << 8) | resp[off + 1]);
    const uint16_t rclass =
        static_cast<uint16_t>((uint16_t{resp[off + 2]} << 8) | resp[off + 3]);
    const uint16_t rdlen =
        static_cast<uint16_t>((uint16_t{resp[off + 8]} << 8) | resp[off + 9]);
    off += 10;
    if (off + rdlen > rlen) return false;
    if (rtype == 1 && rclass == 1 && rdlen == 4) {
      const uint32_t ip = (uint32_t{resp[off]} << 24) |
                          (uint32_t{resp[off + 1]} << 16) |
                          (uint32_t{resp[off + 2]} << 8) |
                          uint32_t{resp[off + 3]};
      if (ip != 0) {
        *out_ip = ip;
        return true;
      }
    }
    off += rdlen;
  }
  return false;
}

bool run_available() {
  if (!s_run_ready) {
    out("[shell]    programs are disabled (see the warning at start)\n");
  }
  return fs_available() && s_run_ready;
}

void cmd_run(char* line) {
  if (!run_available()) {
    return;
  }
  char* rest = nullptr;
  const char* name = first_word(line, &rest);
  if (*name == '\0') {
    out("[shell]    usage: run <prog> [<request>=<path>[:r|:a|:ra|:rw] ...] [args]\n");
    return;
  }
  launch::Pick picks[PICKS_MAX];
  ScopedHandle handles[PICKS_MAX];
  ScopedNetHandle net_handles[PICKS_MAX];
  ScopedNetHandle http_quotas[PICKS_MAX];
  ScopedHttpHandle http_handles[PICKS_MAX];  // destroyed before http_quotas!
  size_t pick_count = 0;
  s_grant_deny_path[0] = '\0';
  for (; pick_count < PICKS_MAX && is_pick(rest); ++pick_count) {
    char* request = first_word(rest, &rest);
    char* path = nullptr;
    uint32_t rights = init::FS_ALL;
    split_pick(request, &path, &rights);
    const bool is_http_url =
        path[0] == 'h' && path[1] == 't' && path[2] == 't' && path[3] == 'p' &&
        path[4] == ':' && path[5] == '/' && path[6] == '/';
    if (is_http_url) {
      if (!s_http_ready || !s_net_ready) {
        out("[shell]    http or net service unavailable\n");
        return;
      }
      alignas(16) init::HttpEndpointSpec spec;
      zero_mem(&spec, sizeof(spec));
      uint16_t port = 80;
      uint32_t methods = init::HTTP_METHOD_GET;
      if (!parse_http_pick(path, spec.host, sizeof(spec.host), &port,
                           spec.path_prefix, sizeof(spec.path_prefix),
                           &methods)) {
        out("[shell]    bad http endpoint (use http://<host>[:<port>][/<prefix>][:<methods>]): ");
        out(path);
        out("\n");
        return;
      }
      uint32_t ip = 0;
      if (!dns_resolve_a(spec.host, &ip)) {
        out("[shell]    could not resolve host: ");
        out(spec.host);
        out("\n");
        return;
      }
      init::NetQuotaSpec qspec{64 * 1024, 512 * 1024, 4, init::NET_RIGHT_PAY, 0};
      http_quotas[pick_count].handle = net_call<Capability>(
          init::NET_CALL_QUOTA, s_net_quota, bounded(&qspec), s_vm_quota);
      if (!sealing::is_sealed_as(OType::NetQuota, http_quotas[pick_count].handle)) {
        out("[shell]    http net quota refused\n");
        return;
      }
      spec.ip = ip;
      spec.port = port;
      spec.methods = methods;
      spec.rights = init::HTTP_RIGHT_ALL;  // launch::open_http_handle strips DERIVE
      spec.max_req_bytes =
          (methods & (init::HTTP_METHOD_POST | init::HTTP_METHOD_PUT)) != 0
              ? static_cast<uint32_t>(init::HTTP_REQ_BODY_MAX)
              : 0;
      spec.max_resp_bytes = static_cast<uint32_t>(init::HTTP_RESP_BODY_MAX);
      http_handles[pick_count].handle = http_call<Capability>(
          init::HTTP_CALL_ENDPOINT, s_net_reach, http_quotas[pick_count].handle,
          bounded(&spec), nullptr, s_vm_quota);
      if (!sealing::is_sealed_as(OType::SealedObject,
                                 http_handles[pick_count].handle)) {
        out("[shell]    http endpoint refused: ");
        out(launch::http_status_name(
            init::cap_error(http_handles[pick_count].handle, init::HTTP_INVALID)));
        out("\n");
        return;
      }
      picks[pick_count] = launch::Pick{request, http_handles[pick_count].handle};
    } else if (str_eq(request, "net") && s_net_ready) {
      init::NetReach nr{};
      if (!init::parse_reach(path, &nr)) {
        out("[shell]    bad network reach: ");
        out(path);
        out("\n");
        return;
      }
      net_handles[pick_count].handle = net_call<Capability>(
          init::NET_CALL_DERIVE, s_net_reach, bounded(&nr),
          init::NET_RIGHT_REACH_ALL, s_vm_quota);
      if (!sealing::is_sealed_as(OType::NetReach, net_handles[pick_count].handle)) {
        out("[shell]    net reach refused: ");
        out(launch::net_status_name(init::cap_error(net_handles[pick_count].handle)));
        out("\n");
        return;
      }
      picks[pick_count] = launch::Pick{request, net_handles[pick_count].handle};
    } else {
      const int64_t status =
          open_path(path, rights, &handles[pick_count].handle);
      if (status != init::FS_OK) {
        fs_fail(path, status);
        return;
      }
      if (str_eq(request, "model")) {
        const char* rel = path;
        const char* dummy = nullptr;
        if (resolve(path, &dummy) == s_roots[ROOT_HOME].handle && dummy != nullptr) {
          rel = dummy;
        }
        size_t k = 0;
        while (k + 1 < sizeof(s_grant_deny_path) && rel[k] != '\0') {
          s_grant_deny_path[k] = rel[k];
          ++k;
        }
        s_grant_deny_path[k] = '\0';
      }
      picks[pick_count] = launch::Pick{request, handles[pick_count].handle};
    }
  }
  int64_t exit_status = launch::NOT_RUN;
  s_grant_slot = &launch::s_slot;
  if (launch::start(s_starter, launch::s_slot, name, picks, pick_count, rest)) {
    launch::finish(s_starter, launch::s_slot, &exit_status);
  }
  s_grant_slot = nullptr;
  s_grant_deny_path[0] = '\0';
}

void cmd_link(char* args) {
  if (!run_available()) {
    return;
  }
  char* rest = nullptr;
  const char* program = first_word(args, &rest);
  char* request = first_word(rest, &rest);
  char* path = nullptr;
  uint32_t rights = init::FS_ALL;
  if (*program == '\0' || !split_pick(request, &path, &rights)) {
    out("[shell]    usage: link <prog> <request>=<path>[:r|:a|:ra|:rw]\n");
    return;
  }
  ScopedHandle target;
  int64_t status =
      open_path(path, rights | init::FS_LINK, &target.handle);
  if (status == init::FS_OK) {
    status = launch::link(s_starter, program, request, target.handle);
  }
  if (status != init::FS_OK) {
    fs_fail("link", status);
    return;
  }
  out("[shell]    ");
  out(program);
  out(": ");
  out(request);
  out(" linked to ");
  out(path);
  out("\n");
}

void cmd_unlink(char* args) {
  if (!run_available()) {
    return;
  }
  char* request = nullptr;
  const char* program = first_word(args, &request);
  if (*program == '\0' || *request == '\0') {
    out("[shell]    usage: unlink <prog> <request>\n");
    return;
  }
  const int64_t status = launch::unlink(s_starter, program, request);
  if (status != init::FS_OK) {
    fs_fail("unlink", status);
    return;
  }
  out("[shell]    ");
  out(program);
  out(": ");
  out(request);
  out(" unlinked\n");
}

void print_help() {
  out("  help       this text\n"
      "  ls [dir]   list a directory; paths start at /home, /bin, /apps or\n"
      "             /disk (the disk quota), and are under /home otherwise\n"
      "  cat <f>    print a file\n"
      "  write <f> <text>   replace a file with a line of text\n"
      "  append <f> <text>  add a line of text to a file\n"
      "  mkdir <d>  make a directory\n"
      "  rm <p>     remove a file, a directory and all in it, a link, or a quota\n"
      "             that pays for nothing\n"
      "  mv <p> <q> move or rename\n"
      "  freeze <f> make a file read-only for good\n"
      "  df         the disk quota: used and limit\n"
      "  net        the network reach and quota: used and limit\n"
      "  nettest    network quota/handle separation and isolation self-test\n"
      "  httptest [port]  sealed HTTP handle & credential isolation test\n"
      "  run <prog> [<request>=<path|reach|http://url>[:r|:a|:ra|:rw] ...] [args]\n"
      "             run a program with its own /apps/<id>/own and quota <id>,\n"
      "             its links, and each picked file/dir, net reach, or http endpoint\n"
      "  link <prog> <request>=<path>[:r|:a|:ra|:rw]  give it <path> for good\n"
      "  unlink <prog> <request>       take that back\n"
      "  pagetest [fill <MiB>]  paging self-test\n"
      "  sealtest   compartment-minted sealing self-test (the sealer service)\n"
      "  quotatest  disk quota self-test\n"
      "  heapstress [N] [shared] [SCALE] [ITER]\n"
      "             N instances of mstress.bin at once, each with its own heap\n"
      "             or all sharing one heap and transfer array (N: 1..8)\n"
      "  fpstress [N] [ROUNDS]\n"
      "             N instances of fptest.bin at once: floating-point registers\n"
      "             across compartment calls and preemption (N: 1..8)\n"
      "  shutdown   power the machine off\n");
}

// heapstress [N] [shared] [SCALE] [ITER]: N instances of `mstress.bin`
// (mimalloc's stress test) at once on one hart, pre-empted at any point.
// Instance k is the test's worker k: its own random sequence, (k % 8 + 1)
// times the work of worker 0. Without `shared`, each makes its own heap.
// With `shared`, all allocate from one Permit_Load-only child quota of a
// heap the shell makes, and swap blocks through a `transfer` array in it,
// so blocks allocated in one compartment are freed in another.
constexpr size_t STRESS_MAX = 8;
constexpr size_t STRESS_TRANSFERS = 1000;
constexpr uint32_t STRESS_BUDGET_US = 40'000;
constexpr uint64_t STRESS_WAIT_CALLS = 1200;
constinit launch::Slot s_stress_slots[STRESS_MAX] = {};
int64_t s_stress_status[STRESS_MAX];
bool s_stress_started[STRESS_MAX];

void cmd_heapstress(char* line) {
  if (!run_available()) {
    return;
  }
  uint64_t numbers[3] = {0, 0, 0};  // N, SCALE, ITER; 0: the default
  size_t given = 0;
  bool shared = false;
  bool usage = false;
  for (char* rest = line;;) {
    const char* word = first_word(rest, &rest);
    if (*word == '\0') {
      break;
    }
    if (str_eq(word, "shared") && !shared && given <= 1) {
      shared = true;
      continue;
    }
    if (*word < '0' || *word > '9' || given == 3) {
      usage = true;
      break;
    }
    numbers[given++] = launch::parse_number(word);
  }
  const size_t n = numbers[0] == 0 ? 4 : static_cast<size_t>(numbers[0]);
  if (usage || n == 0 || n > STRESS_MAX) {
    out("[heapstress] usage: heapstress [N] [shared] [SCALE] [ITER], N 1..8\n");
    return;
  }
  const uint64_t scale = numbers[1] == 0 ? 1 : numbers[1];
  const uint64_t iter =
      numbers[2] == 0 ? (80 / n == 0 ? 1 : 80 / n) : numbers[2];

  Capability shared_root = nullptr;
  Capability worker_quota = nullptr;
  Capability transfer_handle = nullptr;
  alignas(sizeof(Capability)) Capability transfer_block = nullptr;
  size_t shared_bytes = 0;
  if (shared) {
    for (uint32_t i = 0; i < init::HEAP_CALLS; ++i) {
      if (!capability_is_valid(s_heap_calls[i])) {
        out("[heapstress] heap.* is not available\n");
        return;
      }
    }
    shared_bytes = n * static_cast<size_t>(scale) * 1024 * 1024;
    if (shared_bytes < 4 * 1024 * 1024) {
      shared_bytes = 4 * 1024 * 1024;
    } else if (shared_bytes > 32 * 1024 * 1024) {
      shared_bytes = 32 * 1024 * 1024;
    }
    shared_root = launch::with_reclaim(
        s_starter,
        [&] {
          return invoke<Capability>(s_gate_invoke,
                                    s_heap_calls[init::HEAP_CALL_CREATE],
                                    s_vm_quota, shared_bytes);
        },
        [](Capability cap) {
          return sealing::is_sealed_as(OType::QuotaHeap, cap);
        });
    if (!sealing::is_sealed_as(OType::QuotaHeap, shared_root)) {
      out("[heapstress] FAILED: heap.create refused the shared heap\n");
      return;
    }
    transfer_handle = invoke<Capability>(
        s_gate_invoke, s_heap_calls[init::HEAP_CALL_ALLOC], shared_root,
        STRESS_TRANSFERS * sizeof(Capability), bounded(&transfer_block));
    init::HeapInfo root_info{};
    const int64_t info_st = invoke<int64_t>(
        s_gate_invoke, s_heap_calls[init::HEAP_CALL_INFO], shared_root,
        bounded(&root_info));
    const size_t worker_limit =
        (info_st == init::HEAP_OK &&
         root_info.limit > root_info.used + init::HEAP_NODE_COST_MAX)
            ? static_cast<size_t>(root_info.limit - root_info.used -
                                  init::HEAP_NODE_COST_MAX)
            : 0;
    if (sealing::is_sealed_as(OType::HeapAllocation, transfer_handle) &&
        capability_is_valid(transfer_block) && worker_limit > 0) {
      worker_quota = invoke<Capability>(
          s_gate_invoke, s_heap_calls[init::HEAP_CALL_DERIVE], shared_root,
          worker_limit, perms::Load);
    }
    if (!sealing::is_sealed_as(OType::QuotaHeap, worker_quota)) {
      invoke<int64_t>(s_gate_invoke, s_heap_calls[init::HEAP_CALL_DESTROY],
                      shared_root);
      out("[heapstress] FAILED: could not set up shared transfer or quota\n");
      return;
    }
  }

  for (size_t k = 0; k < STRESS_MAX; ++k) {
    s_stress_status[k] = launch::NOT_RUN;
    s_stress_started[k] = false;
  }
  LineBuffer banner;
  banner.str("[heapstress] ");
  banner.dec(n);
  if (shared) {
    banner.str(" instances of mstress.bin on one ");
    banner.dec(shared_bytes / (1024 * 1024));
    banner.str(" MiB shared heap; SCALE ");
  } else {
    banner.str(" instances of mstress.bin, each with a heap of its own; SCALE ");
  }
  banner.dec(scale);
  banner.str(", ITER ");
  banner.dec(iter);
  banner.str("\n");
  out(banner.buf);

  const Capability shared_caps[2] = {worker_quota, transfer_block};
  const uint64_t began = now_us();
  s_starter.budget_us = STRESS_BUDGET_US / static_cast<uint32_t>(n);
  for (size_t k = 0; k < n; ++k) {
    LineBuffer args;  // "-w <worker> <THREADS> <SCALE> <ITER>"
    args.str("-w ");
    args.dec(k);
    args.put(' ');
    args.dec(n);
    args.put(' ');
    args.dec(scale);
    args.put(' ');
    args.dec(iter);
    s_stress_started[k] = launch::start(
        s_starter, s_stress_slots[k], "mstress.bin", nullptr, 0, args.buf,
        shared ? shared_caps : nullptr, shared ? 2 : 0);
  }
  s_starter.budget_us = 0;
  for (size_t k = 0; k < n; ++k) {
    if (s_stress_started[k]) {
      launch::finish(s_starter, s_stress_slots[k], &s_stress_status[k]);
    }
  }
  const uint64_t took_ms = (now_us() - began) / 1000;

  size_t passed = 0;
  for (size_t k = 0; k < n; ++k) {
    LineBuffer result;
    result.str("[heapstress] worker ");
    result.dec(k);
    if (!s_stress_started[k]) {
      result.str(": FAILED, not started\n");
    } else if (s_stress_status[k] == 0) {
      result.str(": passed\n");
      passed += 1;
    } else if (s_stress_status[k] == launch::NOT_RUN) {
      result.str(": FAILED, ended without a status\n");
    } else {
      result.str(": FAILED, status ");
      result.dec(static_cast<uint64_t>(s_stress_status[k]));
      result.str("\n");
    }
    out(result.buf);
  }

  bool shared_ok = true;
  uint64_t contended = 0;
  if (shared) {
    size_t leftover = 0;
    const auto* slots = reinterpret_cast<const Capability*>(transfer_block);
    for (size_t i = 0; i < STRESS_TRANSFERS; ++i) {
      if (slots[i] != nullptr || capability_is_valid(slots[i])) {
        leftover += 1;
      }
    }
    const bool transfer_freed =
        invoke<int64_t>(s_gate_invoke, s_heap_calls[init::HEAP_CALL_FREE],
                        transfer_handle) == init::HEAP_OK;
    int64_t unswept = 0;
    for (uint64_t waits = 0; waits < STRESS_WAIT_CALLS; ++waits) {
      unswept = invoke<int64_t>(s_gate_invoke,
                                s_heap_calls[init::HEAP_CALL_WAIT],
                                shared_root, init::HEAP_WAIT_MAX_US);
      if (unswept <= 0) {
        break;
      }
    }
    init::HeapInfo worker_info{};
    worker_info.used = ~0ULL;
    const int64_t info_st = invoke<int64_t>(
        s_gate_invoke, s_heap_calls[init::HEAP_CALL_INFO], worker_quota,
        bounded(&worker_info));
    const uint64_t charged =
        info_st == init::HEAP_OK ? worker_info.used : ~0ULL;
    contended = info_st == init::HEAP_OK ? worker_info.contended : 0;
    const int64_t destroy_st = invoke<int64_t>(
        s_gate_invoke, s_heap_calls[init::HEAP_CALL_DESTROY], shared_root);

    shared_ok = leftover == 0 && transfer_freed && unswept == 0 &&
                info_st == init::HEAP_OK && charged == 0 &&
                destroy_st == init::HEAP_OK;
    LineBuffer report;
    report.str("[heapstress] shared heap: bytes still charged ");
    if (info_st == init::HEAP_OK) {
      report.dec(charged);
    } else {
      report.str("unknown");
    }
    report.str(", transfer slots left ");
    report.dec(leftover);
    report.str(", lock waits ");
    report.dec(contended);
    if (!transfer_freed) {
      report.str(", transfer free refused");
    }
    if (unswept != 0) {
      report.str(", sweeps not over");
    }
    if (destroy_st != init::HEAP_OK) {
      report.str(", heap.destroy failed");
    }
    report.str("\n");
    out(report.buf);
  }

  const bool all_ok = passed == n && shared_ok;
  LineBuffer summary;
  summary.str(all_ok ? "[heapstress] OK: " : "[heapstress] FAILED: ");
  summary.dec(passed);
  summary.str(" of ");
  summary.dec(n);
  summary.str(" passed, ");
  summary.dec(took_ms);
  summary.str(" ms");
  if (shared) {
    summary.str(", lock waits ");
    summary.dec(contended);
  }
  summary.str("\n");
  out(summary.buf);
}

// fpstress [N] [ROUNDS]: N instances of `fptest.bin` at once, each a thread
// that computes in floating point and is preempted by the others
// (external/apps/fptest.cpp; asm_macros.h, FLOATING POINT).
void cmd_fpstress(char* line) {
  if (!run_available()) {
    return;
  }
  char* rest = line;
  const char* first = first_word(rest, &rest);
  const char* second = first_word(rest, &rest);
  const size_t n = *first == '\0' ? 4
                                   : static_cast<size_t>(launch::parse_number(first));
  if (n == 0 || n > STRESS_MAX || (*first != '\0' && (*first < '0' || *first > '9'))) {
    out("[fpstress] usage: fpstress [N] [ROUNDS], N 1..8\n");
    return;
  }
  for (size_t k = 0; k < STRESS_MAX; ++k) {
    s_stress_status[k] = launch::NOT_RUN;
    s_stress_started[k] = false;
  }
  const uint64_t began = now_us();
  s_starter.budget_us = STRESS_BUDGET_US / static_cast<uint32_t>(n);
  for (size_t k = 0; k < n; ++k) {
    LineBuffer args;  // "-w <worker> [ROUNDS]"
    args.str("-w ");
    args.dec(k);
    if (*second != '\0') {
      args.put(' ');
      args.str(second);
    }
    s_stress_started[k] = launch::start(s_starter, s_stress_slots[k],
                                        "fptest.bin", nullptr, 0, args.buf);
  }
  s_starter.budget_us = 0;
  size_t passed = 0;
  for (size_t k = 0; k < n; ++k) {
    if (s_stress_started[k]) {
      launch::finish(s_starter, s_stress_slots[k], &s_stress_status[k]);
      passed += s_stress_status[k] == 0 ? 1 : 0;
    }
  }
  LineBuffer summary;
  summary.str(passed == n ? "[fpstress] OK: " : "[fpstress] FAILED: ");
  summary.dec(passed);
  summary.str(" of ");
  summary.dec(n);
  summary.str(" passed, ");
  summary.dec((now_us() - began) / 1000);
  summary.str(" ms\n");
  out(summary.buf);
}

// sealtest: compartment-minted sealing types (abi.hpp, "Sealing service";
// CORE_DESIGN.md §2.3), not part of the shell. `run sealtest.bin` checks
// keys, handles, derived rights and refusals as any client sees them; what a
// program cannot check is a type's LIFETIME, since it cannot free memory.
// This does: a page of the shell's own holds a type's record and an object
// of the type; the page is freed and, once a sweep has reclaimed it, the key
// and the handle -- both based in it -- have lost their tags and open
// nothing. The key and the handle are kept in `.bss`, which the sweep scans,
// and read back from there. Then the program half runs.
Capability s_sealtest_key = nullptr;
Capability s_sealtest_handle = nullptr;

void cmd_sealtest() {
  if (!capability_is_valid(s_seal_mint) || !capability_is_valid(s_seal_seal) ||
      !capability_is_valid(s_seal_unseal)) {
    out("[sealtest] the sealer's entry points were not found by name\n");
    return;
  }
  if (!capability_is_valid(s_gate_revoke_query) ||
      !capability_is_valid(s_gate_revoke_start) || !s_run_ready) {
    out("[sealtest] needs revoke_query, revoke_start and `run`\n");
    return;
  }
  using FnAlloc = decltype(&sys_vm_allocate);
  using FnDealloc = decltype(&sys_vm_deallocate);
  const Capability page = with_reclaim(
      [&] {
        return syscall::call<FnAlloc>(s_gate_invoke, s_gate_vm_alloc,
                                      s_self_comp, s_vm_quota, vm::PAGE_SIZE,
                                      0);
      },
      [](Capability c) { return capability_is_valid(c); });
  if (!capability_is_valid(page)) {
    out("[sealtest] could not allocate a page\n");
    return;
  }
  const uint64_t base = capability_get_base(page);
  // The record at the start of the page, the object 64 bytes in.
  const Capability record = capability_set_bounds(page, sizeof(Capability));
  const Capability object =
      capability_set_bounds(capability_set_address(page, base + 64), 64);
  s_sealtest_key = invoke<Capability>(s_gate_invoke, s_seal_mint, record);
  s_sealtest_handle =
      invoke<Capability>(s_gate_invoke, s_seal_seal, s_sealtest_key, object);
  const Capability payload = invoke<Capability>(
      s_gate_invoke, s_seal_unseal, s_sealtest_key, s_sealtest_handle);
  bool ok = sealing::is_sealed_as(OType::TypeKey, s_sealtest_key) &&
            sealing::is_sealed_as(OType::SealedObject, s_sealtest_handle) &&
            capability_is_valid(payload) &&
            capability_get_base(payload) == base + 64 + sizeof(Capability);
  out(ok ? "[sealtest] a type on a page of the shell's: key, object, payload OK\n"
         : "[sealtest] FAILED: could not mint, seal and unseal on the page\n");

  // Free the page. Until a sweep reclaims it the type still works (the page
  // is quarantined, not unmapped); after one that started after the free,
  // nothing based in it is tagged.
  syscall::call<FnDealloc>(s_gate_invoke, s_gate_vm_dealloc, s_self_comp,
                           s_vm_quota, page);
  out("[sealtest] record freed; waiting for a sweep...\n");
  revoke_sweep(s_gate_invoke, s_gate_revoke_start, s_gate_revoke_query,
               s_sched_block);

  const Capability key_after =
      *reinterpret_cast<volatile Capability*>(&s_sealtest_key);
  const Capability handle_after =
      *reinterpret_cast<volatile Capability*>(&s_sealtest_handle);
  const bool key_dead = !capability_is_valid(key_after);
  const bool handle_dead = !capability_is_valid(handle_after);
  const bool opens_nothing = !capability_is_valid(
      invoke<Capability>(s_gate_invoke, s_seal_unseal, key_after, handle_after));
  out(key_dead ? "[sealtest] after the sweep the key is untagged\n"
               : "[sealtest] FAILED: the key survived the sweep\n");
  out(handle_dead ? "[sealtest] after the sweep the handle is untagged\n"
                  : "[sealtest] FAILED: the handle survived the sweep\n");
  out(opens_nothing ? "[sealtest] the dead type opens nothing\n"
                    : "[sealtest] FAILED: the dead type still opens objects\n");
  ok = ok && key_dead && handle_dead && opens_nothing;
  s_sealtest_key = nullptr;
  s_sealtest_handle = nullptr;
  out(ok ? "[sealtest] lifetime OK; now the program\n"
         : "[sealtest] lifetime FAILED; now the program\n");

  int64_t status = launch::NOT_RUN;
  if (!launch::run(s_starter, "sealtest.bin", nullptr, 0, "", &status) ||
      status != 0) {
    out("[sealtest] FAILED: run sealtest.bin did not pass\n");
    ok = false;
  }
  out(ok ? "[sealtest] OK\n" : "[sealtest] FAILED\n");
}

// --- PAGE TEST (vm.hpp, PAGING) ----------------------------------------------
// The shell stays in RAM, as does what it allocates for itself: `init` did
// not make it pageable. What pages is what a pageable compartment allocates,
// so the test makes one, empty, and allocates for it.
//   pagetest             16 pages of data and capabilities go to swap and
//                        come back; then a capability on disk to memory that
//                        is freed is not built again when its page comes
//                        back, and one to live memory is.
//   pagetest fill <MiB>  writes MiB of memory and reads it all back: with
//                        less free RAM than that it pages for real
//                        (`make term MEM=128M PAGE_TEST=1`, then
//                        `pagetest fill 112`). Needs PAGE_TEST=1 (Makefile).
#if defined(SIGNETOS_PAGING)
Capability s_gate_page_test = nullptr;

struct PageArena {
  Capability quota = nullptr;
  Capability comp = nullptr;
};

bool arena_open(PageArena* a, size_t bytes) {
  using FnQuotaDerive = decltype(&sys_quota_vm_derive);
  using FnCompCreate = decltype(&sys_compartment_create);
  a->quota = with_reclaim(
      [&] {
        return syscall::call<FnQuotaDerive>(s_gate_invoke, s_gate_q_derive,
                                            s_vm_quota, bytes,
                                            perms::Load | perms::Store);
      },
      [](Capability q) { return sealing::is_sealed_as(OType::QuotaVm, q); });
  if (sealing::is_sealed_as(OType::QuotaVm, a->quota)) {
    // No image: an empty, pageable compartment, with the full handle, for
    // the shell to allocate into itself.
    a->comp = syscall::call<FnCompCreate>(s_gate_invoke, s_gate_comp_create,
                                          a->quota, nullptr, nullptr, nullptr,
                                          COMPARTMENT_PAGEABLE);
  }
  if (!capability_is_valid(a->comp)) {
    out("[pagetest] no compartment to allocate for\n");
    return false;
  }
  return true;
}

// Retried after a sweep: what an earlier test freed holds its addresses
// until one.
Capability arena_alloc(const PageArena& a, size_t bytes) {
  using FnAlloc = decltype(&sys_vm_allocate);
  return with_reclaim(
      [&] {
        return syscall::call<FnAlloc>(s_gate_invoke, s_gate_vm_alloc, a.comp,
                                      a.quota, bytes, 0u);
      },
      [](Capability m) { return capability_is_valid(m); });
}

void arena_close(PageArena* a) {
  using FnCompDestroy = decltype(&sys_compartment_destroy);
  using FnQuotaDestroy = decltype(&sys_quota_vm_destroy);
  if (capability_is_valid(a->comp)) {
    syscall::call<FnCompDestroy>(s_gate_invoke, s_gate_comp_destroy, a->comp);
  }
  if (capability_is_valid(a->quota)) {
    syscall::call<FnQuotaDestroy>(s_gate_invoke, s_gate_q_destroy, a->quota);
  }
}

// One of the kernel's paging counts (vm.hpp, PAGE_TEST_*), or ~0 if refused.
uint64_t page_count(uint64_t which) {
  using Fn = decltype(&sys_page_test);
  return syscall::call<Fn>(s_gate_invoke, s_gate_page_test, which, nullptr);
}

// The counts a test compares before and after. All zero if the kernel
// refuses: paging is off, or it was built without PAGE_TEST.
struct PagingStats {
  uint64_t slots;
  uint64_t free_frames;
  uint64_t reserve;
  uint64_t reads;
  uint64_t writes;
  uint64_t checks;
  uint64_t digest_errors;
};
PagingStats page_stats() {
  PagingStats st{};
  if (page_count(vm::PAGE_TEST_SLOTS) == ~0ULL) {
    return st;
  }
  st.slots = page_count(vm::PAGE_TEST_SLOTS);
  st.free_frames = page_count(vm::PAGE_TEST_FREE_FRAMES);
  st.reserve = page_count(vm::PAGE_TEST_RESERVE);
  st.reads = page_count(vm::PAGE_TEST_READS);
  st.writes = page_count(vm::PAGE_TEST_WRITES);
  st.checks = page_count(vm::PAGE_TEST_CHECKS);
  st.digest_errors = page_count(vm::PAGE_TEST_DIGEST_ERRORS);
  return st;
}

// Sends `mem`'s pages to swap and waits, up to 5 s, until they are there.
bool evict(Capability mem) {
  using Fn = decltype(&sys_page_test);
  if (syscall::call<Fn>(s_gate_invoke, s_gate_page_test, vm::PAGE_TEST_EVICT,
                        mem) == ~0ULL) {
    return false;
  }
  for (int i = 0; i < 5000 && page_count(vm::PAGE_TEST_EVICTING) != 0; ++i) {
    sleep_us(1000);
  }
  return page_count(vm::PAGE_TEST_EVICTING) == 0;
}

// Touches each page of `mem`, for pages brought in after the ones a test
// sends out: the last few brought in never go (paging.cpp, RECENT).
void touch(Capability mem) {
  auto* w = reinterpret_cast<volatile uint64_t*>(mem);
  for (size_t off = 0; off < capability_get_length(mem); off += vm::PAGE_SIZE) {
    w[off / 8] = 1;
  }
}

constexpr size_t PT_WORDS = vm::PAGE_SIZE / sizeof(uint64_t);

void pagetest_basic() {
  constexpr size_t PAGES = 16;
  PageArena a;
  if (!arena_open(&a, (PAGES + 8) * vm::PAGE_SIZE + 64 * 1024)) {
    arena_close(&a);
    return;
  }
  const Capability mem = arena_alloc(a, PAGES * vm::PAGE_SIZE);
  const Capability spacer = arena_alloc(a, 4 * vm::PAGE_SIZE);
  if (!capability_is_valid(mem) || !capability_is_valid(spacer)) {
    out("[pagetest] could not allocate\n");
    arena_close(&a);
    return;
  }
  // Each page: a capability to its own middle in its first granule, and
  // every other word its page and place.
  auto* w = reinterpret_cast<volatile uint64_t*>(mem);
  auto* c = reinterpret_cast<volatile Capability*>(mem);
  auto middle = [&](size_t p) {
    return capability_set_address(
        mem, capability_get_base(mem) + (p * vm::PAGE_SIZE) + 2048);
  };
  // Counted from before the pages are written: the pager may send one out
  // on its own (vm.hpp, FRAMES) before the test asks it to.
  const PagingStats before = page_stats();
  for (size_t p = 0; p < PAGES; ++p) {
    c[p * PT_WORDS / 2] = middle(p);
    for (size_t i = 2; i < PT_WORDS; ++i) {
      w[(p * PT_WORDS) + i] = (p << 32) | i;
    }
  }
  touch(spacer);
  if (!evict(mem)) {
    out("[pagetest] the pages did not go out\n");
    arena_close(&a);
    return;
  }
  const PagingStats out_st = page_stats();
  size_t wrong = 0;
  for (size_t p = 0; p < PAGES; ++p) {
    const Capability got = c[p * PT_WORDS / 2];
    wrong += (capability_is_valid(got) &&
              __builtin_cheri_equal_exact(got, middle(p)))
                 ? 0
                 : 1;
    for (size_t i = 2; i < PT_WORDS; ++i) {
      wrong += (w[(p * PT_WORDS) + i] == ((p << 32) | i)) ? 0 : 1;
    }
  }
  const PagingStats after = page_stats();
  const uint64_t went = out_st.writes - before.writes;
  const uint64_t came = after.reads - out_st.reads;
  out_dec("[pagetest] out and back: ", went, " pages out, ");
  out_dec("", came, " back in, ");
  out_dec("", wrong, " words or capabilities wrong");
  out(went >= PAGES && came >= PAGES && wrong == 0 ? " -- OK\n"
                                                    : " -- FAILED\n");
  arena_close(&a);
}

void pagetest_revoke() {
  PageArena a;
  if (!arena_open(&a, 8 * vm::PAGE_SIZE + 64 * 1024)) {
    arena_close(&a);
    return;
  }
  const Capability target = arena_alloc(a, vm::PAGE_SIZE);
  const Capability holder = arena_alloc(a, vm::PAGE_SIZE);
  const Capability spacer = arena_alloc(a, 4 * vm::PAGE_SIZE);
  if (!capability_is_valid(target) || !capability_is_valid(holder) ||
      !capability_is_valid(spacer)) {
    out("[pagetest] could not allocate\n");
    arena_close(&a);
    return;
  }
  auto* h = reinterpret_cast<volatile Capability*>(holder);
  h[0] = target;  // freed while the holder is on disk
  h[1] = spacer;  // live throughout
  touch(spacer);
  const PagingStats before = page_stats();
  if (!evict(holder)) {
    out("[pagetest] the holder did not go out\n");
    arena_close(&a);
    return;
  }
  // Freed, then a sweep: one that starts after the free reclaims it, once
  // the holder has been read back and checked.
  using FnDealloc = decltype(&sys_vm_deallocate);
  syscall::call<FnDealloc>(s_gate_invoke, s_gate_vm_dealloc, a.comp, a.quota,
                           target);
  revoke_sweep(s_gate_invoke, s_gate_revoke_start, s_gate_revoke_query,
               s_sched_block);
  const PagingStats after = page_stats();
  const bool gone = !capability_is_valid(h[0]);  // the holder comes back here
  const bool kept = capability_is_valid(h[1]);
  out_dec("[pagetest] revocation: ", after.checks - before.checks,
          " pages checked on disk; ");
  out(gone ? "the freed one's capability stayed gone, "
           : "the freed one's capability CAME BACK, ");
  out(kept ? "the live one's came back" : "the live one's was LOST");
  out(after.checks > before.checks && gone && kept ? " -- OK\n"
                                                   : " -- FAILED\n");
  arena_close(&a);
}

void pagetest_fill(const char* arg) {
  constexpr size_t CHUNK = 4 * 1024 * 1024;
  constexpr size_t MAX_CHUNKS = 64;
  size_t mib = 0;
  for (; *arg >= '0' && *arg <= '9'; ++arg) {
    mib = (mib * 10) + static_cast<size_t>(*arg - '0');
  }
  const size_t chunks = (mib * 1024 * 1024 + CHUNK - 1) / CHUNK;
  if (chunks == 0 || chunks > MAX_CHUNKS) {
    out_dec("[pagetest] usage: pagetest fill <MiB>, 1 to ",
            MAX_CHUNKS * CHUNK / (1024 * 1024), "\n");
    return;
  }
  PageArena a;
  if (!arena_open(&a, (chunks * CHUNK) + (1024 * 1024))) {
    arena_close(&a);
    return;
  }
  Capability mem[MAX_CHUNKS];  // the first `chunks`, set below
  for (size_t k = 0; k < chunks; ++k) {
    mem[k] = arena_alloc(a, CHUNK);
    if (!capability_is_valid(mem[k])) {
      out("[pagetest] could not allocate: no more pageable memory than swap "
          "holds (vm.hpp, SWAP)\n");
      arena_close(&a);
      return;
    }
  }
  constexpr size_t PAGES = CHUNK / vm::PAGE_SIZE;
  auto mark = [](size_t k, size_t p) {
    return ((k << 32) | p) ^ 0x5A5A5A5A00000000ULL;
  };
  // One phase, writing or reading back: its time, and what paged meanwhile.
  PagingStats st = page_stats();
  const uint64_t spare =
      st.free_frames > st.reserve ? st.free_frames - st.reserve : 0;
  out_dec("[pagetest] fill: ", chunks * PAGES, " pages, with ");
  out_dec("", spare * vm::PAGE_SIZE / (1024 * 1024),
          " MiB of RAM free for them\n");
  size_t wrong = 0;
  for (int phase = 0; phase < 2; ++phase) {
    const uint64_t t0 = now_us();
    for (size_t k = 0; k < chunks; ++k) {
      auto* w = reinterpret_cast<volatile uint64_t*>(mem[k]);
      for (size_t p = 0; p < PAGES; ++p) {
        if (phase == 0) {
          w[p * PT_WORDS] = mark(k, p);
        } else {
          wrong += w[p * PT_WORDS] == mark(k, p) ? 0 : 1;
        }
      }
    }
    const PagingStats now = page_stats();
    out(phase == 0 ? "[pagetest]   written" : "[pagetest]   read back");
    out_dec(" in ", (now_us() - t0) / 1000, " ms: ");
    out_dec("", now.writes - st.writes, " pages out, ");
    out_dec("", now.reads - st.reads, " in\n");
    st = now;
  }
  out_dec("[pagetest] fill: ", wrong, " wrong");
  out(wrong == 0 ? " -- OK\n" : " -- FAILED\n");
  arena_close(&a);
}

void cmd_pagetest(char* args) {
  s_gate_page_test = rw_table()[SLOT_SYS_PAGE_TEST];
  if (!capability_is_valid(s_gate_page_test) || page_stats().slots == 0) {
    out("[pagetest] paging is off, or the kernel was built without "
        "PAGE_TEST=1\n");
    return;
  }
  char* rest = nullptr;
  const char* sub = first_word(args, &rest);
  if (str_eq(sub, "fill")) {
    pagetest_fill(rest);
  } else {
    pagetest_basic();
    pagetest_revoke();
  }
}
#else   // !SIGNETOS_PAGING
void cmd_pagetest(char*) {
  out("[pagetest] this system was built without paging (PAGING=0)\n");
}
#endif  // SIGNETOS_PAGING

// Runs one command line (edited in place to split off arguments). False means
// the console should end.
bool execute(char* line) {
  char* rest = nullptr;
  const char* cmd = first_word(line, &rest);
  if (str_eq(cmd, "help")) {
    print_help();
  } else if (str_eq(cmd, "ls")) {
    cmd_ls(rest);
  } else if (str_eq(cmd, "cat")) {
    cmd_cat(rest);
  } else if (str_eq(cmd, "write") || str_eq(cmd, "append")) {
    char* text = nullptr;
    const char* name = first_word(rest, &text);
    cmd_write(name, text, str_eq(cmd, "append"));
  } else if (str_eq(cmd, "mkdir")) {
    cmd_mkdir(rest);
  } else if (str_eq(cmd, "rm")) {
    cmd_rm(rest);
  } else if (str_eq(cmd, "mv")) {
    char* to = nullptr;
    const char* from = first_word(rest, &to);
    cmd_mv(from, to);
  } else if (str_eq(cmd, "freeze")) {
    cmd_freeze(rest);
  } else if (str_eq(cmd, "df")) {
    cmd_df();
  } else if (str_eq(cmd, "net")) {
    cmd_net();
  } else if (str_eq(cmd, "nettest")) {
    cmd_nettest();
  } else if (str_eq(cmd, "httptest")) {
    cmd_httptest(rest);
  } else if (str_eq(cmd, "nputest")) {
    cmd_nputest();
  } else if (str_eq(cmd, "quotatest")) {
    cmd_quotatest();
  } else if (str_eq(cmd, "run")) {
    cmd_run(rest);
  } else if (str_eq(cmd, "link")) {
    cmd_link(rest);
  } else if (str_eq(cmd, "unlink")) {
    cmd_unlink(rest);
  } else if (str_eq(cmd, "sealtest")) {
    cmd_sealtest();
  } else if (str_eq(cmd, "heapstress")) {
    cmd_heapstress(rest);
  } else if (str_eq(cmd, "fpstress")) {
    cmd_fpstress(rest);
  } else if (str_eq(cmd, "pagetest")) {
    cmd_pagetest(rest);
  } else if (str_eq(cmd, "shutdown")) {
    return false;
  } else {
    out("[shell]    unknown command: ");
    out(cmd);
    out(" (try 'help')\n");
  }
  return true;
}

// --- Console -----------------------------------------------------------------

// What has been typed, once something has (`uart.read` sleeps until then);
// 0 if the console cannot sleep (its interrupt is not routed).
size_t read_input(char* buf, size_t max) {
  Capability b = capability_set_bounds(reinterpret_cast<Capability>(buf), max);
  return static_cast<size_t>(invoke<uint64_t>(s_gate_invoke, s_uart_read, b));
}

void echo(char c) {
  const char s[2] = {c, '\0'};
  out(s);
}

// The line being typed: a small buffer of the shell's at first, then memory
// twice the size whenever it fills up.
char s_first_line[256];
char* s_line = s_first_line;
size_t s_line_size = sizeof(s_first_line);

// Room in `s_line`, which holds `length` characters, for one more and a NUL;
// false if there is no memory for it.
bool line_room(size_t length) {
  if (length + 2 <= s_line_size) {
    return true;
  }
  const size_t size =
      s_line_size < vm::PAGE_SIZE ? vm::PAGE_SIZE : 2 * s_line_size;
  char* const bigger = alloc_bytes(size);
  if (bigger == nullptr) {
    return false;
  }
  for (size_t i = 0; i < length; ++i) {
    bigger[i] = s_line[i];
  }
  if (s_line != s_first_line) {
    free_bytes(s_line);
  }
  s_line = bigger;
  s_line_size = size;
  return true;
}

// Line editing is Enter and Backspace; the terminal is in raw mode under
// QEMU, so Enter arrives as '\r'. Returns when `shutdown` is entered.
void console_loop() {
  size_t len = 0;
  out("SignetOS> ");
  for (;;) {
    char in[16];
    const size_t n = read_input(in, sizeof(in));
    if (n == 0) {
      yield();  // nothing to sleep on: poll
      continue;
    }
    for (size_t i = 0; i < n; ++i) {
      const char c = in[i];
      if (c == '\r' || c == '\n') {
        out("\n");
        s_line[len] = '\0';
        if (len > 0 && !execute(s_line)) {
          return;
        }
        len = 0;
        out("SignetOS> ");
      } else if (c == 0x7f || c == 0x08) {  // DEL or BS
        if (len > 0) {
          len -= 1;
          out("\b \b");
        }
      } else if (c >= 0x20 && c < 0x7f && line_room(len)) {
        s_line[len++] = c;
        echo(c);
      }
    }
  }
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("shell")

// Interactive single-file powerbox (`fs.grant`, user/abi.hpp). Runs on the
// calling program's thread inside the shell compartment while the shell's own
// thread is waiting in `launch::finish`. Resolves strictly under `/home`,
// asks the console user before checking or opening anything (default deny,
// optional downgrade to read-only), refuses directories and the program's
// `model` pick, and records every granted handle on `s_grant_slot` so
// `launch::finish` closes it when the program exits.
extern "C" Capability fs_grant_entry(Capability path_cap, uint32_t rights) {
  if (__atomic_exchange_n(&s_grant_busy, 1u, __ATOMIC_ACQUIRE) != 0) {
    return init::status_cap(init::FS_BUSY);
  }
  struct BusyGuard {
    ~BusyGuard() { __atomic_store_n(&s_grant_busy, 0u, __ATOMIC_RELEASE); }
  } guard;

  launch::Slot* const slot = s_grant_slot;
  if (!s_fs_ready || slot == nullptr ||
      !sealing::is_sealed_as(OType::QuotaVm, slot->quota) ||
      !sealing::is_sealed_as(OType::EntryPoint, s_uart_read)) {
    return init::status_cap(init::FS_PERMISSION);
  }
  if (slot->extra_fs_count >= launch::EXTRA_FS_MAX) {
    return init::status_cap(init::FS_QUOTA);
  }
  const uint32_t req_rights = rights & init::FS_ALL;
  if (req_rights == 0) {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  if (!capability_is_valid(path_cap) || sealing::is_sealed(path_cap) ||
      !capability_has_perms(path_cap, perms::Load)) {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  const uint64_t base = capability_get_base(path_cap);
  const uint64_t end = base + capability_get_length(path_cap);
  const uint64_t addr = capability_get_address(path_cap);
  if (addr < base || addr >= end) {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  const uint64_t avail = end - addr;
  const auto* src = reinterpret_cast<const char*>(path_cap);
  char path[129];
  size_t len = 0;
  for (; len < sizeof(path) - 1 && len < avail && src[len] != '\0'; ++len) {
    const unsigned char c = static_cast<unsigned char>(src[len]);
    // Printable non-space ASCII only: prevents terminal escape spoofing.
    if (c <= 0x20 || c >= 0x7f) {
      return init::status_cap(init::FS_BAD_REQUEST);
    }
    path[len] = static_cast<char>(c);
  }
  if (len == 0 || (len < avail && src[len] != '\0') || path[0] == '/') {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  path[len] = '\0';
  // Reject empty segments, "." and ".." components.
  for (size_t i = 0; i < len;) {
    size_t seg = i;
    while (i < len && path[i] != '/') {
      ++i;
    }
    const size_t slen = i - seg;
    if (slen == 0 || (slen == 1 && path[seg] == '.') ||
        (slen == 2 && path[seg] == '.' && path[seg + 1] == '.')) {
      return init::status_cap(init::FS_BAD_REQUEST);
    }
    if (i < len) {
      ++i;
      if (i == len) {
        return init::status_cap(init::FS_BAD_REQUEST);  // trailing '/'
      }
    }
  }
  if (s_grant_deny_path[0] != '\0' && str_eq(path, s_grant_deny_path)) {
    out("\n[grant]    refused: ");
    out(slot->program);
    out(" may not request its own model file\n");
    return init::status_cap(init::FS_PERMISSION);
  }

  // Prompt the human BEFORE looking up the path (no existence oracle).
  const bool wants_write = (req_rights & (init::FS_ADD | init::FS_CHANGE)) != 0;
  out("\n[grant]    ");
  out(slot->program);
  out(" asks for ");
  out(wants_write ? ((req_rights & init::FS_CHANGE) != 0 ? "read/write"
                                                         : "read/append")
                  : "read-only");
  out(" access to /home/");
  out(path);
  out(wants_write ? "\n[grant]    allow? [y]es / [r]ead-only / [N]o: "
                  : "\n[grant]    allow? [y/N]: ");

  char choice = '\0';
  bool done = false;
  while (!done) {
    char in[16];
    const size_t n = read_input(in, sizeof(in));
    if (n == 0) {
      return init::status_cap(init::FS_PERMISSION);
    }
    for (size_t i = 0; i < n; ++i) {
      const char c = in[i];
      if (c == '\r' || c == '\n') {
        out("\n");
        done = true;
        break;
      }
      if (choice == '\0' && c > 0x20 && c < 0x7f) {
        choice = c;
        echo(c);
      }
    }
  }

  uint32_t approved = 0;
  if (choice == 'y' || choice == 'Y') {
    approved = req_rights;
  } else if (wants_write && (choice == 'r' || choice == 'R')) {
    approved = init::FS_READ;
  } else {
    out("[grant]    denied\n");
    return init::status_cap(init::FS_PERMISSION);
  }

  Capability handle =
      fs<Capability>(init::FS_CALL_OPEN, s_roots[ROOT_HOME].handle,
                     ro_str(path), approved, slot->quota);
  int64_t status = status_of(handle);
  if (status == init::FS_NOT_FOUND && (approved & init::FS_ADD) != 0) {
    // Charge newly created files to the program's own disk quota when it has
    // one so its writes stay bounded by that quota and can extend the file.
    Capability payer = s_roots[ROOT_DISK].handle;
    for (uint32_t i = 0; i < slot->seed_count && i < init::MANIFEST_MAX; ++i) {
      if (((slot->fs_seeds >> i) & 1) != 0 &&
          sealing::is_sealed_as(OType::FsQuota, slot->seeds[i])) {
        init::FsStat qst{};
        if (fs(init::FS_CALL_STAT, slot->seeds[i], bounded(&qst)) ==
                init::FS_OK &&
            (qst.rights & init::FS_ADD) != 0) {
          payer = slot->seeds[i];
          break;
        }
      }
    }
    const Capability created = fs<Capability>(
        init::FS_CALL_CREATE, s_roots[ROOT_HOME].handle, ro_str(path), payer,
        0u, s_vm_quota);
    status = status_of(created);
    if (status == init::FS_OK) {
      // Re-open with exact `approved` rights (no FS_LINK) under `slot->quota`.
      fs(init::FS_CALL_CLOSE, created);
      handle = fs<Capability>(init::FS_CALL_OPEN, s_roots[ROOT_HOME].handle,
                              ro_str(path), approved, slot->quota);
      status = status_of(handle);
    }
  }
  if (status != init::FS_OK) {
    fs_fail("grant", status);
    return init::status_cap(status);
  }
  if (!sealing::is_sealed_as(OType::FsFile, handle)) {
    fs(init::FS_CALL_CLOSE, handle);
    out("[grant]    refused: only single files may be granted on demand\n");
    return init::status_cap(init::FS_IS_DIR);
  }
  slot->extra_fs[slot->extra_fs_count++] = handle;
  out("[grant]    granted /home/");
  out(path);
  out(approved == init::FS_READ ? " (read-only)\n" : " (read/write)\n");
  return handle;
}

// Interactive HTTP endpoint powerbox (`http.grant`, user/abi.hpp). Runs on the
// calling program's thread inside the shell compartment while the shell's own
// thread is waiting in `launch::finish`. Validates all fields strictly, prompts
// the console user BEFORE resolving DNS or opening anything (default deny,
// optional downgrade to GET-only), mints a tightly pinned HttpEndpoint with
// HTTP_RIGHT_CALL only (no DERIVE) backed by a per-grant NetQuota funded from
// the program's VM quota, and records both on `s_grant_slot` so `launch::finish`
// revokes them on exit.
extern "C" Capability http_grant_entry(Capability req_cap) {
  if (__atomic_exchange_n(&s_grant_busy, 1u, __ATOMIC_ACQUIRE) != 0) {
    return init::status_cap(init::HTTP_BUSY);
  }
  struct BusyGuard {
    ~BusyGuard() { __atomic_store_n(&s_grant_busy, 0u, __ATOMIC_RELEASE); }
  } guard;

  launch::Slot* const slot = s_grant_slot;
  if (!s_http_ready || !s_net_ready || slot == nullptr ||
      !sealing::is_sealed_as(OType::QuotaVm, slot->quota) ||
      !sealing::is_sealed_as(OType::EntryPoint, s_uart_read)) {
    return init::status_cap(init::HTTP_PERMISSION);
  }
  if (slot->extra_http_count >= launch::EXTRA_HTTP_MAX ||
      slot->extra_net_count >= launch::EXTRA_NET_MAX) {
    return init::status_cap(init::HTTP_TOO_LARGE);
  }
  if (!capability_is_valid(req_cap) || sealing::is_sealed(req_cap) ||
      !capability_has_perms(req_cap, perms::Load)) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }
  const uint64_t base = capability_get_base(req_cap);
  const uint64_t end = base + capability_get_length(req_cap);
  const uint64_t addr = capability_get_address(req_cap);
  if (addr < base || addr > end ||
      end - addr < sizeof(init::HttpGrantRequest)) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  init::HttpGrantRequest req;
  zero_mem(&req, sizeof(req));
  const auto* src = reinterpret_cast<const uint8_t*>(req_cap);
  auto* dst = reinterpret_cast<uint8_t*>(&req);
  for (size_t i = 0; i < sizeof(req); ++i) dst[i] = src[i];

  const uint16_t port = req.port == 0 ? uint16_t{80} : req.port;
  if (req.methods == 0 || (req.methods & ~init::HTTP_METHOD_ALL) != 0 ||
      !safe_http_host(req.host, sizeof(req.host)) ||
      !safe_http_prefix(req.path_prefix, sizeof(req.path_prefix))) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  // Prompt the human BEFORE any DNS lookup or network contact (zero oracle).
  const bool wants_write =
      (req.methods & (init::HTTP_METHOD_POST | init::HTTP_METHOD_PUT |
                      init::HTTP_METHOD_DELETE)) != 0;
  out("\n[grant]    ");
  out(slot->program);
  out(" asks for HTTP ");
  out_http_methods(req.methods);
  out(" access to http://");
  out(req.host);
  if (port != 80) {
    out_dec(":", port, "");
  }
  out(req.path_prefix);
  out(wants_write ? "\n[grant]    allow? [y]es / [g]et-only / [N]o: "
                  : "\n[grant]    allow? [y/N]: ");

  char choice = '\0';
  bool done = false;
  while (!done) {
    char in[16];
    const size_t n = read_input(in, sizeof(in));
    if (n == 0) {
      return init::status_cap(init::HTTP_PERMISSION);
    }
    for (size_t i = 0; i < n; ++i) {
      const char c = in[i];
      if (c == '\r' || c == '\n') {
        out("\n");
        done = true;
        break;
      }
      if (choice == '\0' && c > 0x20 && c < 0x7f) {
        choice = c;
        echo(c);
      }
    }
  }

  uint32_t approved = 0;
  if (choice == 'y' || choice == 'Y') {
    approved = req.methods;
  } else if (wants_write && (choice == 'g' || choice == 'G')) {
    approved = init::HTTP_METHOD_GET;
  } else {
    out("[grant]    denied\n");
    return init::status_cap(init::HTTP_PERMISSION);
  }

  uint32_t ip = 0;
  if (!dns_resolve_a(req.host, &ip)) {
    out("[grant]    failed: could not resolve host ");
    out(req.host);
    out("\n");
    return init::status_cap(init::HTTP_NET_ERROR);
  }

  // Bounded per-grant NetQuota funded by the program's own VM quota.
  init::NetQuotaSpec qspec{64 * 1024, 256 * 1024, 2, init::NET_RIGHT_PAY, 0};
  Capability grant_quota = net_call<Capability>(
      init::NET_CALL_QUOTA, s_net_quota, bounded(&qspec), slot->quota);
  if (!sealing::is_sealed_as(OType::NetQuota, grant_quota)) {
    out("[grant]    failed: could not allocate net quota\n");
    return init::status_cap(init::HTTP_NO_MEMORY);
  }

  alignas(16) init::HttpEndpointSpec spec;
  zero_mem(&spec, sizeof(spec));
  spec.ip = ip;
  spec.port = port;
  spec.methods = approved;
  spec.rights = init::HTTP_RIGHT_CALL;  // never grant DERIVE to the app
  spec.max_req_bytes =
      (approved & (init::HTTP_METHOD_POST | init::HTTP_METHOD_PUT)) != 0
          ? 4096u
          : 0u;
  spec.max_resp_bytes = 16384u;
  for (size_t i = 0; i < sizeof(spec.host); ++i) spec.host[i] = req.host[i];
  for (size_t i = 0; i < sizeof(spec.path_prefix); ++i) {
    spec.path_prefix[i] = req.path_prefix[i];
  }

  Capability ep = http_call<Capability>(
      init::HTTP_CALL_ENDPOINT, s_net_reach, grant_quota, bounded(&spec),
      nullptr, slot->quota);
  if (!sealing::is_sealed_as(OType::SealedObject, ep)) {
    net_call(init::NET_CALL_CLOSE, grant_quota);
    const int64_t err = init::cap_error(ep, init::HTTP_NET_ERROR);
    out("[grant]    failed: ");
    out(launch::http_status_name(err));
    out("\n");
    return init::status_cap(err);
  }

  slot->extra_net[slot->extra_net_count++] = grant_quota;
  slot->extra_http[slot->extra_http_count++] = ep;
  out("[grant]    granted http://");
  out(spec.host);
  if (port != 80) {
    out_dec(":", port, "");
  }
  out(spec.path_prefix);
  out(" (");
  out_http_methods(approved);
  out(")\n");
  return ep;
}

// TODO: This is hacky (multiplexing one-time init vs scheduled thread entry:
// `init` calls it once with the timebase, and starts the thread with no
// argument). Let's make this be nicer.
extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();

  Capability self_comp = rw[compartment::SLOT_SELF];
  Capability vm_quota = rw[SLOT_VM_QUOTA];

  // The manifest's slots (SHELL_MANIFEST above): entry i is slot SEED_BASE + i.
  Capability thread_quota = rw[SLOT_THREAD_QUOTA];
  Capability gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  Capability gate_thread_create = rw[SLOT_SYS_THREAD_CREATE];
  Capability uart_sentry = rw[SLOT_UART_SENTRY];
  Capability naming_lookup = rw[SLOT_NAMING_LOOKUP];
  Capability uart_read = rw[SLOT_UART_READ];
  // For `run`: memory for the image, a sub-quota for the program's
  // compartment, and the means to create and take down the compartment.
  Capability gate_vm_alloc = rw[SLOT_SYS_VM_ALLOC];
  Capability gate_vm_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  Capability gate_q_derive = rw[SLOT_SYS_QUOTA_VM_DERIVE];
  Capability gate_q_destroy = rw[SLOT_SYS_QUOTA_VM_DESTROY];
  Capability gate_comp_create = rw[SLOT_SYS_COMP_CREATE];
  Capability gate_comp_destroy = rw[SLOT_SYS_COMP_DESTROY];
  // CPU bandwidth: the compartment's own node, which every program's node is
  // derived under.
  Capability sched_quota = rw[SLOT_SCHED_QUOTA];

  if (!sealing::is_sealed_as(OType::Compartment, self_comp) ||
      !sealing::is_sealed_as(OType::QuotaVm, vm_quota) ||
      !sealing::is_sealed_as(OType::QuotaThreadMem, thread_quota) ||
      !sealing::is_sealed_as(OType::QuotaSched, sched_quota) ||
      !sealing::is_sealed_as(OType::EntryPoint, uart_sentry) ||
      !sealing::is_sealed_as(OType::EntryPoint, naming_lookup)) {
    return -1;
  }

  // One-time setup: `init` calls in with the timebase before the shell's
  // thread first runs.
  if (capability_is_valid(arg)) {
    if (capability_get_length(arg) >= sizeof(uint64_t)) {
      const uint64_t hz = *reinterpret_cast<const uint64_t*>(arg);
      if (hz >= 1'000'000) {
        s_ticks_per_us = hz / 1'000'000;
      }
    }
    return 0;
  }

  // ---- The shell's scheduled thread ----------------------------------------
  s_gate_invoke = gate_invoke;
  s_gate_thread_create = gate_thread_create;
  s_uart = uart_sentry;
  s_uart_read = uart_read;
  s_vm_quota = vm_quota;
  s_thread_quota = thread_quota;
  s_my_quota = sched_quota;

  s_sched_derive =
      lookup_name(gate_invoke, naming_lookup, "sched.quota_derive");
  s_sched_destroy =
      lookup_name(gate_invoke, naming_lookup, "sched.quota_destroy");
  s_sched_query = lookup_name(gate_invoke, naming_lookup, "sched.quota_query");
  s_sched_register =
      lookup_name(gate_invoke, naming_lookup, "sched.thread_register");
  s_sched_yield = lookup_name(gate_invoke, naming_lookup, "sched.yield");
  s_sched_block = lookup_name(gate_invoke, naming_lookup, "sched.block");
  if (!capability_is_valid(s_sched_derive) ||
      !capability_is_valid(s_sched_destroy) ||
      !capability_is_valid(s_sched_query) ||
      !capability_is_valid(s_sched_register) ||
      !capability_is_valid(s_sched_yield) ||
      !capability_is_valid(s_sched_block)) {
    out("[shell]    sched.* lookup FAILED\n");
    return -1;
  }
  out("[shell]    Running on the scheduler; sched.* resolved by name\n");

  // The file system. Anything missing turns the file commands off.
  s_roots[ROOT_HOME].handle = rw[SLOT_HOME];
  s_roots[ROOT_BIN].handle = rw[SLOT_BIN];
  s_roots[ROOT_APPS].handle = rw[SLOT_APPS];
  s_roots[ROOT_DISK].handle = rw[SLOT_DISK];
  s_fs_ready = true;
  for (const Root& root : s_roots) {
    const OType type =
        &root == &s_roots[ROOT_DISK] ? OType::FsQuota : OType::FsDir;
    s_fs_ready = s_fs_ready && sealing::is_sealed_as(type, root.handle);
  }
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    s_fs[i] = lookup_name(gate_invoke, naming_lookup, init::FS_CALL_NAMES[i]);
    s_fs_ready = s_fs_ready && capability_is_valid(s_fs[i]);
  }
  out(s_fs_ready
          ? "[shell]    fs.* resolved by name; /home, /bin, /apps and the disk "
            "quota received\n"
          : "[shell]    WARNING: no file system (fs.* or a handle is missing); "
            "file commands disabled\n");

  // The sealer: granted to programs that ask, and used by `sealtest`. Not
  // having it costs nothing else.
  s_seal_mint = lookup_name(gate_invoke, naming_lookup, "seal.mint");
  s_seal_derive = lookup_name(gate_invoke, naming_lookup, "seal.derive");
  s_seal_seal = lookup_name(gate_invoke, naming_lookup, "seal.seal");
  s_seal_unseal = lookup_name(gate_invoke, naming_lookup, "seal.unseal");
  if (!capability_is_valid(s_seal_mint) || !capability_is_valid(s_seal_derive) ||
      !capability_is_valid(s_seal_seal) || !capability_is_valid(s_seal_unseal)) {
    out("[shell]    WARNING: seal.* not found by name; programs cannot be "
        "granted sealing\n");
  }

  // The heap service: granted to programs that ask, and used by
  // `heapstress shared`. Not having it costs nothing else.
  bool heap_found = true;
  for (uint32_t i = 0; i < init::HEAP_CALLS; ++i) {
    s_heap_calls[i] =
        lookup_name(gate_invoke, naming_lookup, init::HEAP_CALL_NAMES[i]);
    heap_found = heap_found && capability_is_valid(s_heap_calls[i]);
  }
  if (!heap_found) {
    out("[shell]    WARNING: heap.* not found by name; programs cannot be "
        "granted the heap service\n");
  }

  // The network service: separate reach (access) and quota (budget) handles.
  s_net_reach = rw[SLOT_NET_REACH];
  s_net_quota = rw[SLOT_NET_QUOTA];
  s_net_ready = sealing::is_sealed_as(OType::NetReach, s_net_reach) &&
                sealing::is_sealed_as(OType::NetQuota, s_net_quota);
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    s_net[i] = lookup_name(gate_invoke, naming_lookup, init::NET_CALL_NAMES[i]);
    s_net_ready = s_net_ready && capability_is_valid(s_net[i]);
  }
  out(s_net_ready
          ? "[shell]    net.* resolved by name; reach and network quota received\n"
          : "[shell]    WARNING: no network service (net.* or handles missing)\n");

  // The HTTP policy service (`http.*`), built on `net` and `sealer`.
  s_http_ready = true;
  for (uint32_t i = 0; i < init::HTTP_CALLS; ++i) {
    s_http[i] = lookup_name(gate_invoke, naming_lookup, init::HTTP_CALL_NAMES[i]);
    s_http_ready = s_http_ready && capability_is_valid(s_http[i]);
  }
  out(s_http_ready
          ? "[shell]    http.* resolved by name\n"
          : "[shell]    WARNING: no http service (http.* missing)\n");

  // Programs: `run` needs the file system above, the view of `/bin`, and all
  // of these. The manifest asks `init` for every one; a system that will not
  // give them just loses the command.
  s_self_comp = self_comp;
  s_gate_vm_alloc = gate_vm_alloc;
  s_gate_vm_dealloc = gate_vm_dealloc;
  s_gate_q_derive = gate_q_derive;
  s_gate_q_destroy = gate_q_destroy;
  s_gate_comp_create = gate_comp_create;
  s_gate_comp_destroy = gate_comp_destroy;
  s_gate_thread_kill = rw[SLOT_SYS_THREAD_KILL];
  s_gate_revoke_query = rw[SLOT_SYS_REVOKE_QUERY];
  s_gate_revoke_start = rw[SLOT_SYS_REVOKE_START];
  s_run_ready = sealing::is_sealed_as(OType::EntryPoint, s_gate_thread_kill) &&
                sealing::is_sealed_as(OType::QuotaThreadMem, s_thread_quota) &&
                capability_is_valid(s_sched_derive) &&
                capability_is_valid(s_sched_register) &&
                capability_is_valid(s_sched_destroy) &&
                capability_is_valid(s_sched_query) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_vm_alloc) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_vm_dealloc) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_q_derive) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_q_destroy) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_comp_create) &&
                sealing::is_sealed_as(OType::EntryPoint, gate_comp_destroy);
  if (!s_run_ready) {
    out("[shell]    WARNING: the /bin view or a kernel entry `run` needs is "
        "missing; programs disabled\n");
  }
  size_t service_count = 0;
  s_services[service_count++] = launch::Service{"uart", s_uart};
  if (sealing::is_sealed_as(OType::EntryPoint, s_uart_read)) {
    s_services[service_count++] = launch::Service{"uart.read", s_uart_read};
    const Capability gate_sentry = rw[SLOT_SYS_SENTRY];
    if (sealing::is_sealed_as(OType::EntryPoint, gate_sentry)) {
      s_fs_grant = mint_entry(gate_invoke, gate_sentry, self_comp,
                              reinterpret_cast<const void*>(&fs_grant_entry));
      if (sealing::is_sealed_as(OType::EntryPoint, s_fs_grant)) {
        s_services[service_count++] =
            launch::Service{"fs.grant", s_fs_grant};
      }
      if (s_http_ready && s_net_ready) {
        s_http_grant = mint_entry(
            gate_invoke, gate_sentry, self_comp,
            reinterpret_cast<const void*>(&http_grant_entry));
        if (sealing::is_sealed_as(OType::EntryPoint, s_http_grant)) {
          s_services[service_count++] =
              launch::Service{"http.grant", s_http_grant};
        }
      }
    }
  }
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    s_services[service_count++] =
        launch::Service{init::FS_CALL_NAMES[i], s_fs[i]};
  }
  s_services[service_count++] = launch::Service{"seal.mint", s_seal_mint};
  s_services[service_count++] = launch::Service{"seal.derive", s_seal_derive};
  s_services[service_count++] = launch::Service{"seal.seal", s_seal_seal};
  s_services[service_count++] = launch::Service{"seal.unseal", s_seal_unseal};
  for (uint32_t i = 0; i < init::HEAP_CALLS; ++i) {
    s_services[service_count++] =
        launch::Service{init::HEAP_CALL_NAMES[i], s_heap_calls[i]};
  }
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    s_services[service_count++] =
        launch::Service{init::NET_CALL_NAMES[i], s_net[i]};
  }
  for (uint32_t i = 0; i < init::HTTP_CALLS; ++i) {
    s_services[service_count++] =
        launch::Service{init::HTTP_CALL_NAMES[i], s_http[i]};
  }
  s_npu_ready = true;
  for (uint32_t i = 0; i < init::NPU_CALLS; ++i) {
    s_npu[i] = lookup_name(gate_invoke, naming_lookup, init::NPU_CALL_NAMES[i]);
    s_npu_ready =
        s_npu_ready && sealing::is_sealed_as(OType::EntryPoint, s_npu[i]);
  }
  if (s_npu_ready) {
    // Only `npu.rpc` is offered to apps; `npu.open` and `npu.close` stay
    // private to the launcher so each app gets one auto-revoked session.
    s_services[service_count++] =
        launch::Service{"npu.rpc", s_npu[init::NPU_CALL_RPC]};
    out("[shell]    npu.* resolved by name (sealed per-session accelerator ready)\n");
  }
  launch::Starter& starter = s_starter;
  starter.invoke = gate_invoke;
  starter.self = self_comp;
  starter.vm_quota = vm_quota;
  starter.thread_quota = thread_quota;
  starter.sched_quota = sched_quota;
  starter.vm_allocate = gate_vm_alloc;
  starter.vm_deallocate = gate_vm_dealloc;
  starter.quota_vm_derive = gate_q_derive;
  starter.quota_vm_destroy = gate_q_destroy;
  starter.compartment_create = gate_comp_create;
  starter.compartment_destroy = gate_comp_destroy;
  starter.thread_create = gate_thread_create;
  starter.thread_kill = s_gate_thread_kill;
  starter.revoke_query = s_gate_revoke_query;
  starter.revoke_start = s_gate_revoke_start;
  starter.sched_block = s_sched_block;
  starter.sched_derive = s_sched_derive;
  starter.sched_query = s_sched_query;
  starter.sched_destroy = s_sched_destroy;
  starter.sched_register = s_sched_register;
  starter.uart = uart_sentry;
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    starter.fs[i] = s_fs[i];
  }
  starter.bin = s_roots[ROOT_BIN].handle;
  starter.apps = s_roots[ROOT_APPS].handle;
  starter.disk = s_roots[ROOT_DISK].handle;
  for (uint32_t i = 0; i < init::NET_CALLS; ++i) {
    starter.net[i] = s_net[i];
  }
  starter.net_reach = s_net_reach;
  starter.net_quota = s_net_quota;
  for (uint32_t i = 0; i < init::HTTP_CALLS; ++i) {
    starter.http[i] = s_http[i];
  }
  for (uint32_t i = 0; i < init::NPU_CALLS; ++i) {
    starter.npu[i] = s_npu_ready ? s_npu[i] : nullptr;
  }
  starter.services = s_services;
  starter.service_count = service_count;
  starter.ticks_per_us = s_ticks_per_us;

  // Nobody to talk to -- no `uart.read` was seeded -- so
  // do what a person would and leave; an interactive session could never end.
  const bool has_keyboard = sealing::is_sealed_as(OType::EntryPoint, s_uart_read);
  if (!has_keyboard) {
    out("[shell]    no console input available; shell exiting\n");
    return 0;
  }

  out("[shell]    Ready; type 'help'\n");
  console_loop();  // returns on `shutdown`

  out("[shell]    shutting down; shell exiting\n");
  // The sweeper's thread, or the machine would never stop (sweeper.cpp).
  if (capability_is_valid(rw[SLOT_SWEEPER_STOP])) {
    invoke<int64_t>(gate_invoke, rw[SLOT_SWEEPER_STOP]);
  }
  if (capability_is_valid(rw[SLOT_NET_STOP])) {
    invoke<int64_t>(gate_invoke, rw[SLOT_NET_STOP]);
  }
#if defined(SIGNETOS_PAGING)
  // The pager's thread too, or the machine would never stop (blk.cpp, PAGING).
  if (capability_is_valid(rw[SLOT_PAGING_STOP])) {
    invoke<int64_t>(gate_invoke, rw[SLOT_PAGING_STOP]);
  }
#endif
  // Returning exits the shell thread. With nothing left registered, the
  // scheduler's dispatcher exits too and the kernel's host loop returns.
  return 0;
}

}  // namespace signetos::user
