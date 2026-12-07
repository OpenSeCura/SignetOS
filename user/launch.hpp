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

// launch.hpp - Starting a program, for whatever starts programs
//
// A program gets what its manifest asks for, all of it out of what the
// starter holds (`Starter`):
//   - its own directory /apps/<id>/own and its own disk quota <id> (under the
//     starter's), made the first time, the quota with the size the manifest
//     asks for (at most DISK_MAX), and reopened after;
//   - for each other DIR or FILE request: what was picked for this run, else
//     the link /apps/<id>/<request>, else nothing;
//   - its VM quota, a CPU node, and the services the starter offers by name.
//
// IDs: /apps/list has a line "<name> <id>" per program. A program gets an ID
// the first time it needs one, and keeps it whatever it is called.
//
// When the program ends, everything it was given is closed or destroyed. Its
// files, quota and links stay, so the next start gives it the same again.

#pragma once

#include "netspec.hpp"
#include "runtime.hpp"

namespace signetos::user::launch {

// A service the starter offers programs, by the name it is published under.
struct Service {
  const char* name;
  Capability entry;
};

// What the starter holds. A program can reach no further than this.
struct Starter {
  Capability invoke;        // compartment_invoke
  Capability self;          // the starter's compartment
  Capability vm_quota;      // images, programs' VM quotas, CPU nodes, handles
  Capability thread_quota;  // programs' threads
  Capability sched_quota;   // quota_sched node programs' nodes come out of
  Capability vm_allocate;   // kernel entries
  Capability vm_deallocate;
  Capability quota_vm_derive;
  Capability quota_vm_destroy;
  Capability compartment_create;
  Capability compartment_destroy;
  Capability thread_create;
  Capability thread_kill;
  Capability revoke_query;
  Capability revoke_start;
  Capability sched_block;  // scheduler entries
  Capability sched_derive;
  Capability sched_query;
  Capability sched_destroy;
  Capability sched_register;
  Capability uart;
  Capability fs[init::FS_CALLS];
  Capability bin;   // FsDir: program images, <name>.bin
  Capability apps;  // FsDir: /apps
  Capability disk;  // FsQuota: programs' quotas come out of it
  Capability net[init::NET_CALLS];
  Capability net_reach;  // NetReach: programs' reaches narrow from this
  Capability net_quota;  // NetQuota: programs' network budgets come out of this
  Capability http[init::HTTP_CALLS];
  Capability npu[init::NPU_CALLS];
  const Service* services;
  size_t service_count;
  uint64_t ticks_per_us;
  uint32_t budget_us;  // the most CPU a program gets per PERIOD_US; 0: BUDGET_US
};

// What was picked for request `name`, for one run.
struct Pick {
  const char* name;
  Capability handle;
};

constexpr int64_t NOT_RUN = -1;  // a program's status if it never ran

constexpr size_t VM_DEFAULT = 64 * 1024;    // for a manifest asking for 0
// The most memory a program may ask for. Large enough for a program that
// holds a small language model's weights (external/apps/gemma.cpp).
constexpr size_t VM_MAX = 3ULL * 1024 * 1024 * 1024;
constexpr uint64_t DISK_MAX = 1024 * 1024;  // the most a program may ask
constexpr uint64_t NET_MAX_BYTES = 512 * 1024 * 1024;
constexpr uint32_t NET_MAX_SOCKETS = 256;
constexpr uint32_t NPU_MAX_SESSIONS = 4;
constexpr size_t STACK_BYTES = 64 * 1024;
// CPU per PERIOD_US: what a program gets if it asks for none, and the most
// one may ask for (a QUOTA_SCHED entry in its manifest). The most is what
// the shell's own node (shell.cpp, SCHED_QUOTA) has to spare, which is more
// in a build without paging: there is no pager to keep a quarter of the
// machine for.
constexpr uint32_t BUDGET_US = 20'000;
#if defined(SIGNETOS_PAGING)
constexpr uint32_t BUDGET_MAX_US = 50'000;
#else
constexpr uint32_t BUDGET_MAX_US = 75'000;
#endif
constexpr uint32_t PERIOD_US = 100'000;
constexpr uint32_t PERIOD_MIN_US = 1'000;  // the periods a manifest may ask
constexpr uint32_t PERIOD_MAX_US = 1'000'000;
constexpr uint64_t POLL_US = 5'000;          // how often to look if it ended
constexpr size_t ID_MAX = 21;                // a decimal ID and its NUL
constexpr size_t PROGRAM_NAME_MAX = 64;
constexpr size_t EXTRA_FS_MAX = 8;           // on-demand fs handles per run
constexpr size_t EXTRA_HTTP_MAX = 4;         // on-demand http handles per run
constexpr size_t EXTRA_NET_MAX = 4;          // per-grant NetQuota handles per run
inline constexpr const char* LIST = "list";  // /apps/list
inline constexpr const char* OWN = "own";    // /apps/<id>/own

// What a run keeps while its program runs. In .bss, not on a stack: the
// kernel refuses seeds that overlap the stack, and takes the request as a
// global capability.
struct Slot {
  Capability seeds[init::MANIFEST_MAX];
  Capability extra_fs[EXTRA_FS_MAX];      // opened on demand (fs.grant); closed on finish
  Capability extra_http[EXTRA_HTTP_MAX];  // opened on demand (http.grant); closed on finish
  Capability extra_net[EXTRA_NET_MAX];    // NetQuotas backing extra_http; closed after http
  uint64_t fs_seeds;    // bit i: seeds[i] is an fs handle `finish` closes
  uint64_t net_seeds;   // bit i: seeds[i] is a net handle `finish` closes
  uint64_t http_seeds;  // bit i: seeds[i] is an http handle `finish` closes
  uint64_t npu_seeds;   // bit i: seeds[i] is an npu session `finish` closes
  uint32_t seed_count;
  uint32_t extra_fs_count;
  uint32_t extra_http_count;
  uint32_t extra_net_count;
  init::AppRequest request;
  Capability quota;
  Capability node;
  Capability app_dir;
  Capability compartment;
  char program[PROGRAM_NAME_MAX];
};
static_assert(init::MANIFEST_MAX <= 64, "fs_seeds is one bit per entry");

// `run`'s: one program at a time. Whoever runs several at once gives each a
// `Slot` of its own (`start` and `finish`).
inline constinit Slot s_slot = {};

// --- Small helpers
// -------------------------------------------------------------

inline void out(const Starter& starter, const char* msg) {
  print(starter.invoke, starter.uart, msg);
}

inline void out_dec(const Starter& starter, const char* prefix, uint64_t value,
                    const char* suffix) {
  print_dec(starter.invoke, starter.uart, prefix, value, suffix);
}

inline bool same_text(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return *a == *b;
}

// A request names one link in /apps/<id>: a single name, not "own".
inline bool is_request_name(const char* name) {
  if (name == nullptr || name[0] == '\0' || same_text(name, OWN)) {
    return false;
  }
  for (const char* cursor = name; *cursor != '\0'; ++cursor) {
    if (*cursor == '/') {
      return false;
    }
  }
  return true;
}

template <typename T>
Capability bounded(T* object) {
  return capability_set_bounds(reinterpret_cast<Capability>(object), sizeof(T));
}

template <typename R = int64_t, typename... A>
R fs(const Starter& starter, uint32_t call, A... args) {
  return invoke<R>(starter.invoke, starter.fs[call], args...);
}

template <typename R = int64_t, typename... A>
R net(const Starter& starter, uint32_t call, A... args) {
  return invoke<R>(starter.invoke, starter.net[call], args...);
}

template <typename R = int64_t, typename... A>
R http(const Starter& starter, uint32_t call, A... args) {
  return invoke<R>(starter.invoke, starter.http[call], args...);
}

template <typename R = int64_t, typename... A>
R npu(const Starter& starter, uint32_t call, A... args) {
  return invoke<R>(starter.invoke, starter.npu[call], args...);
}

inline const char* npu_status_name(int64_t status) {
  switch (status) {
    case init::NPU_OK: return "OK";
    case init::NPU_BAD_REQUEST: return "bad request";
    case init::NPU_NO_DEVICE: return "no NPU device";
    case init::NPU_IO_ERROR: return "I/O error";
    case init::NPU_BUSY: return "busy";
    case init::NPU_TIMEOUT: return "timed out";
    case init::NPU_INVALID: return "invalid session";
    case init::NPU_NO_MEMORY: return "out of memory";
    case init::NPU_FULL: return "too many sessions";
    default: return "unknown status";
  }
}

inline const char* http_status_name(int64_t status) {
  switch (status) {
    case init::HTTP_OK: return "OK";
    case init::HTTP_BAD_REQUEST: return "bad request";
    case init::HTTP_INVALID: return "invalid handle";
    case init::HTTP_PERMISSION: return "permission denied";
    case init::HTTP_METHOD: return "method not allowed";
    case init::HTTP_PATH: return "path not allowed";
    case init::HTTP_TOO_LARGE: return "too large";
    case init::HTTP_NET_ERROR: return "network error";
    case init::HTTP_NO_MEMORY: return "out of memory";
    case init::HTTP_BUSY: return "busy";
    case init::HTTP_BAD_RESPONSE: return "bad response";
    default: return "unknown status";
  }
}

inline const char* net_status_name(int64_t status) {
  switch (status) {
    case init::NET_OK: return "OK";
    case init::NET_BAD_REQUEST: return "bad request";
    case init::NET_INVALID: return "invalid handle";
    case init::NET_PERMISSION: return "permission denied";
    case init::NET_QUOTA: return "quota exceeded";
    case init::NET_NO_MEMORY: return "out of memory";
    case init::NET_BUSY: return "busy";
    case init::NET_REACH: return "outside the reach";
    case init::NET_PORT_IN_USE: return "port in use";
    case init::NET_UNREACHABLE: return "unreachable";
    case init::NET_TIMED_OUT: return "timed out";
    case init::NET_KILLED: return "killed";
    case init::NET_NO_DEVICE: return "no network device";
    case init::NET_TOO_LARGE: return "too large";
    case init::NET_NOT_CONNECTED: return "not connected";
    case init::NET_RESET: return "reset";
    case init::NET_WRONG_PROTO: return "wrong protocol";
    default: return "unknown status";
  }
}

// FS_OK if `handle` is a handle, else the error it carries.
inline int64_t status_of(Capability handle) {
  return capability_is_valid(handle)
             ? init::FS_OK
             : init::cap_error(handle, init::FS_INVALID);
}

inline const char* status_name(int64_t status) {
  switch (status) {
    case init::FS_OK:
      return "OK";
    case init::FS_BAD_REQUEST:
      return "bad request";
    case init::FS_INVALID:
      return "no such handle";
    case init::FS_PERMISSION:
      return "permission denied";
    case init::FS_QUOTA:
      return "quota exceeded";
    case init::FS_NO_MEMORY:
      return "out of memory";
    case init::FS_NOT_FOUND:
      return "not found";
    case init::FS_EXISTS:
      return "already exists";
    case init::FS_FROZEN:
      return "frozen";
    case init::FS_TOO_LARGE:
      return "file too large";
    case init::FS_IO_ERROR:
      return "I/O error";
    case init::FS_DISK_FULL:
      return "disk full";
    case init::FS_NOT_MOUNTED:
      return "not mounted";
    case init::FS_NOT_DIR:
      return "not a directory";
    case init::FS_IS_DIR:
      return "is a directory";
    case init::FS_BUSY:
      return "busy";
    default:
      return "unknown status";
  }
}

// A handle, closed when this goes out of scope.
struct ScopedHandle {
  const Starter& starter;
  Capability handle = nullptr;
  explicit ScopedHandle(const Starter& starter) : starter(starter) {}
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  ~ScopedHandle() {
    if (capability_is_valid(handle)) {
      fs(starter, init::FS_CALL_CLOSE, handle);
    }
  }
};

template <typename Attempt, typename Ok>
auto with_reclaim(const Starter& starter, Attempt attempt, Ok ok) {
  auto result = attempt();
  if (ok(result) || !capability_is_valid(starter.revoke_query) ||
      !capability_is_valid(starter.revoke_start)) {
    return result;
  }
  revoke_sweep(starter.invoke, starter.revoke_start, starter.revoke_query,
               starter.sched_block);
  return attempt();
}

// Frees an allocation of the starter's; null is fine.
inline void release(const Starter& starter, Capability memory) {
  using FnDealloc = decltype(&sys_vm_deallocate);
  if (capability_is_valid(memory)) {
    syscall::call<FnDealloc>(starter.invoke, starter.vm_deallocate,
                             starter.self, starter.vm_quota, memory);
  }
}

// Reads `path` under `dir` into fresh zeroed pages, NUL-terminated. Null if it
// cannot, with the status in `*error`.
inline Capability read_all(const Starter& starter, Capability dir,
                           const char* path, uint64_t* size, int64_t* error) {
  using FnAlloc = decltype(&sys_vm_allocate);
  ScopedHandle file(starter);
  file.handle = fs<Capability>(starter, init::FS_CALL_OPEN, dir, ro_str(path),
                               init::FS_READ, starter.vm_quota);
  init::FsStat stat{};
  *error = status_of(file.handle);
  if (*error == init::FS_OK) {
    *error = fs(starter, init::FS_CALL_STAT, file.handle, bounded(&stat));
  }
  Capability memory = nullptr;
  if (*error == init::FS_OK) {
    if (stat.size > (~size_t{0}) - vm::PAGE_SIZE) {
      *error = init::FS_TOO_LARGE;
    } else {
      const size_t bytes =
          (static_cast<size_t>(stat.size) + vm::PAGE_SIZE) & ~(vm::PAGE_SIZE - 1);
      memory = with_reclaim(
          starter,
          [&] {
            return syscall::call<FnAlloc>(starter.invoke, starter.vm_allocate,
                                          starter.self, starter.vm_quota, bytes,
                                          0);
          },
          [](Capability result) { return capability_is_valid(result); });
      *error = capability_is_valid(memory) ? init::FS_OK : init::FS_NO_MEMORY;
    }
  }
  if (*error == init::FS_OK) {
    const int64_t bytes_read =
        fs(starter, init::FS_CALL_READ, file.handle, memory, 0ULL, stat.size);
    *error = bytes_read < 0 ? bytes_read
             : static_cast<uint64_t>(bytes_read) == stat.size
                 ? init::FS_OK
                 : init::FS_IO_ERROR;
  }
  if (*error != init::FS_OK) {
    release(starter, memory);
    return nullptr;
  }
  *size = stat.size;
  return memory;
}

// Opens `name` under `dir` (a directory or quota) with `rights`, paid by
// `memory_quota`; if it is not there, makes it with `make` first.
template <typename Make>
Capability open_or_make(const Starter& starter, Capability dir,
                        const char* name, uint32_t rights,
                        Capability memory_quota, Make make) {
  Capability handle = fs<Capability>(starter, init::FS_CALL_OPEN, dir,
                                     ro_str(name), rights, memory_quota);
  if (init::cap_error(handle, 0) == init::FS_NOT_FOUND) {
    const Capability made = make();
    if (!capability_is_valid(made)) {
      return made;
    }
    fs(starter, init::FS_CALL_CLOSE, made);
    handle = fs<Capability>(starter, init::FS_CALL_OPEN, dir, ro_str(name),
                            rights, memory_quota);
  }
  return handle;
}

// Zeroed memory of the starter's, `bytes` of it at least, given back when
// this goes out of scope; `text` is null if there was none.
struct Scratch {
  const Starter& starter;
  char* text = nullptr;
  Scratch(const Starter& starter, size_t bytes) : starter(starter) {
    using FnAlloc = decltype(&sys_vm_allocate);
    if (bytes == 0 || bytes > (~size_t{0}) - (vm::PAGE_SIZE - 1)) {
      text = nullptr;
      return;
    }
    const size_t size = (bytes + vm::PAGE_SIZE - 1) & ~(vm::PAGE_SIZE - 1);
    const Capability memory = with_reclaim(
        starter,
        [&] {
          return syscall::call<FnAlloc>(starter.invoke, starter.vm_allocate,
                                        starter.self, starter.vm_quota, size,
                                        0);
        },
        [](Capability result) { return capability_is_valid(result); });
    text = capability_is_valid(memory) ? static_cast<char*>(memory) : nullptr;
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;
  ~Scratch() { release(starter, text); }
};

inline size_t text_length(const char* text) {
  size_t length = 0;
  while (text[length] != '\0') {
    ++length;
  }
  return length;
}

// The `length` bytes at `text`, and a NUL, into `out`.
inline void copy_text(char* out, const char* text, size_t length) {
  for (size_t i = 0; i < length; ++i) {
    out[i] = text[i];
  }
  out[length] = '\0';
}

inline bool ends_in_bin(const char* name, size_t length) {
  return length > 4 && same_text(name + length - 4, ".bin");
}

// `name` plus ".bin", unless it has it, into `file` (text_length(name) + 5
// bytes).
inline void image_name(const char* name, char* file) {
  const size_t length = text_length(name);
  const char* extension = ends_in_bin(name, length) ? "" : ".bin";
  copy_text(file, name, length);
  copy_text(file + length, extension, text_length(extension));
}

// `name` without ".bin", into `program` (text_length(name) + 1 bytes).
inline void program_name(const char* name, char* program) {
  const size_t length = text_length(name);
  copy_text(program, name, ends_in_bin(name, length) ? length - 4 : length);
}

// --- IDs: /apps/list
// -----------------------------------------------------------

// The next "<name> <id>" line at `cursor`: the name left where it is,
// `*length` bytes at `*name`, and the ID copied into `id`.
inline bool next_entry(const char*& cursor, const char** name, size_t* length,
                       char* id) {
  while (*cursor == '\n' || *cursor == ' ') {
    ++cursor;
  }
  if (*cursor == '\0') {
    return false;
  }
  *name = cursor;
  while (*cursor > ' ') {
    ++cursor;
  }
  *length = static_cast<size_t>(cursor - *name);
  while (*cursor == ' ') {
    ++cursor;
  }
  size_t id_length = 0;
  for (; *cursor > ' '; ++cursor) {
    if (id_length + 1 < ID_MAX) {
      id[id_length++] = *cursor;
    }
  }
  id[id_length] = '\0';
  while (*cursor != '\0' && *cursor++ != '\n') {
  }
  return true;
}

// Whether the `length` bytes at `word` are `text`.
inline bool same_word(const char* word, size_t length, const char* text) {
  for (size_t i = 0; i < length; ++i) {
    if (text[i] != word[i]) {  // a NUL in `text` differs from any byte of `word`
      return false;
    }
  }
  return text[length] == '\0';
}

inline uint64_t neg_u64(int64_t value) {
  return uint64_t{0} - static_cast<uint64_t>(value);
}

inline uint64_t parse_number(const char* text) {
  constexpr uint64_t kMax = ~uint64_t{0};
  uint64_t value = 0;
  for (; *text >= '0' && *text <= '9'; ++text) {
    const uint64_t digit = static_cast<uint64_t>(*text - '0');
    if (value > (kMax - digit) / 10) {
      return kMax;
    }
    value = (value * 10) + digit;
  }
  return value;
}

inline void format_decimal(uint64_t value, char* text) {
  char digits[ID_MAX];
  size_t position = ID_MAX - 1;
  digits[position] = '\0';
  do {
    digits[--position] = static_cast<char>('0' + (value % 10));
    value /= 10;
  } while (value != 0 && position > 0);
  for (size_t i = 0; (text[i] = digits[position + i]) != '\0'; ++i) {
  }
}

// The ID of `program`, into `id`. Sets `*status_out` (if provided) to FS_OK
// when found, FS_NOT_FOUND when absent, or the underlying read error.
inline bool find_id(const Starter& starter, const char* program, char* id,
                    int64_t* status_out = nullptr) {
  uint64_t size = 0;
  int64_t error = init::FS_OK;
  const Capability text = read_all(starter, starter.apps, LIST, &size, &error);
  if (text == nullptr) {
    if (status_out != nullptr) *status_out = error;
    return false;
  }
  bool found = false;
  const char* name = nullptr;
  size_t length = 0;
  char entry_id[ID_MAX];
  for (const char* cursor = static_cast<const char*>(text);
       !found && next_entry(cursor, &name, &length, entry_id);) {
    found = same_word(name, length, program);
  }
  if (found) {
    for (size_t i = 0; (id[i] = entry_id[i]) != '\0'; ++i) {
    }
  }
  release(starter, text);
  if (status_out != nullptr) {
    *status_out = found ? init::FS_OK : init::FS_NOT_FOUND;
  }
  return found;
}

// Gives `program` an ID: one above any in the list, and not the name of
// anything left in /apps or under the starter's quota.
inline int64_t add_id(const Starter& starter, const char* program, char* id) {
  constexpr uint64_t kMax = ~uint64_t{0};
  uint64_t size = 0;
  int64_t error = init::FS_OK;
  const Capability text = read_all(starter, starter.apps, LIST, &size, &error);
  if (text == nullptr && error != init::FS_NOT_FOUND) {
    return error;
  }
  uint64_t next = 1;
  const char* name = nullptr;
  size_t name_length = 0;
  char entry_id[ID_MAX];
  bool overflow = false;
  for (const char* cursor = static_cast<const char*>(text);
       text != nullptr && next_entry(cursor, &name, &name_length, entry_id);) {
    const uint64_t parsed = parse_number(entry_id);
    if (parsed == kMax) {
      overflow = true;
      break;
    }
    if (parsed >= next) {
      next = parsed + 1;
    }
  }
  release(starter, text);
  if (overflow) {
    return init::FS_TOO_LARGE;
  }
  for (;; ++next) {
    format_decimal(next, id);
    ScopedHandle dir(starter);
    ScopedHandle quota(starter);
    dir.handle = fs<Capability>(starter, init::FS_CALL_OPEN, starter.apps,
                                ro_str(id), 0u, starter.vm_quota);
    quota.handle = fs<Capability>(starter, init::FS_CALL_OPEN, starter.disk,
                                  ro_str(id), 0u, starter.vm_quota);
    const int64_t dir_st = status_of(dir.handle);
    const int64_t quota_st = status_of(quota.handle);
    if (dir_st == init::FS_NOT_FOUND && quota_st == init::FS_NOT_FOUND) {
      break;
    }
    if (dir_st != init::FS_OK && dir_st != init::FS_NOT_FOUND) {
      return dir_st;
    }
    if (quota_st != init::FS_OK && quota_st != init::FS_NOT_FOUND) {
      return quota_st;
    }
    if (next == kMax) {
      return init::FS_TOO_LARGE;
    }
  }
  // One write, so the line goes in whole.
  const size_t program_length = text_length(program);
  Scratch line(starter, program_length + ID_MAX + 2);
  if (line.text == nullptr) {
    return init::FS_NO_MEMORY;
  }
  copy_text(line.text, program, program_length);
  size_t length = program_length;
  line.text[length++] = ' ';
  for (const char* cursor = id; *cursor != '\0'; ++cursor) {
    line.text[length++] = *cursor;
  }
  line.text[length++] = '\n';
  ScopedHandle list(starter);
  list.handle = open_or_make(
      starter, starter.apps, LIST, init::FS_ADD, starter.vm_quota, [&] {
        return fs<Capability>(starter, init::FS_CALL_CREATE, starter.apps,
                              ro_str(LIST), starter.disk, 0u, starter.vm_quota);
      });
  const int64_t status = status_of(list.handle);
  if (status != init::FS_OK) {
    return status;
  }
  const int64_t written =
      fs(starter, init::FS_CALL_WRITE, list.handle,
         capability_set_bounds(reinterpret_cast<Capability>(line.text), length),
         init::FS_APPEND, uint64_t{length}, starter.disk);
  return written < 0 ? written : init::FS_OK;
}

// /apps/<id>, made the first time and paid for by the starter.
inline Capability open_app_dir(const Starter& starter, const char* id) {
  return open_or_make(starter, starter.apps, id, init::FS_ALL | init::FS_LINK,
                      starter.vm_quota, [&] {
                        return fs<Capability>(starter, init::FS_CALL_CREATE,
                                              starter.apps, ro_str(id),
                                              starter.disk, init::FS_CREATE_DIR,
                                              starter.vm_quota);
                      });
}

// --- What a program gets
// ---------------------------------------------------------

// Step 3 for a DIR, FILE or QUOTA_DISK entry, paid for by `memory_quota`: a
// handle, or a status. `*source` says where it came from.
inline Capability open_fs_handle(const Starter& starter,
                                 const init::ManifestEntry& entry,
                                 Capability app_dir, const char* id,
                                 Capability memory_quota, const Pick* picks,
                                 size_t pick_count, const char** source) {
  if ((entry.flags & init::MANIFEST_OWN) != 0) {
    if (!capability_is_valid(app_dir)) {
      return init::status_cap(init::FS_NOT_FOUND);
    }
    if (entry.kind == init::MANIFEST_DIR) {
      return open_or_make(
          starter, app_dir, OWN, entry.perms & init::FS_ALL, memory_quota, [&] {
            return fs<Capability>(starter, init::FS_CALL_CREATE, app_dir,
                                  ro_str(OWN), starter.disk,
                                  init::FS_CREATE_DIR, starter.vm_quota);
          });
    }
    if (entry.kind == init::MANIFEST_QUOTA_DISK) {
      const uint64_t bytes = entry.amount > DISK_MAX ? DISK_MAX : entry.amount;
      return open_or_make(
          starter, starter.disk, id,
          entry.perms & (init::FS_READ | init::FS_ADD), memory_quota, [&] {
            return fs<Capability>(starter, init::FS_CALL_QUOTA, starter.disk,
                                  ro_str(id), bytes, starter.vm_quota);
          });
    }
    return nullptr;
  }
  if (entry.kind == init::MANIFEST_QUOTA_DISK) {
    return nullptr;  // a program only gets its own
  }
  if (!is_request_name(entry.name)) {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  const uint32_t rights = entry.perms & init::FS_ALL;
  Capability handle = nullptr;
  for (size_t i = 0; i < pick_count && handle == nullptr; ++i) {
    if (same_text(picks[i].name, entry.name)) {
      handle = fs<Capability>(starter, init::FS_CALL_OPEN, picks[i].handle,
                              ro_str(""), rights, memory_quota);
      *source = "picked";
    }
  }
  if (handle == nullptr && capability_is_valid(app_dir)) {
    handle = fs<Capability>(starter, init::FS_CALL_OPEN, app_dir,
                            ro_str(entry.name), rights, memory_quota);
    *source = "linked";
    if (init::cap_error(handle, 0) == init::FS_NOT_FOUND) {
      handle = nullptr;
      *source = nullptr;
    }
  }
  const OType expected_type =
      entry.kind == init::MANIFEST_DIR ? OType::FsDir : OType::FsFile;
  if (capability_is_valid(handle) &&
      !sealing::is_sealed_as(expected_type, handle)) {
    fs(starter, init::FS_CALL_CLOSE, handle);
    return init::status_cap(entry.kind == init::MANIFEST_DIR ? init::FS_NOT_DIR
                                                             : init::FS_IS_DIR);
  }
  return handle;
}

struct NetBudget {
  uint64_t tx_left = NET_MAX_BYTES;
  uint64_t rx_left = NET_MAX_BYTES;
  uint32_t sockets_left = NET_MAX_SOCKETS;
};

// Step 3 for a NET_REACH or QUOTA_NET entry, paid for by `memory_quota`.
inline Capability open_net_handle(const Starter& starter,
                                  const init::ManifestEntry& entry,
                                  Capability memory_quota, const Pick* picks,
                                  size_t pick_count, NetBudget* budget,
                                  const char** source) {
  if (entry.kind == init::MANIFEST_NET_REACH) {
    Capability base = starter.net_reach;
    for (size_t i = 0; i < pick_count; ++i) {
      if (same_text(picks[i].name, "net") &&
          sealing::is_sealed_as(OType::NetReach, picks[i].handle)) {
        base = picks[i].handle;
        *source = "picked";
        break;
      }
    }
    if (!sealing::is_sealed_as(OType::NetReach, base) ||
        !capability_is_valid(starter.net[init::NET_CALL_DERIVE]) ||
        !capability_is_valid(starter.net[init::NET_CALL_STAT])) {
      return init::status_cap(init::NET_NO_DEVICE);
    }
    init::NetReach asked{};
    if (!init::parse_reach(entry.name, &asked)) {
      return init::status_cap(init::NET_BAD_REQUEST);
    }
    init::NetStat st{};
    if (net(starter, init::NET_CALL_STAT, base, bounded(&st)) != init::NET_OK) {
      return init::status_cap(init::NET_INVALID);
    }
    init::NetReach granted{};
    if (!init::reach_intersect(asked, st.reach, &granted)) {
      return init::status_cap(init::NET_REACH);
    }
    return net<Capability>(starter, init::NET_CALL_DERIVE, base,
                           bounded(&granted),
                           entry.perms & init::NET_RIGHT_REACH_ALL,
                           memory_quota);
  }
  if (!sealing::is_sealed_as(OType::NetQuota, starter.net_quota) ||
      !capability_is_valid(starter.net[init::NET_CALL_QUOTA])) {
    return init::status_cap(init::NET_NO_DEVICE);
  }
  const uint64_t tx =
      entry.amount > budget->tx_left ? budget->tx_left : entry.amount;
  const uint64_t rx =
      entry.param > budget->rx_left ? budget->rx_left : entry.param;
  const uint32_t socks =
      entry.count > budget->sockets_left ? budget->sockets_left : entry.count;
  init::NetQuotaSpec spec{tx, rx, socks, entry.perms & init::NET_RIGHT_QUOTA_ALL, 0};
  Capability handle = net<Capability>(starter, init::NET_CALL_QUOTA,
                                      starter.net_quota, bounded(&spec),
                                      memory_quota);
  if (capability_is_valid(handle)) {
    budget->tx_left -= tx;
    budget->rx_left -= rx;
    budget->sockets_left -= socks;
  }
  return handle;
}

// Step 3 for an HTTP_ENDPOINT entry, paid for by `memory_quota`.
// Never ambient: met only when the caller explicitly picked an HttpEndpoint
// for `entry.name`. Derives a narrowed child handle with HTTP_RIGHT_CALL only
// (no DERIVE) and methods/size limits intersected with the manifest entry.
inline Capability open_http_handle(const Starter& starter,
                                   const init::ManifestEntry& entry,
                                   Capability memory_quota, const Pick* picks,
                                   size_t pick_count, const char** source) {
  Capability picked = nullptr;
  for (size_t i = 0; i < pick_count; ++i) {
    if (same_text(picks[i].name, entry.name) &&
        sealing::is_sealed_as(OType::SealedObject, picks[i].handle)) {
      picked = picks[i].handle;
      break;
    }
  }
  if (!capability_is_valid(picked)) {
    return nullptr;
  }
  if (!capability_is_valid(starter.http[init::HTTP_CALL_STAT]) ||
      !capability_is_valid(starter.http[init::HTTP_CALL_DERIVE])) {
    return init::status_cap(init::HTTP_INVALID);
  }
  alignas(16) init::HttpStat st;
  for (size_t i = 0; i < sizeof(st); ++i) {
    reinterpret_cast<volatile uint8_t*>(&st)[i] = 0;
  }
  if (http(starter, init::HTTP_CALL_STAT, picked, bounded(&st)) !=
      init::HTTP_OK) {
    return init::status_cap(init::HTTP_INVALID);
  }
  const uint32_t asked_methods = entry.perms & init::HTTP_METHOD_ALL;
  const uint32_t methods = st.methods & (asked_methods != 0 ? asked_methods
                                                            : init::HTTP_METHOD_GET);
  if (methods == 0) {
    return init::status_cap(init::HTTP_PERMISSION);
  }
  const uint32_t req_cap =
      entry.amount > init::HTTP_REQ_BODY_MAX
          ? static_cast<uint32_t>(init::HTTP_REQ_BODY_MAX)
          : static_cast<uint32_t>(entry.amount);
  const uint32_t resp_cap =
      entry.param == 0 || entry.param > init::HTTP_RESP_BODY_MAX
          ? static_cast<uint32_t>(init::HTTP_RESP_BODY_MAX)
          : static_cast<uint32_t>(entry.param);
  alignas(16) init::HttpDeriveSpec dspec;
  for (size_t i = 0; i < sizeof(dspec); ++i) {
    reinterpret_cast<volatile uint8_t*>(&dspec)[i] = 0;
  }
  dspec.methods = methods;
  dspec.rights = init::HTTP_RIGHT_CALL;  // never grant DERIVE to the app
  dspec.max_req_bytes =
      st.max_req_bytes < req_cap ? st.max_req_bytes : req_cap;
  if ((methods & (init::HTTP_METHOD_POST | init::HTTP_METHOD_PUT)) == 0) {
    dspec.max_req_bytes = 0;
  }
  dspec.max_resp_bytes =
      st.max_resp_bytes < resp_cap ? st.max_resp_bytes : resp_cap;
  dspec.flags = 0;
  dspec.pad_ = 0;
  dspec.path_prefix[0] = '\0';  // keep parent's path_prefix
  *source = "picked";
  return http<Capability>(starter, init::HTTP_CALL_DERIVE, picked,
                          bounded(&dspec), memory_quota);
}

// Step 3: fills `seeds` from the manifest, and `*app_dir` with /apps/<id> if
// the program has one; it must stay open while the program runs. False if a
// REQUIRED entry was not met. Prints the grants on one line.
inline bool fill_seeds(const Starter& starter, const char* program,
                       const init::Manifest& manifest, Capability quota,
                       Capability node, const Pick* picks, size_t pick_count,
                       Capability* app_dir, Capability* seeds) {
  bool any_own = false;
  bool any_request = false;
  for (uint32_t i = 0; i < manifest.count; ++i) {
    const init::ManifestEntry& entry = manifest.entries[i];
    any_own = any_own || (init::manifest_is_fs(entry.kind) &&
                          (entry.flags & init::MANIFEST_OWN) != 0);
    any_request = any_request || entry.kind == init::MANIFEST_DIR ||
                  entry.kind == init::MANIFEST_FILE;
  }
  char id[ID_MAX];
  id[0] = '\0';
  int64_t id_status = init::FS_NOT_FOUND;
  find_id(starter, program, id, &id_status);
  if (id_status == init::FS_NOT_FOUND && any_own) {
    id_status = add_id(starter, program, id);
  }
  if (id_status == init::FS_OK && (any_own || any_request)) {
    *app_dir = open_app_dir(starter, id);
  }
  out(starter, "[run]      ");
  out(starter, program);
  if (id_status == init::FS_OK) {
    out(starter, " (id ");
    out(starter, id);
    out(starter, ")");
  }
  out(starter, " gets:");
  bool ok = true;
  NetBudget net_budget{};
  uint32_t npu_sessions = 0;
  for (uint32_t i = 0; i < manifest.count; ++i) {
    const init::ManifestEntry& entry = manifest.entries[i];
    const char* source = nullptr;
    Capability seed = nullptr;
    switch (entry.kind) {
      case init::MANIFEST_SYSCALL:
        if (entry.count ==
            static_cast<uint32_t>(syscall::Id::compartment_invoke)) {
          seed = starter.invoke;
        }
        break;
      case init::MANIFEST_SERVICE:
        for (size_t k = 0; k < starter.service_count; ++k) {
          if (same_text(entry.name, starter.services[k].name)) {
            seed = starter.services[k].entry;
          }
        }
        break;
      case init::MANIFEST_DIR:
      case init::MANIFEST_FILE:
      case init::MANIFEST_QUOTA_DISK:
        seed = open_fs_handle(starter, entry, *app_dir, id, quota, picks,
                              pick_count, &source);
        break;
      case init::MANIFEST_NET_REACH:
      case init::MANIFEST_QUOTA_NET:
        seed = open_net_handle(starter, entry, quota, picks, pick_count,
                               &net_budget, &source);
        break;
      case init::MANIFEST_HTTP_ENDPOINT:
        seed = open_http_handle(starter, entry, quota, picks, pick_count, &source);
        break;
      case init::MANIFEST_NPU_SESSION:
        if (npu_sessions < NPU_MAX_SESSIONS &&
            sealing::is_sealed_as(OType::EntryPoint,
                                  starter.npu[init::NPU_CALL_OPEN])) {
          seed = npu<Capability>(starter, init::NPU_CALL_OPEN, quota);
          if (capability_is_valid(seed)) {
            npu_sessions += 1;
          }
        }
        break;
      case init::MANIFEST_QUOTA_VM:
        seed = quota;
        break;
      case init::MANIFEST_QUOTA_SCHED:
        seed = node;
        break;
      default:
        break;
    }
    seeds[i] = capability_is_valid(seed) ? seed : nullptr;
    out(starter, " ");
    print_manifest_entry(starter.invoke, starter.uart, entry);
    if (capability_is_valid(seed) && entry.kind == init::MANIFEST_QUOTA_DISK) {
      init::FsStat stat{};
      if (fs(starter, init::FS_CALL_STAT, seed, bounded(&stat)) ==
          init::FS_OK) {
        out_dec(starter, "(", stat.used / 1024, " of ");
        out_dec(starter, "", stat.size / 1024, " KiB used)");
      }
    }
    if (source != nullptr) {
      out(starter, "(");
      out(starter, source);
      if (capability_is_valid(seed) &&
          (entry.kind == init::MANIFEST_DIR ||
           entry.kind == init::MANIFEST_FILE)) {
        init::FsStat stat{};
        if (fs(starter, init::FS_CALL_STAT, seed, bounded(&stat)) ==
            init::FS_OK) {
          const char granted[] = {
              ',',
              (stat.rights & init::FS_READ) != 0 ? 'r' : '-',
              (stat.rights & init::FS_ADD) != 0 ? 'a' : '-',
              (stat.rights & init::FS_CHANGE) != 0 ? 'c' : '-',
              '\0'};
          out(starter, granted);
        }
      } else if (capability_is_valid(seed) &&
                 entry.kind == init::MANIFEST_HTTP_ENDPOINT) {
        alignas(16) init::HttpStat hst;
        for (size_t k = 0; k < sizeof(hst); ++k) {
          reinterpret_cast<volatile uint8_t*>(&hst)[k] = 0;
        }
        if (http(starter, init::HTTP_CALL_STAT, seed, bounded(&hst)) ==
            init::HTTP_OK) {
          out(starter, ",");
          bool first = true;
          auto m = [&](uint32_t bit, const char* label) {
            if ((hst.methods & bit) != 0) {
              if (!first) out(starter, "|");
              out(starter, label);
              first = false;
            }
          };
          m(init::HTTP_METHOD_GET, "GET");
          m(init::HTTP_METHOD_HEAD, "HEAD");
          m(init::HTTP_METHOD_POST, "POST");
          m(init::HTTP_METHOD_PUT, "PUT");
          m(init::HTTP_METHOD_DELETE, "DELETE");
          out(starter, " http://");
          out(starter, hst.host);
          if (hst.port != 80) {
            out_dec(starter, ":", hst.port, "");
          }
          out(starter, hst.path_prefix);
        }
      }
      out(starter, ")");
    }
    if (!capability_is_valid(seed)) {
      const int64_t error = init::cap_error(seed, init::FS_OK);
      if (error != init::FS_OK && error != init::FS_NOT_FOUND) {
        out(starter, "(");
        out(starter, init::manifest_is_net(entry.kind)    ? net_status_name(error)
                     : init::manifest_is_http(entry.kind) ? http_status_name(error)
                     : init::manifest_is_npu(entry.kind)  ? npu_status_name(error)
                                                          : status_name(error));
        out(starter, ")");
      }
      const bool required = (entry.flags & init::MANIFEST_REQUIRED) != 0;
      out(starter, required ? "=REFUSED" : "=none");
      ok = ok && !required;
    }
  }
  out(starter, "\n");
  return ok;
}

// A CPU node for the program: what the first QUOTA_SCHED entry of its manifest
// asks for, held to at most BUDGET_MAX_US per PERIOD_US; BUDGET_US if it asks
// for none (or 0). A starter that sets `budget_us` holds its programs to that
// instead, whether they ask or not.
inline Capability cpu_node(const Starter& starter,
                           const init::Manifest& manifest) {
  const uint64_t most =
      starter.budget_us != 0 ? starter.budget_us : BUDGET_MAX_US;
  uint32_t period = PERIOD_US;
  uint64_t budget = starter.budget_us != 0 ? starter.budget_us : BUDGET_US;
  for (uint32_t i = 0; i < manifest.count; ++i) {
    const init::ManifestEntry& entry = manifest.entries[i];
    if (entry.kind != init::MANIFEST_QUOTA_SCHED) {
      continue;
    }
    if (entry.count != 0) {
      period = entry.count < PERIOD_MIN_US   ? PERIOD_MIN_US
               : entry.count > PERIOD_MAX_US ? PERIOD_MAX_US
                                             : entry.count;
    }
    const uint64_t max_budget = most * period / PERIOD_US;
    const uint64_t default_budget = budget * period / PERIOD_US;
    budget = entry.amount == 0           ? default_budget
             : entry.amount > max_budget ? max_budget
                                         : entry.amount;
    break;
  }
  init::SchedDeriveRequest request{};
  request.parent = starter.sched_quota;
  request.node_funding = starter.vm_quota;
  request.budget_us = static_cast<uint32_t>(budget);
  request.period_us = period;
  request.term_us = init::SCHED_REVOCABLE;
  with_reclaim(
      starter,
      [&] {
        request.status = init::SCHED_BAD_REQUEST;
        invoke<int64_t>(starter.invoke, starter.sched_derive,
                        bounded(&request));
        return request.status;
      },
      [](int64_t status) { return status != init::SCHED_NO_MEMORY; });
  return request.status == init::SCHED_OK ? request.out_quota : nullptr;
}

// Starts the program's thread at `entry_point` with `*request`, on
// `node`. False if it could not, in which case nothing of it is left running.
inline bool start_thread(const Starter& starter, Capability entry_point,
                         Capability node, init::AppRequest* request) {
  using FnThreadCreate = decltype(&sys_thread_create);
  using FnThreadKill = decltype(&sys_thread_kill);
  const Capability thread = with_reclaim(
      starter,
      [&] {
        return syscall::call<FnThreadCreate>(
            starter.invoke, starter.thread_create, starter.thread_quota,
            STACK_BYTES, entry_point, bounded(request));
      },
      [](Capability result) {
        return sealing::is_sealed_as(OType::Thread, result);
      });
  if (!sealing::is_sealed_as(OType::Thread, thread)) {
    out(starter, "[run]      no thread memory left for a program\n");
    return false;
  }
  if (invoke<int64_t>(starter.invoke, starter.sched_register, thread, node) <=
      0) {
    // Never dispatched, so never inside anything: safe to end here.
    syscall::call<FnThreadKill>(starter.invoke, starter.thread_kill, thread);
    out(starter,
        "[run]      the scheduler would not take the program's thread\n");
    return false;
  }
  return true;
}

// Sleeps until the program's thread has ended -- nothing is registered on its
// node any more -- then destroys the node.
inline bool wait_thread(const Starter& starter, Capability node) {
  int64_t threads = 0;
  do {
    invoke<int64_t>(starter.invoke, starter.sched_block, POLL_US);
    init::SchedQueryRequest request{};
    request.status = init::SCHED_BAD_REQUEST;
    invoke<int64_t>(starter.invoke, starter.sched_query, node,
                    bounded(&request));
    threads = request.status == init::SCHED_OK
                  ? static_cast<int64_t>(request.threads)
                  : request.status;
  } while (threads > 0);
  const int64_t status =
      threads == 0 ? invoke<int64_t>(starter.invoke, starter.sched_destroy,
                                     starter.sched_quota, node)
                   : threads;
  if (status != init::SCHED_OK) {
    out_dec(starter,
            "[run]      WARNING: the program's CPU node would not go, status -",
            neg_u64(status), "\n");
    return false;
  }
  return true;
}

// --- Starting and finishing
// ------------------------------------------------------

// Tears down a slot's compartment, handles (children before `app_dir`, HTTP
// before net, all before VM quota), and VM quota.
inline void cleanup_slot(const Starter& starter, Slot& slot) {
  using FnQuotaDestroy = decltype(&sys_quota_vm_destroy);
  using FnCompDestroy = decltype(&sys_compartment_destroy);
  for (size_t i = 0; i < init::APP_CAPS_MAX; ++i) {
    slot.request.caps[i] = nullptr;
  }
  if (capability_is_valid(slot.compartment)) {
    syscall::call<FnCompDestroy>(starter.invoke, starter.compartment_destroy,
                                 slot.compartment);
    slot.compartment = nullptr;
  }
  // Close HTTP endpoints and NPU sessions before NetQuotas, child FS handles
  // before `app_dir`, and all handles before the VM quota that funded them.
  for (uint32_t i = 0; i < slot.extra_http_count && i < EXTRA_HTTP_MAX; ++i) {
    if (capability_is_valid(slot.extra_http[i])) {
      http(starter, init::HTTP_CALL_CLOSE, slot.extra_http[i]);
    }
    slot.extra_http[i] = nullptr;
  }
  slot.extra_http_count = 0;
  for (uint32_t i = 0; i < slot.seed_count; ++i) {
    if (((slot.http_seeds >> i) & 1) != 0 &&
        capability_is_valid(slot.seeds[i])) {
      http(starter, init::HTTP_CALL_CLOSE, slot.seeds[i]);
      slot.seeds[i] = nullptr;
    } else if (((slot.npu_seeds >> i) & 1) != 0 &&
               capability_is_valid(slot.seeds[i])) {
      npu(starter, init::NPU_CALL_CLOSE, slot.seeds[i]);
      slot.seeds[i] = nullptr;
    }
  }
  for (uint32_t i = 0; i < slot.extra_net_count && i < EXTRA_NET_MAX; ++i) {
    if (capability_is_valid(slot.extra_net[i])) {
      net(starter, init::NET_CALL_CLOSE, slot.extra_net[i]);
    }
    slot.extra_net[i] = nullptr;
  }
  slot.extra_net_count = 0;
  for (uint32_t i = 0; i < slot.extra_fs_count && i < EXTRA_FS_MAX; ++i) {
    if (capability_is_valid(slot.extra_fs[i])) {
      fs(starter, init::FS_CALL_CLOSE, slot.extra_fs[i]);
    }
    slot.extra_fs[i] = nullptr;
  }
  slot.extra_fs_count = 0;
  for (uint32_t i = 0; i < slot.seed_count; ++i) {
    if (((slot.fs_seeds >> i) & 1) != 0 &&
        capability_is_valid(slot.seeds[i])) {
      fs(starter, init::FS_CALL_CLOSE,
         slot.seeds[i]);  // and all opened through it
    } else if (((slot.net_seeds >> i) & 1) != 0 &&
               capability_is_valid(slot.seeds[i])) {
      net(starter, init::NET_CALL_CLOSE, slot.seeds[i]);
    }
    slot.seeds[i] = nullptr;
  }
  slot.seed_count = 0;
  slot.fs_seeds = 0;
  slot.net_seeds = 0;
  slot.http_seeds = 0;
  slot.npu_seeds = 0;
  if (capability_is_valid(slot.app_dir)) {
    fs(starter, init::FS_CALL_CLOSE, slot.app_dir);
    slot.app_dir = nullptr;
  }
  if (capability_is_valid(slot.quota)) {
    if (syscall::call<FnQuotaDestroy>(starter.invoke, starter.quota_vm_destroy,
                                      slot.quota) != 0) {
      out(starter,
          "[run]      WARNING: the program's VM quota would not destroy\n");
    }
    slot.quota = nullptr;
  }
}

// Starts program `name` (<name>.bin in `bin`) in `slot` and leaves it
// running; `finish` waits for it and takes it down. False if it could not be
// started, and then nothing of it is left open or running. `caps` (at most
// APP_CAPS_MAX) go into `slot.request.caps`.
inline bool start(const Starter& starter, Slot& slot, const char* name,
                  const Pick* picks, size_t pick_count, const char* args,
                  const Capability* caps = nullptr, size_t cap_count = 0) {
  using FnQuotaDerive = decltype(&sys_quota_vm_derive);
  slot.fs_seeds = 0;
  slot.net_seeds = 0;
  slot.http_seeds = 0;
  slot.npu_seeds = 0;
  slot.seed_count = 0;
  slot.extra_fs_count = 0;
  slot.extra_http_count = 0;
  slot.extra_net_count = 0;
  for (size_t i = 0; i < EXTRA_FS_MAX; ++i) {
    slot.extra_fs[i] = nullptr;
  }
  for (size_t i = 0; i < EXTRA_HTTP_MAX; ++i) {
    slot.extra_http[i] = nullptr;
  }
  for (size_t i = 0; i < EXTRA_NET_MAX; ++i) {
    slot.extra_net[i] = nullptr;
  }
  slot.quota = nullptr;
  slot.node = nullptr;
  slot.app_dir = nullptr;
  slot.compartment = nullptr;
  slot.program[0] = '\0';
  for (size_t i = 0; i < init::APP_CAPS_MAX; ++i) {
    slot.request.caps[i] = nullptr;
  }
  if (name == nullptr || name[0] == '\0') {
    out(starter, "[run]      missing program name\n");
    return false;
  }
  for (size_t i = 0; i < init::APP_CAPS_MAX && caps != nullptr && i < cap_count;
       ++i) {
    if (capability_is_valid(caps[i]) &&
        !capability_has_perms(caps[i], perms::Global)) {
      out(starter, "[run]      refusing non-global capability argument\n");
      for (size_t j = 0; j < i; ++j) slot.request.caps[j] = nullptr;
      return false;
    }
    slot.request.caps[i] = caps[i];
  }

  // 1. The program and its manifest.
  Scratch file_text(starter, text_length(name) + 5);
  Scratch program_text(starter, text_length(name) + 1);
  if (file_text.text == nullptr || program_text.text == nullptr) {
    out(starter, "[run]      no memory left for the program's name\n");
    return false;
  }
  char* const file = file_text.text;
  char* const program = program_text.text;
  image_name(name, file);
  program_name(name, program);
  size_t name_len = 0;
  for (; name_len + 1 < PROGRAM_NAME_MAX && program[name_len] != '\0';
       ++name_len) {
    slot.program[name_len] = program[name_len];
  }
  slot.program[name_len] = '\0';

  uint64_t size = 0;
  int64_t error = init::FS_OK;
  Capability image = read_all(starter, starter.bin, file, &size, &error);
  bool ok = capability_is_valid(image);
  if (!ok) {
    out(starter, "[run]      /bin/");
    out(starter, file);
    out(starter, ": ");
    out(starter, status_name(error));
    out(starter, "\n");
  }
  init::Manifest manifest{};
  if (ok) {
    const init::CompartmentImageHeader* header = init::image_header(image);
    ok = header != nullptr && init::manifest_of(image, header, &manifest);
    if (!ok) {
      out(starter,
          "[run]      not a program (no header, or a malformed manifest)\n");
    }
  }
  for (size_t i = 0; ok && i < pick_count; ++i) {
    bool known = false;
    for (uint32_t k = 0; k < manifest.count; ++k) {
      const init::ManifestEntry& entry = manifest.entries[k];
      known = known || ((entry.kind == init::MANIFEST_DIR ||
                         entry.kind == init::MANIFEST_FILE) &&
                        (entry.flags & init::MANIFEST_OWN) == 0 &&
                        same_text(entry.name, picks[i].name)) ||
              (entry.kind == init::MANIFEST_NET_REACH &&
               same_text(picks[i].name, "net") &&
               sealing::is_sealed_as(OType::NetReach, picks[i].handle)) ||
              (entry.kind == init::MANIFEST_HTTP_ENDPOINT &&
               same_text(entry.name, picks[i].name) &&
               sealing::is_sealed_as(OType::SealedObject, picks[i].handle));
    }
    if (!known) {
      out(starter, "[run]      ");
      out(starter, program);
      out(starter, " asks for nothing called ");
      out(starter, picks[i].name);
      out(starter, "\n");
      ok = false;
    }
  }

  // 2. Its VM quota, and the CPU node its thread runs under.
  Capability quota = nullptr;
  if (ok) {
    size_t vm_bytes = manifest.vm_bytes == 0
                          ? VM_DEFAULT
                          : static_cast<size_t>(manifest.vm_bytes);
    vm_bytes = vm_bytes > VM_MAX ? VM_MAX : vm_bytes;
    quota = with_reclaim(
        starter,
        [&] {
          return syscall::call<FnQuotaDerive>(
              starter.invoke, starter.quota_vm_derive, starter.vm_quota,
              vm_bytes, perms::Load | perms::Store);
        },
        [](Capability result) {
          return sealing::is_sealed_as(OType::QuotaVm, result);
        });
    ok = sealing::is_sealed_as(OType::QuotaVm, quota);
    if (!ok) {
      out(starter, "[run]      no VM quota left for a program\n");
    }
  }
  Capability node = nullptr;
  if (ok) {
    node = cpu_node(starter, manifest);
    ok = capability_is_valid(node);
    if (!ok) {
      out(starter, "[run]      no CPU bandwidth left for a program\n");
    }
  }

  // 3. What it gets.
  ScopedHandle app_dir(starter);
  if (ok) {
    slot.seed_count = manifest.count;
    for (uint32_t i = 0; i < manifest.count; ++i) {
      if (init::manifest_is_fs(manifest.entries[i].kind)) {
        slot.fs_seeds |= uint64_t{1} << i;
      } else if (init::manifest_is_net(manifest.entries[i].kind)) {
        slot.net_seeds |= uint64_t{1} << i;
      } else if (init::manifest_is_http(manifest.entries[i].kind)) {
        slot.http_seeds |= uint64_t{1} << i;
      } else if (init::manifest_is_npu(manifest.entries[i].kind)) {
        slot.npu_seeds |= uint64_t{1} << i;
      }
    }
    ok = fill_seeds(starter, program, manifest, quota, node, picks, pick_count,
                    &app_dir.handle, slot.seeds);
    if (!ok) {
      out(starter, "[run]      ");
      out(starter, program);
      out(starter, " needs what it was not given; not started\n");
    }
  }

  // 4. Its compartment. The seeds are all it will ever hold. Its memory may
  //    go to swap (vm.hpp, PAGING, WHAT MUST NOT WAIT). The image buffer can
  //    be released as soon as the compartment has loaded itself from it.
  Capability compartment = nullptr;
  Capability entry_point = nullptr;
  if (ok) {
    const Capability seeds =
        manifest.count == 0
            ? nullptr
            : capability_set_bounds(
                  reinterpret_cast<Capability>(&slot.seeds[0]),
                  static_cast<size_t>(manifest.count) * sizeof(Capability));
    ok = create_compartment(starter.invoke, starter.compartment_create,
                            starter.compartment_destroy, quota, seeds, image,
                            COMPARTMENT_PAGEABLE, &compartment, &entry_point);
    if (!ok) {
      out(starter, "[run]      not a program (the image was refused)\n");
    }
  }
  release(starter, image);

  // 5. Start its thread. Record `slot.quota` first so an on-demand broker
  //    (fs.grant) can fund handles from it as soon as the thread runs.
  if (ok) {
    slot.quota = quota;
    size_t i = 0;
    if (args != nullptr) {
      for (; i + 1 < init::APP_ARGS_MAX && args[i] != '\0'; ++i) {
        slot.request.args[i] = args[i];
      }
    }
    for (; i < init::APP_ARGS_MAX; ++i) {
      slot.request.args[i] = '\0';
    }
    slot.request.status = NOT_RUN;
    slot.request.ticks_per_us = starter.ticks_per_us;
    ok = start_thread(starter, entry_point, node, &slot.request);
  }
  if (ok) {
    slot.node = node;
    slot.app_dir = app_dir.handle;
    app_dir.handle = nullptr;
    slot.compartment = compartment;
    return true;
  }

  // Anything built before a refusal goes back here.
  if (capability_is_valid(node)) {
    invoke<int64_t>(starter.invoke, starter.sched_destroy, starter.sched_quota,
                    node);
  }
  slot.compartment = compartment;
  slot.app_dir = app_dir.handle;
  app_dir.handle = nullptr;
  slot.quota = quota;
  cleanup_slot(starter, slot);
  return false;
}

// Waits for the program `start` began in `slot` to end, then takes down its
// compartment, handles and VM quota. `*status` is what the program returned.
inline bool finish(const Starter& starter, Slot& slot, int64_t* status) {
  const bool ok = wait_thread(starter, slot.node);
  *status = slot.request.status;
  if (!ok) {
    out(starter,
        "[run]      WARNING: skipping teardown; thread may still be running\n");
    return false;
  }
  slot.node = nullptr;  // destroyed by wait_thread
  cleanup_slot(starter, slot);

  out(starter, "[run]      ");
  out(starter, slot.program);
  if (*status == NOT_RUN) {
    out(starter, " returned without a status\n");
  } else if (*status < 0) {
    out_dec(starter, " exited with status -", neg_u64(*status), "\n");
  } else {
    out_dec(starter, " exited with status ", static_cast<uint64_t>(*status),
            "\n");
  }
  return true;
}

// Runs program `name` (<name>.bin in `bin`) with `picks` for this run, and
// waits for it to end. False if it could not be started; `*status` is what it
// returned.
inline bool run(const Starter& starter, const char* name, const Pick* picks,
                size_t pick_count, const char* args, int64_t* status) {
  *status = NOT_RUN;
  if (!start(starter, s_slot, name, picks, pick_count, args)) {
    return false;
  }
  return finish(starter, s_slot, status);
}

// --- Linking
// -----------------------------------------------------------

// `request` of program `name`, from its manifest.
inline int64_t find_request(const Starter& starter, const char* name,
                            const char* request, init::ManifestEntry* found) {
  if (name == nullptr || name[0] == '\0' || request == nullptr) {
    return init::FS_BAD_REQUEST;
  }
  Scratch file(starter, text_length(name) + 5);
  if (file.text == nullptr) {
    return init::FS_NO_MEMORY;
  }
  image_name(name, file.text);
  uint64_t size = 0;
  int64_t status = init::FS_OK;
  const Capability image =
      read_all(starter, starter.bin, file.text, &size, &status);
  if (image == nullptr) {
    return status;
  }
  init::Manifest manifest{};
  const init::CompartmentImageHeader* header = init::image_header(image);
  status = header != nullptr && init::manifest_of(image, header, &manifest)
               ? init::FS_NOT_FOUND
               : init::FS_BAD_REQUEST;
  for (uint32_t i = 0; i < manifest.count && status == init::FS_NOT_FOUND;
       ++i) {
    const init::ManifestEntry& entry = manifest.entries[i];
    if ((entry.kind == init::MANIFEST_DIR ||
         entry.kind == init::MANIFEST_FILE) &&
        (entry.flags & init::MANIFEST_OWN) == 0 &&
        same_text(entry.name, request)) {
      *found = entry;
      status = init::FS_OK;
    }
  }
  release(starter, image);
  return status;
}

// Gives `target` to `request` of program `name` for good: the link
// /apps/<id>/<request>, paid for by the starter, with the rights the request
// asks for. `target` needs LINK.
inline int64_t link(const Starter& starter, const char* name,
                    const char* request, Capability target) {
  if (!is_request_name(request)) {
    return init::FS_BAD_REQUEST;
  }
  init::ManifestEntry entry;  // filled in when find_request finds it
  int64_t status = find_request(starter, name, request, &entry);
  if (status != init::FS_OK) {
    return status;
  }
  const OType expected_type =
      entry.kind == init::MANIFEST_DIR ? OType::FsDir : OType::FsFile;
  if (!sealing::is_sealed_as(expected_type, target)) {
    return entry.kind == init::MANIFEST_DIR ? init::FS_NOT_DIR
                                            : init::FS_IS_DIR;
  }
  Scratch program(starter, text_length(name) + 1);
  if (program.text == nullptr) {
    return init::FS_NO_MEMORY;
  }
  program_name(name, program.text);
  char id[ID_MAX];
  int64_t id_status = init::FS_NOT_FOUND;
  if (!find_id(starter, program.text, id, &id_status)) {
    if (id_status != init::FS_NOT_FOUND) {
      return id_status;
    }
    status = add_id(starter, program.text, id);
    if (status != init::FS_OK) {
      return status;
    }
  }
  ScopedHandle app_dir(starter);
  app_dir.handle = open_app_dir(starter, id);
  status = status_of(app_dir.handle);
  return status != init::FS_OK
             ? status
             : fs(starter, init::FS_CALL_LINK, app_dir.handle, ro_str(request),
                  target, entry.perms & init::FS_ALL, starter.disk);
}

// Removes the link for `request` of program `name`.
inline int64_t unlink(const Starter& starter, const char* name,
                      const char* request) {
  if (name == nullptr || !is_request_name(request)) {
    return init::FS_BAD_REQUEST;
  }
  Scratch program(starter, text_length(name) + 1);
  if (program.text == nullptr) {
    return init::FS_NO_MEMORY;
  }
  program_name(name, program.text);
  char id[ID_MAX];
  int64_t id_status = init::FS_NOT_FOUND;
  if (!find_id(starter, program.text, id, &id_status)) {
    return id_status;
  }
  ScopedHandle app_dir(starter);
  app_dir.handle = fs<Capability>(starter, init::FS_CALL_OPEN, starter.apps,
                                  ro_str(id), init::FS_ALL, starter.vm_quota);
  const int64_t status = status_of(app_dir.handle);
  return status != init::FS_OK ? status
                               : fs(starter, init::FS_CALL_REMOVE,
                                    app_dir.handle, ro_str(request));
}

}  // namespace signetos::user::launch
