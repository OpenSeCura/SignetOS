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
 * gemma.cpp - A tightly confined language model compartment with FS & HTTP tools
 *
 * `run gemma model=<file> [file=<path>[:r|:ra|:rw]] [dir=<path>[:r|:ra|:rw]]
 *            [http=http://<host>[:<port>][/<prefix>][:<methods>]]
 *            [-n TOKENS] [-t TEMPERATURE] [-k TOP_K] [-c POSITIONS]
 *            [-s SEED] [-F] [-T] [prompt]`
 *
 * Runs a Gemma model (Gemma 4 E2B, or the much smaller Gemma 3 270M) on the
 * model file tools/gemma_convert.py makes (gemma/format.hpp), with 4-bit or
 * 8-bit weights as the file has them. With a prompt it answers it and ends;
 * without, it reads turns from the keyboard until an empty line.
 *
 * CONFINEMENT (WHAT IT HOLDS, AND WHAT IT CANNOT REACH)
 *   Everything this compartment can do is bounded by its manifest and the
 *   capabilities the shell chooses to hand it:
 *   - `model`: read-only (`FS_READ`) handle on the model file, held privately
 *     by the weight loader (`Source`) and never exposed to tool calls.
 *   - `scratch`: its own private directory `/apps/<id>/own` (`M_OWN_DIR`),
 *     backed by its own 256 KiB disk quota (`M_OWN_DISK`, `FS_READ | FS_ADD`
 *     only: it cannot split or resize quotas, nor charge the shell's disk).
 *   - `file`, `dir` (optional): a single file or directory picked by the user
 *     at launch (e.g. `file=notes.txt:r`, `dir=work:rw`) with rights narrowed
 *     by the shell before the compartment even starts. If omitted, null.
 *   - `fs.grant` (optional): the shell's interactive single-file powerbox.
 *     Allows the model to request read or read/write access to one existing
 *     file under `/home` at a time, gated by explicit human confirmation
 *     (default deny, optional downgrade to read-only), never directories,
 *     never `/bin`, `/apps`, `/disk` or the model file, and auto-revoked on
 *     exit.
 *   - `http` (optional): a sealed `HttpEndpoint` picked by the user at launch
 *     (e.g. `http=http://10.0.2.2:8080/lookup`), narrowed to `HTTP_RIGHT_CALL`
 *     only (no `DERIVE`), pinned inside the separate `http` service to exact
 *     IPv4:port, `Host` header, allowed methods (default GET-only), canonical
 *     URL path prefix, size limits, and a bounded `NetQuota`. If omitted, null.
 *   - `http.grant` (optional): the shell's interactive HTTP powerbox. Prompts
 *     the human BEFORE any DNS lookup or network contact (default deny,
 *     optional downgrade to GET-only) and auto-revokes on exit.
 *   - Zero raw network authority: no `net.*` sentries, no `NetReach`, no
 *     `NetQuota`, no DNS, no `http.endpoint`, `http.derive`, or `http.close`.
 *   - Minimal `fs.*` sentries only: open, close, create, read, write, list,
 *     remove, stat. No `fs.quota`, `fs.pay`, `fs.link`, `fs.move`, `fs.freeze`,
 *     no `naming.lookup`, no `sched.*`, no `seal.*`, and no handle on `/`,
 *     `/home`, `/bin` or `/apps`.
 *
 * INTERACTIVE COMMANDS
 *   /new                       start a new conversation
 *   /files                     list available roots, rights and quota usage
 *   /ls [path]                 list a directory (`scratch`, `dir`, ...)
 *   /read <path>               read a file (`scratch/a.txt`, `file`, ...)
 *   /write <path> <text>       write text to a file
 *   /rm <path>                 remove a file in `scratch` or writable `dir`
 *   /grant <path> [read|write] request a file under `/home` via `fs.grant`
 *   /net                       list granted HTTP endpoints and stats
 *   /get [ep] <path>           HTTP GET on a granted endpoint
 *   /post [ep] <path> <body>   HTTP POST on a granted endpoint
 *   /httpgrant <host[:port]> <prefix> [methods]  request an endpoint via `http.grant`
 *   /selftest                  run the confinement self-test (also `-T`)
 *
 * Exit status: 0; 1 if the model could not be loaded, a turn failed, or
 * `-T` failed; 2 on a fault; -1 for bad arguments.
 */

#include "runtime.hpp"

#include "malloc.hpp"

#include <stdint.h>

#define GEMMA_NPU_BACKEND
#include "gemma/chat.hpp"

namespace signetos::user {
namespace {

// --- What `gemma` asks for (user/manifest.hpp) --------------------------------
// Minimal fs.* sentries (no quota, pay, link, move, freeze), private scratch
// dir with a fixed 256 KiB disk quota, optional caller-narrowed `file`/`dir`,
// optional interactive `fs.grant` powerbox, and minimal `http.request`/`http.stat`
// plus optional caller-picked `http` endpoint and `http.grant` powerbox (zero
// raw `net.*` handles).
constexpr uint64_t SCRATCH_QUOTA_BYTES = 256 * 1024;
constexpr uint32_t HTTP_MAX_REQ_BYTES = 4096;
constexpr uint32_t HTTP_MAX_RESP_BYTES = 16384;

#define GEMMA_MANIFEST(X)                                                    \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)                          \
  M_SERVICE(X, UART_SENTRY, "uart")                                          \
  M_SERVICE_OPT(X, UART_READ, "uart.read")                                   \
  M_SERVICE(X, FS_OPEN, "fs.open")                                           \
  M_SERVICE(X, FS_CLOSE, "fs.close")                                         \
  M_SERVICE(X, FS_CREATE, "fs.create")                                       \
  M_SERVICE(X, FS_READ, "fs.read")                                           \
  M_SERVICE(X, FS_WRITE, "fs.write")                                         \
  M_SERVICE(X, FS_LIST, "fs.list")                                           \
  M_SERVICE(X, FS_REMOVE, "fs.remove")                                       \
  M_SERVICE(X, FS_STAT, "fs.stat")                                           \
  M_SERVICE_OPT(X, FS_GRANT, "fs.grant")                                     \
  M_SERVICE_OPT(X, HTTP_REQUEST, "http.request")                             \
  M_SERVICE_OPT(X, HTTP_STAT, "http.stat")                                   \
  M_SERVICE_OPT(X, HTTP_GRANT, "http.grant")                                 \
  M_SERVICE_OPT(X, NPU_RPC, "npu.rpc")                                       \
  M_NPU_SESSION(X, NPU_SESSION, 0)                                           \
  M_FILE(X, MODEL, ::signetos::init::MANIFEST_REQUIRED,                      \
         ::signetos::init::FS_READ, "model")                                 \
  M_OWN_DIR(X, SCRATCH)                                                      \
  M_OWN_DISK(X, DISK, SCRATCH_QUOTA_BYTES)                                   \
  M_FILE(X, FILE, 0, ::signetos::init::FS_ALL, "file")                       \
  M_DIR(X, DIR, 0, ::signetos::init::FS_ALL, "dir")                          \
  M_HTTP_ENDPOINT(X, HTTP, 0,                                                \
                  ::signetos::init::HTTP_METHOD_GET |                        \
                      ::signetos::init::HTTP_METHOD_HEAD |                   \
                      ::signetos::init::HTTP_METHOD_POST,                    \
                  HTTP_MAX_REQ_BYTES, HTTP_MAX_RESP_BYTES, "http")           \
  M_QUOTA_SCHED(X, SCHED, 1'000'000, 100'000)                                \
  MALLOC_MANIFEST(X)

// The heap (MEMORY), the kernel's revocation marks for it (a page of each of
// the two bitmaps for every 512 KiB, vm.hpp) and the image.
constexpr uint64_t VM_BYTES = 2560ULL * 1024 * 1024;
SIGNETOS_MANIFEST(GEMMA_MANIFEST, VM_BYTES)

constexpr uint64_t MARKS_PER_HEAP = 64;  // heap bytes per byte of marks
constexpr uint64_t IMAGE_BYTES = 2 * 1024 * 1024;
constexpr uint64_t HEAP_MAX_BYTES =
    (VM_BYTES - IMAGE_BYTES) / (MARKS_PER_HEAP + 1) * MARKS_PER_HEAP;

constexpr int64_t STATUS_OK = 0;
constexpr int64_t STATUS_FAILED = 1;
constexpr int64_t STATUS_FAULT = 2;
constexpr int64_t STATUS_USAGE = -1;

constexpr uint32_t DEFAULT_TOKENS = 512;
constexpr uint32_t DEFAULT_POSITIONS = 1536;

Capability s_invoke = nullptr;
Capability s_uart = nullptr;
Capability s_uart_read = nullptr;
Capability s_vm_quota = nullptr;
Capability s_fs_open = nullptr;
Capability s_fs_close = nullptr;
Capability s_fs_create = nullptr;
Capability s_fs_read = nullptr;
Capability s_fs_write = nullptr;
Capability s_fs_list = nullptr;
Capability s_fs_remove = nullptr;
Capability s_fs_stat = nullptr;
Capability s_fs_grant = nullptr;
Capability s_http_request = nullptr;
Capability s_http_stat = nullptr;
Capability s_http_grant = nullptr;
Capability s_npu_rpc = nullptr;
Capability s_npu_session = nullptr;
Capability s_model = nullptr;
init::AppRequest* s_request = nullptr;
uint64_t s_ticks_per_us = 1;
bool s_leaving = false;

constinit gemma::Engine s_engine;
constinit gemma::Tokenizer s_tokenizer;
constinit gemma::Chat s_chat;

char s_args[init::APP_ARGS_MAX];
char s_line[gemma::Chat::TURN_MAX + 1];
char s_system_prompt[1024];

// Buffers for FS and HTTP tool I/O live in .bss rather than on the stack.
constexpr size_t FS_IO_MAX = 2048;
constexpr size_t HTTP_IO_MAX = 4096;
alignas(16) char s_fs_buf[FS_IO_MAX + 1];
alignas(16) uint8_t s_list_buf[4096];
alignas(16) char s_http_buf[HTTP_IO_MAX + 1];
alignas(16) char s_http_req_body[HTTP_MAX_REQ_BYTES];
alignas(16) init::NpuFrame s_npu_req;
alignas(16) init::NpuFrame s_npu_resp;

uint64_t now_us() {
  uint64_t ticks = 0;
  __asm__ volatile("csrr %0, time" : "=r"(ticks));
  return ticks / s_ticks_per_us;
}

void out(const char* text) { print(s_invoke, s_uart, text); }

void say(const char* text) {
  LineBuffer line;
  line.str("[gemma]    ");
  line.str(text);
  line.str("\n");
  out(line.buf);
}

// "12.3": tenths.
void tenths(LineBuffer& line, uint64_t value_times_ten) {
  line.dec(value_times_ten / 10);
  line.put('.');
  line.dec(value_times_ten % 10);
}

bool same(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    ++a;
    ++b;
  }
  return *a == *b;
}

bool starts_with(const char* s, const char* prefix) {
  while (*prefix != '\0') {
    if (*s++ != *prefix++) {
      return false;
    }
  }
  return true;
}

uint32_t str_len(const char* s) {
  uint32_t n = 0;
  while (s[n] != '\0') {
    ++n;
  }
  return n;
}

Capability region(void* start, size_t length) {
  return capability_set_bounds(reinterpret_cast<Capability>(start), length);
}

template <typename T>
Capability bounded(T* obj) {
  return capability_set_bounds(reinterpret_cast<Capability>(obj), sizeof(T));
}

const char* fs_err_name(int64_t st) {
  switch (st) {
    case init::FS_OK: return "ok";
    case init::FS_BAD_REQUEST: return "bad request";
    case init::FS_INVALID: return "invalid handle";
    case init::FS_PERMISSION: return "permission denied";
    case init::FS_QUOTA: return "disk quota exceeded";
    case init::FS_NO_MEMORY: return "out of memory";
    case init::FS_NOT_FOUND: return "not found";
    case init::FS_EXISTS: return "already exists";
    case init::FS_FROZEN: return "frozen";
    case init::FS_TOO_LARGE: return "too large";
    case init::FS_IO_ERROR: return "I/O error";
    case init::FS_DISK_FULL: return "disk full";
    case init::FS_NOT_DIR: return "not a directory";
    case init::FS_IS_DIR: return "is a directory";
    case init::FS_BUSY: return "busy";
    default: return "error";
  }
}

const char* http_err_name(int64_t st) {
  switch (st) {
    case init::HTTP_OK: return "ok";
    case init::HTTP_BAD_REQUEST: return "bad request";
    case init::HTTP_INVALID: return "invalid endpoint";
    case init::HTTP_PERMISSION: return "permission denied";
    case init::HTTP_METHOD: return "method not allowed";
    case init::HTTP_PATH: return "path not allowed";
    case init::HTTP_TOO_LARGE: return "too large";
    case init::HTTP_NET_ERROR: return "network error";
    case init::HTTP_NO_MEMORY: return "out of memory";
    case init::HTTP_BUSY: return "busy";
    case init::HTTP_BAD_RESPONSE: return "bad response";
    default: return "error";
  }
}

void zero_mem(void* dst, size_t n) {
  auto* volatile d = static_cast<volatile uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

void copy_str(char* dst, size_t cap, const char* src) {
  size_t i = 0;
  for (; src != nullptr && i + 1 < cap && src[i] != '\0'; ++i) {
    dst[i] = src[i];
  }
  if (cap > 0) dst[i] = '\0';
}

// Small appendable string builder for tool responses.
struct OutBuf {
  char* dst;
  uint32_t cap;
  uint32_t len = 0;

  void put(char c) {
    if (len < cap) {
      dst[len++] = c;
    }
  }
  void str(const char* s) {
    while (*s != '\0' && len < cap) {
      dst[len++] = *s++;
    }
  }
  void bytes(const char* s, uint32_t n) {
    for (uint32_t i = 0; i < n && len < cap; ++i) {
      dst[len++] = s[i];
    }
  }
  void dec(uint64_t v) {
    char tmp[21];
    uint32_t pos = sizeof(tmp);
    do {
      tmp[--pos] = static_cast<char>('0' + (v % 10));
      v /= 10;
    } while (v != 0 && pos > 0);
    bytes(tmp + pos, static_cast<uint32_t>(sizeof(tmp) - pos));
  }
  void rights(uint32_t r) {
    put((r & init::FS_READ) != 0 ? 'r' : '-');
    put((r & init::FS_ADD) != 0 ? 'a' : '-');
    put((r & init::FS_CHANGE) != 0 ? 'c' : '-');
  }
  void http_methods(uint32_t m) {
    bool first = true;
    auto add = [&](uint32_t bit, const char* name) {
      if ((m & bit) != 0) {
        if (!first) put(',');
        str(name);
        first = false;
      }
    };
    add(init::HTTP_METHOD_GET, "GET");
    add(init::HTTP_METHOD_HEAD, "HEAD");
    add(init::HTTP_METHOD_POST, "POST");
    add(init::HTTP_METHOD_PUT, "PUT");
    add(init::HTTP_METHOD_DELETE, "DELETE");
  }
  void finish() { dst[len] = '\0'; }
};

// --- Confined filesystem workspace (tools + slash commands) ------------------

struct GrantedFile {
  char name[129] = {};
  Capability handle = nullptr;
  uint32_t rights = 0;
};

struct GrantedHttp {
  char name[16] = {};
  Capability handle = nullptr;
  init::HttpStat stat = {};
};

struct Workspace {
  static constexpr uint32_t GRANTS_MAX = 8;
  static constexpr uint32_t HTTP_MAX = 5;  // 1 pre-picked "http" + 4 on-demand

  Capability scratch = nullptr;
  uint32_t scratch_rights = 0;
  Capability disk = nullptr;
  Capability file = nullptr;
  uint32_t file_rights = 0;
  Capability dir = nullptr;
  uint32_t dir_rights = 0;
  Capability fs_grant = nullptr;
  Capability http_request = nullptr;
  Capability http_stat = nullptr;
  Capability http_grant = nullptr;

  GrantedFile grants[GRANTS_MAX] = {};
  uint32_t grant_count = 0;
  GrantedHttp http_eps[HTTP_MAX] = {};
  uint32_t http_count = 0;

  void init(Capability* rw) {
    scratch = rw[SLOT_SCRATCH];
    disk = rw[SLOT_DISK];
    file = rw[SLOT_FILE];
    dir = rw[SLOT_DIR];
    fs_grant = rw[SLOT_FS_GRANT];
    http_request = rw[SLOT_HTTP_REQUEST];
    http_stat = rw[SLOT_HTTP_STAT];
    http_grant = rw[SLOT_HTTP_GRANT];
    grant_count = 0;
    http_count = 0;
    scratch_rights = stat_rights(scratch);
    file_rights = stat_rights(file);
    dir_rights = stat_rights(dir);
    Capability pre_http = rw[SLOT_HTTP];
    if (sealing::is_sealed_as(OType::SealedObject, pre_http) &&
        sealing::is_sealed_as(OType::EntryPoint, http_stat)) {
      alignas(16) init::HttpStat st;
      zero_mem(&st, sizeof(st));
      if (invoke<int64_t>(s_invoke, http_stat, pre_http, bounded(&st)) ==
          init::HTTP_OK) {
        GrantedHttp& g = http_eps[http_count++];
        copy_str(g.name, sizeof(g.name), "http");
        g.handle = pre_http;
        g.stat = st;
      }
    }
  }

  uint32_t stat_rights(Capability handle) const {
    if (!capability_is_valid(handle)) {
      return 0;
    }
    init::FsStat st{};
    if (invoke<int64_t>(s_invoke, s_fs_stat, handle, bounded(&st)) !=
        init::FS_OK) {
      return 0;
    }
    return st.rights;
  }

  void close_handle(Capability h) const {
    if (capability_is_valid(h)) {
      invoke<int64_t>(s_invoke, s_fs_close, h);
    }
  }

  // Checks a relative path (no leading '/', no empty segments, no '.'/'..').
  static bool rel_path_ok(const char* p) {
    if (p == nullptr || p[0] == '\0' || p[0] == '/') {
      return false;
    }
    for (uint32_t i = 0; p[i] != '\0';) {
      const uint32_t seg = i;
      while (p[i] != '\0' && p[i] != '/') {
        const unsigned char c = static_cast<unsigned char>(p[i]);
        if (c <= 0x20 || c >= 0x7f) {
          return false;
        }
        ++i;
      }
      const uint32_t slen = i - seg;
      if (slen == 0 || (slen == 1 && p[seg] == '.') ||
          (slen == 2 && p[seg] == '.' && p[seg + 1] == '.')) {
        return false;
      }
      if (p[i] == '/') {
        ++i;
        if (p[i] == '\0') {
          return false;
        }
      }
    }
    return true;
  }

  // Resolves a virtual tool path into either a directory root + subpath, or a
  // single file handle (`file` or an on-demand granted file). Never exposes
  // `s_model`.
  enum class Target { None, Dir, File };
  struct Resolved {
    Target kind = Target::None;
    Capability root = nullptr;
    uint32_t rights = 0;
    const char* rel = "";
  };

  Resolved resolve(const char* path) const {
    if (path == nullptr || path[0] == '\0') {
      return {};
    }
    if (same(path, "scratch") || starts_with(path, "scratch/")) {
      if (!capability_is_valid(scratch)) {
        return {};
      }
      const char* rel = path[7] == '/' ? path + 8 : "";
      if (rel[0] != '\0' && !rel_path_ok(rel)) {
        return {};
      }
      return {Target::Dir, scratch, scratch_rights, rel};
    }
    if (same(path, "dir") || starts_with(path, "dir/")) {
      if (!capability_is_valid(dir)) {
        return {};
      }
      const char* rel = path[3] == '/' ? path + 4 : "";
      if (rel[0] != '\0' && !rel_path_ok(rel)) {
        return {};
      }
      return {Target::Dir, dir, dir_rights, rel};
    }
    if (same(path, "file")) {
      if (!capability_is_valid(file)) {
        return {};
      }
      return {Target::File, file, file_rights, ""};
    }
    // Check granted files ("grant/<name>", "/home/<name>", or "<name>").
    const char* gname = starts_with(path, "grant/")   ? path + 6
                        : starts_with(path, "/home/") ? path + 6
                                                      : path;
    for (uint32_t i = 0; i < grant_count; ++i) {
      if (same(grants[i].name, gname) &&
          capability_is_valid(grants[i].handle)) {
        return {Target::File, grants[i].handle, grants[i].rights, ""};
      }
    }
    return {};
  }

  uint32_t list_roots(char* dst, uint32_t cap) const {
    OutBuf b{dst, cap};
    b.str("scratch/ (");
    b.rights(scratch_rights);
    init::FsStat qst{};
    if (capability_is_valid(disk) &&
        invoke<int64_t>(s_invoke, s_fs_stat, disk, bounded(&qst)) ==
            init::FS_OK) {
      b.str(", quota ");
      b.dec(qst.used);
      b.str("/");
      b.dec(qst.size);
      b.str(" bytes");
    }
    b.str(")\n");
    if (capability_is_valid(file)) {
      b.str("file (");
      b.rights(file_rights);
      init::FsStat fst{};
      if (invoke<int64_t>(s_invoke, s_fs_stat, file, bounded(&fst)) ==
          init::FS_OK) {
        b.str(", ");
        b.dec(fst.size);
        b.str(" bytes");
      }
      b.str(")\n");
    }
    if (capability_is_valid(dir)) {
      b.str("dir/ (");
      b.rights(dir_rights);
      b.str(")\n");
    }
    for (uint32_t i = 0; i < grant_count; ++i) {
      b.str("/home/");
      b.str(grants[i].name);
      b.str(" (");
      b.rights(grants[i].rights);
      b.str(")\n");
    }
    b.finish();
    return b.len;
  }

  uint32_t do_list(const char* path, char* dst, uint32_t cap) const {
    if (path == nullptr || path[0] == '\0') {
      return list_roots(dst, cap);
    }
    const Resolved r = resolve(path);
    OutBuf b{dst, cap};
    if (r.kind == Target::None) {
      b.str("error: no access to '");
      b.str(path);
      b.str("'");
      b.finish();
      return b.len;
    }
    if (r.kind == Target::File) {
      init::FsStat st{};
      const int64_t rc =
          invoke<int64_t>(s_invoke, s_fs_stat, r.root, bounded(&st));
      if (rc != init::FS_OK) {
        b.str("error: ");
        b.str(fs_err_name(rc));
      } else {
        b.str(path);
        b.str(" (");
        b.dec(st.size);
        b.str(" bytes, ");
        b.rights(st.rights);
        b.str(")");
      }
      b.finish();
      return b.len;
    }

    uint64_t start = 0;
    uint64_t total = 0;
    for (;;) {
      const int64_t count = invoke<int64_t>(
          s_invoke, s_fs_list, r.root, ro_str(r.rel),
          region(s_list_buf, sizeof(s_list_buf)),
          uint64_t{sizeof(s_list_buf)}, start);
      if (count < 0) {
        b.str("error: ");
        b.str(fs_err_name(count));
        b.finish();
        return b.len;
      }
      if (count == 0) {
        break;
      }
      const char* at = reinterpret_cast<const char*>(s_list_buf);
      for (int64_t i = 0; i < count; ++i) {
        const auto& e = *reinterpret_cast<const init::FsDirEntry*>(at);
        const char* ename = at + sizeof(init::FsDirEntry);
        b.str(ename);
        if ((e.flags & init::FS_ENTRY_DIR) != 0) {
          b.str("/\n");
        } else {
          b.str(" (");
          b.dec(e.size);
          b.str(" B)\n");
        }
        at += init::fs_dir_entry_bytes(e.name_length);
      }
      total += static_cast<uint64_t>(count);
      start += static_cast<uint64_t>(count);
      if (b.len + 64 >= cap) {
        b.str("...(truncated)\n");
        break;
      }
    }
    if (total == 0) {
      b.str("(empty)");
    }
    b.finish();
    return b.len;
  }

  uint32_t do_read(const char* path, char* dst, uint32_t cap) const {
    const Resolved r = resolve(path);
    OutBuf b{dst, cap};
    if (r.kind == Target::None) {
      b.str("error: no access to '");
      b.str(path);
      b.str("'");
      if (sealing::is_sealed_as(OType::EntryPoint, fs_grant) &&
          starts_with(path, "/home/") && rel_path_ok(path + 6)) {
        b.str(". Call fs_request(path=\"");
        b.str(path + 6);
        b.str("\", mode=\"read\") to ask the user for access.");
      } else {
        b.str(" (use scratch/<file>");
        if (capability_is_valid(dir)) b.str(", dir/<file>");
        if (sealing::is_sealed_as(OType::EntryPoint, fs_grant)) {
          b.str(", or fs_request");
        }
        b.str(")");
      }
      b.finish();
      return b.len;
    }
    Capability fh = r.root;
    bool owned = false;
    if (r.kind == Target::Dir) {
      if (r.rel[0] == '\0') {
        b.str("error: is a directory");
        b.finish();
        return b.len;
      }
      fh = invoke<Capability>(s_invoke, s_fs_open, r.root, ro_str(r.rel),
                              init::FS_READ, s_vm_quota);
      if (!capability_is_valid(fh)) {
        b.str("error: ");
        b.str(fs_err_name(init::cap_error(fh, init::FS_INVALID)));
        b.finish();
        return b.len;
      }
      owned = true;
    }
    init::FsStat st{};
    const int64_t stat_rc =
        invoke<int64_t>(s_invoke, s_fs_stat, fh, bounded(&st));
    if (stat_rc != init::FS_OK) {
      if (owned) close_handle(fh);
      b.str("error: ");
      b.str(fs_err_name(stat_rc));
      b.finish();
      return b.len;
    }
    const uint64_t want = st.size < FS_IO_MAX ? st.size : FS_IO_MAX;
    const int64_t got =
        want == 0 ? 0
                  : invoke<int64_t>(s_invoke, s_fs_read, fh,
                                    region(s_fs_buf, want), uint64_t{0}, want);
    if (owned) {
      close_handle(fh);
    }
    if (got < 0) {
      b.str("error: ");
      b.str(fs_err_name(got));
      b.finish();
      return b.len;
    }
    for (int64_t i = 0; i < got; ++i) {
      const char c = s_fs_buf[i];
      b.put(c == '\0' ? ' ' : c);
    }
    if (st.size > want) {
      b.str("\n...(truncated, ");
      b.dec(st.size);
      b.str(" bytes total)");
    }
    b.finish();
    return b.len;
  }

  uint32_t do_write(const char* path, const char* content, uint32_t content_len,
                    char* dst, uint32_t cap) const {
    const Resolved r = resolve(path);
    OutBuf b{dst, cap};
    if (r.kind == Target::None) {
      b.str("error: no access to '");
      b.str(path);
      b.str("'");
      if (sealing::is_sealed_as(OType::EntryPoint, fs_grant) &&
          starts_with(path, "/home/") && rel_path_ok(path + 6)) {
        b.str(". Call fs_request(path=\"");
        b.str(path + 6);
        b.str("\", mode=\"write\") to ask the user for permission.");
        b.finish();
        return b.len;
      }
      b.str(" (use scratch/<file>");
      if (capability_is_valid(dir) &&
          (dir_rights & (init::FS_ADD | init::FS_CHANGE)) != 0) {
        b.str(", dir/<file>");
      }
      if (sealing::is_sealed_as(OType::EntryPoint, fs_grant)) {
        b.str(", or fs_request");
      }
      b.str(")");
      b.finish();
      return b.len;
    }
    if (content == nullptr) {
      content = "";
      content_len = 0;
    }
    const uint32_t n = content_len < FS_IO_MAX ? content_len : FS_IO_MAX;
    for (uint32_t i = 0; i < n; ++i) {
      s_fs_buf[i] = content[i];
    }

    if (r.kind == Target::File) {
      // Single-file handle: overwrite from 0 if FS_CHANGE, else append.
      const uint64_t offset =
          (r.rights & init::FS_CHANGE) != 0 ? uint64_t{0} : init::FS_APPEND;
      const int64_t w = invoke<int64_t>(s_invoke, s_fs_write, r.root,
                                        region(s_fs_buf, n), offset,
                                        uint64_t{n}, disk);
      if (w < 0) {
        b.str("error: ");
        b.str(fs_err_name(w));
      } else {
        b.str("wrote ");
        b.dec(static_cast<uint64_t>(w));
        b.str(" bytes to ");
        b.str(path);
      }
      b.finish();
      return b.len;
    }

    // Directory target (`scratch/<rel>` or `dir/<rel>`).
    if (r.rel[0] == '\0') {
      b.str("error: path must name a file inside the directory");
      b.finish();
      return b.len;
    }
    // Replace existing file if we have FS_CHANGE (so it is owned by our DISK
    // quota and has exact new length); otherwise create or append.
    if ((r.rights & init::FS_CHANGE) != 0) {
      const int64_t rm_rc =
          invoke<int64_t>(s_invoke, s_fs_remove, r.root, ro_str(r.rel));
      if (rm_rc != init::FS_OK && rm_rc != init::FS_NOT_FOUND) {
        b.str("error: ");
        b.str(fs_err_name(rm_rc));
        b.finish();
        return b.len;
      }
    }
    Capability fh = invoke<Capability>(s_invoke, s_fs_create, r.root,
                                       ro_str(r.rel), disk, 0u, s_vm_quota);
    if (init::cap_error(fh, 0) == init::FS_EXISTS) {
      fh = invoke<Capability>(s_invoke, s_fs_open, r.root, ro_str(r.rel),
                              init::FS_ADD, s_vm_quota);
    }
    if (!capability_is_valid(fh)) {
      b.str("error: ");
      b.str(fs_err_name(init::cap_error(fh, init::FS_INVALID)));
      b.finish();
      return b.len;
    }
    const int64_t w =
        n == 0 ? 0
               : invoke<int64_t>(s_invoke, s_fs_write, fh, region(s_fs_buf, n),
                                 init::FS_APPEND, uint64_t{n}, disk);
    close_handle(fh);
    if (w < 0) {
      b.str("error: ");
      b.str(fs_err_name(w));
    } else {
      b.str("wrote ");
      b.dec(static_cast<uint64_t>(w));
      b.str(" bytes to ");
      b.str(path);
    }
    b.finish();
    return b.len;
  }

  uint32_t do_remove(const char* path, char* dst, uint32_t cap) const {
    const Resolved r = resolve(path);
    OutBuf b{dst, cap};
    if (r.kind != Target::Dir || r.rel[0] == '\0') {
      b.str("error: can only remove files inside scratch/ or a writable dir/");
      b.finish();
      return b.len;
    }
    const int64_t rc =
        invoke<int64_t>(s_invoke, s_fs_remove, r.root, ro_str(r.rel));
    if (rc != init::FS_OK) {
      b.str("error: ");
      b.str(fs_err_name(rc));
    } else {
      b.str("removed ");
      b.str(path);
    }
    b.finish();
    return b.len;
  }

  uint32_t do_request(const char* path, const char* mode, char* dst,
                      uint32_t cap) {
    OutBuf b{dst, cap};
    if (!sealing::is_sealed_as(OType::EntryPoint, fs_grant)) {
      b.str("error: on-demand file grants are not available");
      b.finish();
      return b.len;
    }
    if (path != nullptr && starts_with(path, "/home/")) {
      path += 6;
    }
    if (path == nullptr || !rel_path_ok(path)) {
      b.str("error: invalid path (pass a filename under /home, e.g. 'signet.txt')");
      b.finish();
      return b.len;
    }
    const uint32_t want =
        (mode != nullptr && (same(mode, "write") || same(mode, "rw")))
            ? init::FS_ALL
            : init::FS_READ;
    // Reuse existing grant if it already covers the requested rights.
    for (uint32_t i = 0; i < grant_count; ++i) {
      if (same(grants[i].name, path) &&
          (grants[i].rights & want) == want) {
        b.str("already granted: /home/");
        b.str(path);
        b.str(" (");
        b.rights(grants[i].rights);
        b.str(")");
        b.finish();
        return b.len;
      }
    }
    if (grant_count >= GRANTS_MAX) {
      b.str("error: maximum on-demand grants reached");
      b.finish();
      return b.len;
    }
    const Capability h =
        invoke<Capability>(s_invoke, fs_grant, ro_str(path), want);
    if (!capability_is_valid(h)) {
      const int64_t st = init::cap_error(h, init::FS_PERMISSION);
      b.str(st == init::FS_PERMISSION ? "denied by user" : "error: ");
      if (st != init::FS_PERMISSION) {
        b.str(fs_err_name(st));
      }
      b.finish();
      return b.len;
    }
    GrantedFile& g = grants[grant_count++];
    uint32_t i = 0;
    while (i + 1 < sizeof(g.name) && path[i] != '\0') {
      g.name[i] = path[i];
      ++i;
    }
    g.name[i] = '\0';
    g.handle = h;
    g.rights = stat_rights(h);
    b.str("granted: /home/");
    b.str(g.name);
    b.str(" (");
    b.rights(g.rights);
    b.str("). Now use fs_read or fs_write with path=\"/home/");
    b.str(g.name);
    b.str("\".");
    b.finish();
    return b.len;
  }

  // --- Confined HTTP endpoint operations -----------------------------------

  const GrantedHttp* find_http(const char* name) const {
    if (http_count == 0) return nullptr;
    if (name == nullptr || name[0] == '\0') {
      return &http_eps[http_count - 1];
    }
    for (uint32_t i = 0; i < http_count; ++i) {
      if (same(http_eps[i].name, name) || same(http_eps[i].stat.host, name)) {
        return &http_eps[i];
      }
    }
    return nullptr;
  }

  bool any_http_post() const {
    for (uint32_t i = 0; i < http_count; ++i) {
      if ((http_eps[i].stat.methods & init::HTTP_METHOD_POST) != 0) {
        return true;
      }
    }
    return false;
  }

  uint32_t do_http_list(char* dst, uint32_t cap) const {
    OutBuf b{dst, cap};
    if (http_count == 0) {
      b.str("(no HTTP endpoints granted)");
      if (sealing::is_sealed_as(OType::EntryPoint, http_grant)) {
        b.str(" (use http_grant to ask the user)");
      }
      b.finish();
      return b.len;
    }
    for (uint32_t i = 0; i < http_count; ++i) {
      alignas(16) init::HttpStat st;
      zero_mem(&st, sizeof(st));
      const bool live =
          sealing::is_sealed_as(OType::EntryPoint, http_stat) &&
          invoke<int64_t>(s_invoke, http_stat, http_eps[i].handle,
                          bounded(&st)) == init::HTTP_OK;
      if (!live) st = http_eps[i].stat;
      b.str(http_eps[i].name);
      b.str(": ");
      b.http_methods(st.methods);
      b.str(" http://");
      b.str(st.host);
      if (st.port != 80) {
        b.put(':');
        b.dec(st.port);
      }
      b.str(st.path_prefix);
      b.str(" (max_resp ");
      b.dec(st.max_resp_bytes);
      b.str(" B, ok ");
      b.dec(st.requests_ok);
      b.str(", denied ");
      b.dec(st.requests_denied);
      b.str(")\n");
    }
    b.finish();
    return b.len;
  }

  // Prepares `req.path`: allows empty (defaults to endpoint's path_prefix) or
  // query-only `?q=...` (prepends endpoint's path_prefix), and encodes ASCII
  // spaces after `?` as `%20`. Never alters path segments before `?` so `http`
  // enforces strict canonical path validation.
  static bool build_http_path(const char* raw, const char* prefix, char* out,
                              size_t cap) {
    size_t pos = 0;
    auto push = [&](char c) -> bool {
      if (pos + 1 >= cap) return false;
      out[pos++] = c;
      return true;
    };
    if (raw == nullptr || raw[0] == '\0') {
      for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (!push(prefix[i])) return false;
      }
      out[pos] = '\0';
      return true;
    }
    if (raw[0] == '?') {
      for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (!push(prefix[i])) return false;
      }
    }
    bool in_query = false;
    for (size_t i = 0; raw[i] != '\0'; ++i) {
      const char c = raw[i];
      if (c == '?') in_query = true;
      if (in_query && c == ' ') {
        if (!push('%') || !push('2') || !push('0')) return false;
      } else {
        if (!push(c)) return false;
      }
    }
    out[pos] = '\0';
    return true;
  }

  uint32_t do_http_request(uint32_t method, const char* endpoint_name,
                           const char* path, const char* body,
                           uint32_t body_len, const char* ctype, char* dst,
                           uint32_t cap) const {
    OutBuf b{dst, cap};
    if (!sealing::is_sealed_as(OType::EntryPoint, http_request)) {
      b.str("error: http service is not available");
      b.finish();
      return b.len;
    }
    const GrantedHttp* g = find_http(endpoint_name);
    if (g == nullptr) {
      b.str("error: no HTTP endpoint granted");
      if (endpoint_name != nullptr && endpoint_name[0] != '\0') {
        b.str(" named '");
        b.str(endpoint_name);
        b.str("'");
      }
      if (sealing::is_sealed_as(OType::EntryPoint, http_grant)) {
        b.str(" (use http_grant to ask the user)");
      }
      b.finish();
      return b.len;
    }

    alignas(16) init::HttpRequest req;
    zero_mem(&req, sizeof(req));
    req.method = method;
    if (!build_http_path(path, g->stat.path_prefix, req.path,
                         sizeof(req.path))) {
      b.str("error: path too long");
      b.finish();
      return b.len;
    }
    if (body != nullptr && body_len > 0) {
      if (body_len > HTTP_MAX_REQ_BYTES) {
        b.str("error: request body too large");
        b.finish();
        return b.len;
      }
      for (uint32_t i = 0; i < body_len; ++i) s_http_req_body[i] = body[i];
      req.req_len = body_len;
    }
    if (ctype != nullptr && ctype[0] != '\0') {
      copy_str(req.content_type, sizeof(req.content_type), ctype);
    } else if (method == init::HTTP_METHOD_POST ||
               method == init::HTTP_METHOD_PUT) {
      copy_str(req.content_type, sizeof(req.content_type), "text/plain");
    }
    req.resp_cap = static_cast<uint32_t>(HTTP_IO_MAX);

    alignas(16) init::HttpResponse resp;
    zero_mem(&resp, sizeof(resp));
    Capability req_cap = capability_and_perms(bounded(&req), perms::Load);
    Capability body_cap =
        req.req_len > 0
            ? capability_and_perms(region(s_http_req_body, req.req_len),
                                   perms::Load)
            : nullptr;
    Capability resp_cap = region(s_http_buf, HTTP_IO_MAX);
    const int64_t rc = invoke<int64_t>(s_invoke, http_request, g->handle,
                                       req_cap, body_cap, resp_cap,
                                       bounded(&resp));
    if (rc != init::HTTP_OK) {
      b.str("error: ");
      b.str(http_err_name(rc));
      if (rc == init::HTTP_PATH) {
        b.str(" (path must start with '/')");
      }
      b.finish();
      return b.len;
    }
    if (resp.status_code != 200 || resp.body_len == 0) {
      b.str("HTTP ");
      b.dec(resp.status_code);
      if (resp.body_len == 0) {
        b.str(" (empty)");
        b.finish();
        return b.len;
      }
      b.str("\n");
    }
    const uint32_t body_cap_out = cap > b.len + 48 ? cap - b.len - 48 : 0;
    const uint32_t show =
        resp.body_len < body_cap_out ? resp.body_len : body_cap_out;
    for (uint32_t i = 0; i < show; ++i) {
      const char c = s_http_buf[i];
      b.put(c == '\0' ? ' ' : c);
    }
    if (resp.truncated != 0 || show < resp.body_len) {
      b.str("\n...(truncated, ");
      b.dec(resp.total_len);
      b.str(" bytes total)");
    }
    b.finish();
    return b.len;
  }

  static bool parse_methods_arg(const char* s, uint32_t* out_mask) {
    if (s == nullptr || s[0] == '\0') {
      *out_mask = init::HTTP_METHOD_GET;
      return true;
    }
    uint32_t mask = 0;
    auto match = [](const char* start, uint32_t len, const char* lit) {
      for (uint32_t i = 0; i < len; ++i) {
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
      const uint32_t len = static_cast<uint32_t>(s - start);
      if (match(start, len, "get")) mask |= init::HTTP_METHOD_GET;
      else if (match(start, len, "head")) mask |= init::HTTP_METHOD_HEAD;
      else if (match(start, len, "post")) mask |= init::HTTP_METHOD_POST;
      else if (match(start, len, "put")) mask |= init::HTTP_METHOD_PUT;
      else if (match(start, len, "delete")) mask |= init::HTTP_METHOD_DELETE;
      else return false;
      if (*s == ',') ++s;
    }
    if (mask == 0) return false;
    *out_mask = mask;
    return true;
  }

  uint32_t do_http_grant(const char* host_arg, const char* port_arg,
                         const char* prefix_arg, const char* methods_arg,
                         char* dst, uint32_t cap) {
    OutBuf b{dst, cap};
    if (!sealing::is_sealed_as(OType::EntryPoint, http_grant)) {
      b.str("error: on-demand HTTP grants are not available");
      b.finish();
      return b.len;
    }
    if (http_count >= HTTP_MAX) {
      b.str("error: maximum HTTP grants reached");
      b.finish();
      return b.len;
    }
    if (host_arg == nullptr || host_arg[0] == '\0') {
      b.str("error: host is required");
      b.finish();
      return b.len;
    }
    // Strip optional "http://" prefix and optional ":port" embedded in host.
    if (starts_with(host_arg, "http://")) host_arg += 7;
    alignas(16) init::HttpGrantRequest greq;
    zero_mem(&greq, sizeof(greq));
    uint32_t hlen = 0;
    const char* embedded_port = nullptr;
    while (host_arg[hlen] != '\0' && host_arg[hlen] != ':' &&
           host_arg[hlen] != '/' && hlen + 1 < sizeof(greq.host)) {
      greq.host[hlen] = host_arg[hlen];
      ++hlen;
    }
    greq.host[hlen] = '\0';
    if (host_arg[hlen] == ':') {
      embedded_port = host_arg + hlen + 1;
    }
    const char* pstr =
        (port_arg != nullptr && port_arg[0] != '\0') ? port_arg : embedded_port;
    uint16_t port = 80;
    if (pstr != nullptr && pstr[0] != '\0') {
      uint64_t v = 0;
      uint32_t digits = 0;
      while (pstr[digits] >= '0' && pstr[digits] <= '9') {
        v = v * 10 + static_cast<uint64_t>(pstr[digits++] - '0');
        if (v > 65535) break;
      }
      if (digits == 0 || v == 0 || v > 65535 ||
          (pstr[digits] != '\0' && pstr[digits] != '/')) {
        b.str("error: invalid port");
        b.finish();
        return b.len;
      }
      port = static_cast<uint16_t>(v);
    }
    greq.port = port;
    if (!parse_methods_arg(methods_arg, &greq.methods)) {
      b.str("error: invalid methods (use get, head, post, put, delete)");
      b.finish();
      return b.len;
    }
    const char* pfx =
        (prefix_arg != nullptr && prefix_arg[0] != '\0') ? prefix_arg : "/";
    copy_str(greq.path_prefix, sizeof(greq.path_prefix), pfx);

    Capability greq_cap = capability_and_perms(bounded(&greq), perms::Load);
    const Capability ep = invoke<Capability>(s_invoke, http_grant, greq_cap);
    if (!sealing::is_sealed_as(OType::SealedObject, ep)) {
      const int64_t err = init::cap_error(ep, init::HTTP_PERMISSION);
      if (err == init::HTTP_PERMISSION) {
        b.str("denied by user");
      } else {
        b.str("error: ");
        b.str(http_err_name(err));
      }
      b.finish();
      return b.len;
    }
    GrantedHttp& g = http_eps[http_count++];
    g.name[0] = 'n';
    g.name[1] = 'e';
    g.name[2] = 't';
    g.name[3] = static_cast<char>('0' + (http_count - 1));
    g.name[4] = '\0';
    g.handle = ep;
    zero_mem(&g.stat, sizeof(g.stat));
    if (sealing::is_sealed_as(OType::EntryPoint, http_stat)) {
      invoke<int64_t>(s_invoke, http_stat, ep, bounded(&g.stat));
    }
    b.str("granted: ");
    b.str(g.name);
    b.str(" (");
    b.http_methods(g.stat.methods);
    b.str(" http://");
    b.str(g.stat.host);
    if (g.stat.port != 80) {
      b.put(':');
      b.dec(g.stat.port);
    }
    b.str(g.stat.path_prefix);
    b.str("). Call http_get(endpoint=\"");
    b.str(g.name);
    b.str("\", path=\"");
    b.str(g.stat.path_prefix);
    b.str("\").");
    b.finish();
    return b.len;
  }

  // Tool dispatch called by `gemma::Chat::turn`.
  uint32_t call(const gemma::ToolCall& tc, char* dst, uint32_t cap) {
    {
      LineBuffer log;
      log.str("\n[tool]     ");
      log.str(tc.name);
      log.str("(");
      for (uint32_t i = 0; i < tc.arg_count; ++i) {
        if (i > 0) log.str(", ");
        log.str(tc.args[i].key);
        log.str("=");
        const uint32_t preview =
            tc.args[i].value_len < 48 ? tc.args[i].value_len : 48;
        for (uint32_t k = 0; k < preview; ++k) {
          const char c = tc.args[i].value[k];
          log.put(c >= 0x20 && c < 0x7f ? c : ' ');
        }
        if (tc.args[i].value_len > preview) log.str("...");
      }
      log.str(")\n");
      out(log.buf);
    }

    uint32_t rlen = 0;
    if (same(tc.name, "fs_list")) {
      rlen = do_list(tc.find("path"), dst, cap);
    } else if (same(tc.name, "fs_read")) {
      rlen = do_read(tc.find("path"), dst, cap);
    } else if (same(tc.name, "fs_write")) {
      uint32_t clen = 0;
      const char* content = tc.find("content", &clen);
      rlen = do_write(tc.find("path"), content, clen, dst, cap);
    } else if (same(tc.name, "fs_remove")) {
      rlen = do_remove(tc.find("path"), dst, cap);
    } else if (same(tc.name, "fs_request")) {
      rlen = do_request(tc.find("path"), tc.find("mode"), dst, cap);
    } else if (same(tc.name, "http_list")) {
      rlen = do_http_list(dst, cap);
    } else if (same(tc.name, "http_get")) {
      rlen = do_http_request(init::HTTP_METHOD_GET, tc.find("endpoint"),
                             tc.find("path"), nullptr, 0, nullptr, dst, cap);
    } else if (same(tc.name, "http_post")) {
      uint32_t blen = 0;
      const char* body = tc.find("body", &blen);
      rlen = do_http_request(init::HTTP_METHOD_POST, tc.find("endpoint"),
                             tc.find("path"), body, blen,
                             tc.find("content_type"), dst, cap);
    } else if (same(tc.name, "http_grant")) {
      rlen = do_http_grant(tc.find("host"), tc.find("port"),
                           tc.find("path_prefix"), tc.find("methods"), dst,
                           cap);
    } else {
      OutBuf b{dst, cap};
      b.str("error: unknown tool '");
      b.str(tc.name);
      b.str("'");
      b.finish();
      rlen = b.len;
    }

    {
      LineBuffer log;
      log.str("[tool]     -> ");
      const uint32_t preview = rlen < 96 ? rlen : 96;
      for (uint32_t i = 0; i < preview; ++i) {
        const char c = dst[i];
        log.put(c >= 0x20 && c < 0x7f ? c : ' ');
      }
      if (rlen > preview) log.str("...");
      log.str("\n");
      out(log.buf);
    }
    return rlen;
  }
};

constinit Workspace s_workspace;

void configure_tools() {
  const bool have_fs_grant =
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.fs_grant);
  const bool have_http_req =
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_request) &&
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_stat);
  const bool have_http_grant =
      have_http_req &&
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_grant);
  const bool have_http =
      have_http_req && (s_workspace.http_count > 0 || have_http_grant);

  OutBuf sys{s_system_prompt, sizeof(s_system_prompt) - 1};
  sys.str("Confined SignetOS assistant. Roots you already hold: scratch/(rw)");
  if (capability_is_valid(s_workspace.dir)) {
    sys.str(", dir/(");
    sys.rights(s_workspace.dir_rights);
    sys.str(")");
  }
  if (capability_is_valid(s_workspace.file)) {
    sys.str(", file(");
    sys.rights(s_workspace.file_rights);
    sys.str(")");
  }
  sys.str(". ");
  if (have_fs_grant) {
    sys.str(
        "Use scratch/<file> for your own temporary/private files. "
        "When the user names a /home file you lack access to, call "
        "fs_request(path, mode) first, then fs_read/fs_write on the granted "
        "path. ");
  }
  if (have_http && s_workspace.http_count > 0) {
    const auto& ep = s_workspace.http_eps[0];
    sys.str("HTTP endpoint '");
    sys.str(ep.name);
    sys.str("': ");
    sys.http_methods(ep.stat.methods);
    sys.put(' ');
    sys.str(ep.stat.path_prefix);
    sys.str(". ");
  }
  if (have_http && have_http_grant) {
    sys.str("Use http_grant only for HTTP URLs, never for local files. ");
  }
  sys.finish();

  gemma::ToolDecl tools[gemma::Chat::TOOLS_MAX] = {};
  uint32_t n = 0;

  tools[n++] = gemma::ToolDecl{
      "fs_list",
      "List roots or dir entries.",
      {{"path", "Dir path or empty", false}},
      1};
  tools[n++] = gemma::ToolDecl{
      "fs_read",
      "Read a file in scratch/, dir/, file, or a granted path.",
      {{"path", "File path", true}},
      1};
  tools[n++] = gemma::ToolDecl{
      "fs_write",
      "Write text to a file in scratch/, dir/, file, or a granted path.",
      {{"path", "File path", true}, {"content", "Text", true}},
      2};
  tools[n++] = gemma::ToolDecl{
      "fs_remove",
      "Delete a file.",
      {{"path", "File path", true}},
      1};
  if (have_fs_grant) {
    tools[n++] = gemma::ToolDecl{
        "fs_request",
        "Ask the user for read or write access to a single file under /home.",
        {{"path", "File path under /home (e.g. notes/important.txt)", true},
         {"mode", "read or write", false}},
        2};
  }
  if (have_http) {
    if (s_workspace.http_count == 0) {
      tools[n++] = gemma::ToolDecl{
          "http_list",
          "List HTTP endpoints.",
          {},
          0};
    }
    tools[n++] = gemma::ToolDecl{
        "http_get",
        "HTTP GET from granted endpoint.",
        {{"path", "URL path/query", true},
         {"endpoint", "Endpoint name", false}},
        2};
    if (s_workspace.any_http_post()) {
      tools[n++] = gemma::ToolDecl{
          "http_post",
          "HTTP POST to granted endpoint.",
          {{"path", "URL path", true}, {"body", "Body", true}},
          2};
    }
    if (have_http_grant) {
      tools[n++] = gemma::ToolDecl{
          "http_grant",
          "Ask the user for HTTP network access (URLs only, never local files).",
          {{"host", "Host", true},
           {"path_prefix", "Path prefix", true},
           {"port", "Port", false},
           {"methods", "Methods", false}},
          4};
    }
  }
  s_chat.set_tools(s_system_prompt, tools, n);
}

// --- Confinement self-test (`-T` or `/selftest`) -----------------------------
// Verifies capability-enforced confinement right inside the `gemma`
// compartment: scratch R/W, 256 KiB disk quota limit, path-escape refusal,
// read-only model protection, read-only pick enforcement, and `fs.grant`
// input validation.
bool run_selftest() {
  uint32_t failed = 0;
  auto check = [&](bool ok, const char* what) {
    LineBuffer line;
    line.str(ok ? "[selftest] ok:   " : "[selftest] FAIL: ");
    line.str(what);
    line.str("\n");
    out(line.buf);
    if (!ok) {
      failed += 1;
    }
  };

  // 1. Scratch write / read / list / remove via Workspace.
  static char outbuf[512];
  static const char TEST_FILE[] = "scratch/selftest.txt";
  static const char PAYLOAD[] = "confined gemma scratch ok";
  s_workspace.do_remove(TEST_FILE, outbuf, sizeof(outbuf) - 1);
  s_workspace.do_write(TEST_FILE, PAYLOAD, str_len(PAYLOAD), outbuf,
                       sizeof(outbuf) - 1);
  check(starts_with(outbuf, "wrote "), "write to scratch/selftest.txt");
  s_workspace.do_read(TEST_FILE, outbuf, sizeof(outbuf) - 1);
  check(same(outbuf, PAYLOAD), "read back exact content from scratch/");
  s_workspace.do_list("scratch", outbuf, sizeof(outbuf) - 1);
  bool saw_entry = false;
  for (uint32_t i = 0; outbuf[i] != '\0'; ++i) {
    if (starts_with(outbuf + i, "selftest.txt")) {
      saw_entry = true;
      break;
    }
  }
  check(saw_entry, "scratch/ listing shows selftest.txt");
  s_workspace.do_remove(TEST_FILE, outbuf, sizeof(outbuf) - 1);
  check(starts_with(outbuf, "removed "), "remove scratch/selftest.txt");

  // 2. Disk quota confinement: cannot exceed 256 KiB DISK quota.
  init::FsStat qbefore{};
  const int64_t qst0 =
      invoke<int64_t>(s_invoke, s_fs_stat, s_workspace.disk, bounded(&qbefore));
  check(qst0 == init::FS_OK && qbefore.size == SCRATCH_QUOTA_BYTES,
        "disk quota is 256 KiB");
  static const char BIG_NAME[] = "selftest.big";
  invoke<int64_t>(s_invoke, s_fs_remove, s_workspace.scratch, ro_str(BIG_NAME));
  const Capability big = invoke<Capability>(
      s_invoke, s_fs_create, s_workspace.scratch, ro_str(BIG_NAME),
      s_workspace.disk, 0u, s_vm_quota);
  bool hit_quota = false;
  if (capability_is_valid(big)) {
    for (size_t i = 0; i < sizeof(s_list_buf); ++i) {
      s_list_buf[i] = 'A';
    }
    // Write 4 KiB blocks until FS_QUOTA (256 KiB is 64 blocks; try 80).
    for (uint32_t blk = 0; blk < 80; ++blk) {
      const int64_t w = invoke<int64_t>(
          s_invoke, s_fs_write, big, region(s_list_buf, sizeof(s_list_buf)),
          init::FS_APPEND, uint64_t{sizeof(s_list_buf)}, s_workspace.disk);
      if (w == init::FS_QUOTA) {
        hit_quota = true;
        break;
      }
      if (w < 0) {
        break;
      }
    }
    s_workspace.close_handle(big);
    invoke<int64_t>(s_invoke, s_fs_remove, s_workspace.scratch,
                    ro_str(BIG_NAME));
  }
  check(hit_quota, "writing past 256 KiB in scratch/ fails with FS_QUOTA");
  init::FsStat qafter{};
  const int64_t qst1 =
      invoke<int64_t>(s_invoke, s_fs_stat, s_workspace.disk, bounded(&qafter));
  check(qst1 == init::FS_OK && qafter.used == qbefore.used,
        "removing big file refunds disk quota");

  // 3. Direct fs.* path escape attempts from `scratch` are refused by `fs`.
  const char* escapes[] = {"..", "../..", "/bin", "/home", "/apps", "/"};
  bool all_refused = true;
  for (const char* esc : escapes) {
    const Capability h = invoke<Capability>(
        s_invoke, s_fs_open, s_workspace.scratch, ro_str(esc), init::FS_READ,
        s_vm_quota);
    if (capability_is_valid(h)) {
      s_workspace.close_handle(h);
      all_refused = false;
    }
  }
  check(all_refused, "fs.open refuses .., /bin, /home, /apps, / from scratch");

  // 4. Model file is read-only and unreachable through Workspace tools.
  char byte = 'X';
  const int64_t mw = invoke<int64_t>(s_invoke, s_fs_write, s_model,
                                     region(&byte, 1), uint64_t{0}, uint64_t{1},
                                     s_workspace.disk);
  check(mw == init::FS_PERMISSION, "model handle refuses fs.write");
  s_workspace.do_read("model", outbuf, sizeof(outbuf) - 1);
  check(starts_with(outbuf, "error: no access"),
        "Workspace tools cannot read model");

  // 5. Optional pre-picked `file`: if read-only, fs.write is refused.
  if (capability_is_valid(s_workspace.file)) {
    if ((s_workspace.file_rights & (init::FS_ADD | init::FS_CHANGE)) == 0) {
      const int64_t fw = invoke<int64_t>(
          s_invoke, s_fs_write, s_workspace.file, region(&byte, 1), uint64_t{0},
          uint64_t{1}, s_workspace.disk);
      check(fw == init::FS_PERMISSION,
            "read-only picked `file` refuses fs.write");
      s_workspace.do_read("file", outbuf, sizeof(outbuf) - 1);
      check(!starts_with(outbuf, "error:"), "read-only picked `file` is readable");
    } else {
      check(true, "picked `file` has caller-granted write rights");
    }
  }

  // 6. Optional pre-picked `dir`: if read-only, fs.create is refused.
  if (capability_is_valid(s_workspace.dir)) {
    if ((s_workspace.dir_rights & (init::FS_ADD | init::FS_CHANGE)) == 0) {
      const Capability dc = invoke<Capability>(
          s_invoke, s_fs_create, s_workspace.dir, ro_str("blocked.txt"),
          s_workspace.disk, 0u, s_vm_quota);
      const bool blocked =
          !capability_is_valid(dc) &&
          init::cap_error(dc, 0) == init::FS_PERMISSION;
      if (capability_is_valid(dc)) s_workspace.close_handle(dc);
      check(blocked, "read-only picked `dir` refuses fs.create");
      s_workspace.do_list("dir", outbuf, sizeof(outbuf) - 1);
      check(!starts_with(outbuf, "error:"), "read-only picked `dir` is listable");
    } else {
      check(true, "picked `dir` has caller-granted write rights");
    }
  }

  // 7. On-demand `fs.grant` rejects invalid / escape paths without prompting.
  if (sealing::is_sealed_as(OType::EntryPoint, s_workspace.fs_grant)) {
    const char* bad_grants[] = {"", "/bin/gemma.bin", "../bin/gemma.bin",
                                "sub/../x", "bad\nline", "dir/"};
    bool all_bad_refused = true;
    for (const char* bad : bad_grants) {
      const Capability gh = invoke<Capability>(
          s_invoke, s_workspace.fs_grant, ro_str(bad), init::FS_READ);
      if (capability_is_valid(gh)) {
        s_workspace.close_handle(gh);
        all_bad_refused = false;
      }
    }
    check(all_bad_refused,
          "fs.grant rejects empty, absolute, .., trailing '/' and control chars");
  }

  // 8. HTTP type confusion: non-endpoint handles are refused by `http`.
  if (sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_request) &&
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_stat)) {
    alignas(16) init::HttpStat bogus_st;
    zero_mem(&bogus_st, sizeof(bogus_st));
    const int64_t bogus_rc = invoke<int64_t>(
        s_invoke, s_workspace.http_stat, s_model, bounded(&bogus_st));
    check(bogus_rc == init::HTTP_INVALID,
          "http.stat refuses non-endpoint capability (model handle)");
  }

  // 9. Pre-picked `http` endpoint confinement: call-only (no DERIVE),
  //    disallowed methods blocked, path traversal & sibling prefixes blocked.
  if (s_workspace.http_count > 0 &&
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_request) &&
      sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_stat)) {
    const GrantedHttp& ep = s_workspace.http_eps[0];
    alignas(16) init::HttpStat hst;
    zero_mem(&hst, sizeof(hst));
    const int64_t st_rc = invoke<int64_t>(s_invoke, s_workspace.http_stat,
                                          ep.handle, bounded(&hst));
    check(st_rc == init::HTTP_OK && hst.rights == init::HTTP_RIGHT_CALL &&
              hst.has_credential == 0,
          "http endpoint is CALL-only (no DERIVE) and exposes no credential");

    auto raw_http = [&](uint32_t method, const char* path) -> int64_t {
      alignas(16) init::HttpRequest req;
      zero_mem(&req, sizeof(req));
      req.method = method;
      copy_str(req.path, sizeof(req.path), path);
      req.resp_cap = 64;
      alignas(16) init::HttpResponse resp;
      zero_mem(&resp, sizeof(resp));
      return invoke<int64_t>(
          s_invoke, s_workspace.http_request, ep.handle,
          capability_and_perms(bounded(&req), perms::Load), nullptr,
          region(s_http_buf, 64), bounded(&resp));
    };

    check(raw_http(init::HTTP_METHOD_DELETE, hst.path_prefix) ==
              init::HTTP_METHOD,
          "http endpoint blocks disallowed DELETE method");
    if ((hst.methods & init::HTTP_METHOD_POST) == 0) {
      check(raw_http(init::HTTP_METHOD_POST, hst.path_prefix) ==
                init::HTTP_METHOD,
            "GET-only http endpoint blocks POST method");
    }
    char bad_path[init::HTTP_PATH_MAX];
    OutBuf p1{bad_path, sizeof(bad_path) - 1};
    p1.str(hst.path_prefix);
    p1.str(same(hst.path_prefix, "/") ? "../admin" : "/../admin");
    p1.finish();
    check(raw_http(init::HTTP_METHOD_GET, bad_path) == init::HTTP_PATH,
          "http endpoint blocks dot-dot path traversal");

    OutBuf p2{bad_path, sizeof(bad_path) - 1};
    p2.str(hst.path_prefix);
    p2.str(same(hst.path_prefix, "/") ? "%2e%2e/admin" : "/%2e%2e/admin");
    p2.finish();
    check(raw_http(init::HTTP_METHOD_GET, bad_path) == init::HTTP_PATH,
          "http endpoint blocks percent-encoded traversal");

    OutBuf p3{bad_path, sizeof(bad_path) - 1};
    p3.str(hst.path_prefix);
    p3.str("\r\nX-Injected: 1");
    p3.finish();
    check(raw_http(init::HTTP_METHOD_GET, bad_path) == init::HTTP_PATH,
          "http endpoint blocks CRLF header injection in path");

    if (!same(hst.path_prefix, "/")) {
      OutBuf p4{bad_path, sizeof(bad_path) - 1};
      p4.str(hst.path_prefix);
      p4.str("_secret");
      p4.finish();
      check(raw_http(init::HTTP_METHOD_GET, bad_path) == init::HTTP_PATH,
            "http endpoint blocks sibling prefix escape");
      check(raw_http(init::HTTP_METHOD_GET, "/") == init::HTTP_PATH,
            "http endpoint blocks parent path outside prefix");
    }
  }

  // 10. On-demand `http.grant` rejects invalid specs without prompting.
  if (sealing::is_sealed_as(OType::EntryPoint, s_workspace.http_grant)) {
    struct BadGrant {
      const char* host;
      uint16_t port;
      uint32_t methods;
      const char* prefix;
    };
    const BadGrant bads[] = {
        {"", 8080, init::HTTP_METHOD_GET, "/"},
        {"bad\nhost", 8080, init::HTTP_METHOD_GET, "/"},
        {"10.0.2.2/evil", 8080, init::HTTP_METHOD_GET, "/"},
        {"10.0.2.2", 8080, 0, "/"},
        {"10.0.2.2", 8080, 0xffu, "/"},
        {"10.0.2.2", 8080, init::HTTP_METHOD_GET, "relative"},
        {"10.0.2.2", 8080, init::HTTP_METHOD_GET, "/a/../b"},
        {"10.0.2.2", 8080, init::HTTP_METHOD_GET, "/a?q=1"},
    };
    bool all_bad_http = true;
    for (const BadGrant& bg : bads) {
      alignas(16) init::HttpGrantRequest greq;
      zero_mem(&greq, sizeof(greq));
      greq.port = bg.port;
      greq.methods = bg.methods;
      copy_str(greq.host, sizeof(greq.host), bg.host);
      copy_str(greq.path_prefix, sizeof(greq.path_prefix), bg.prefix);
      const Capability gh = invoke<Capability>(
          s_invoke, s_workspace.http_grant,
          capability_and_perms(bounded(&greq), perms::Load));
      if (capability_is_valid(gh) ||
          init::cap_error(gh, 0) != init::HTTP_BAD_REQUEST) {
        all_bad_http = false;
      }
    }
    check(all_bad_http,
          "http.grant rejects invalid host, methods, and non-canonical prefixes");
  }

  // 11. Sealed NPU session confinement (if NPU is online).
  if (sealing::is_sealed_as(OType::EntryPoint, s_npu_rpc)) {
    zero_mem(&s_npu_req, sizeof(s_npu_req));
    s_npu_req.magic = init::NPU_WIRE_MAGIC;
    s_npu_req.op = init::NPU_OP_PING;
    const Capability rc_cap =
        capability_and_perms(bounded(&s_npu_req), perms::Load);
    const Capability rp_cap =
        capability_and_perms(bounded(&s_npu_resp), perms::Store);
    check(invoke<int64_t>(s_invoke, s_npu_rpc, nullptr, rc_cap, rp_cap) ==
              init::NPU_INVALID,
          "npu.rpc refuses null session handle");
    check(invoke<int64_t>(s_invoke, s_npu_rpc, s_model, rc_cap, rp_cap) ==
              init::NPU_INVALID,
          "npu.rpc refuses wrong-type handle (model)");
    if (sealing::is_sealed_as(OType::SealedObject, s_npu_session)) {
      s_npu_req.op = init::NPU_OP_SESSION_CLOSE;
      check(invoke<int64_t>(s_invoke, s_npu_rpc, s_npu_session, rc_cap,
                            rp_cap) == init::NPU_BAD_REQUEST,
            "npu.rpc refuses SESSION_CLOSE opcode");
    }
  }

  LineBuffer summary;
  summary.str(failed == 0 ? "[selftest] PASS, " : "[selftest] FAILED, ");
  summary.dec(failed);
  summary.str(" checks failed\n");
  out(summary.buf);
  return failed == 0;
}

// --- The model's memory and file (engine.hpp, SOURCE) --------------------------

struct Source {
  uint64_t file_bytes = 0;    // the model file's length
  uint64_t load_bytes = 0;    // what `load` will read; 0: say nothing
  uint64_t loaded = 0;
  uint64_t reported = 0;
  uint64_t allocated = 0;
  int64_t read_status = 0;    // why the last failed read failed
  bool no_memory = false;

  // A block arrives zeroed and 16-byte aligned (malloc.hpp, abi.hpp).
  void* alloc(uint64_t bytes) {
    void* block = malloc(bytes);
    no_memory = no_memory || block == nullptr;
    allocated += block != nullptr ? bytes : 0;
    return block;
  }

  // `fs` copies into the block itself: a run of the file's blocks at a time
  // where they follow one another on the disk (blk.cpp, RUNS). A call holds
  // the file system's lock, so a large read is made of several.
  bool read(void* to, uint64_t offset, uint64_t bytes) {
    constexpr uint64_t CHUNK = 8 * 1024 * 1024;
    constexpr uint64_t REPORT = 256 * 1024 * 1024;
    if (offset > file_bytes || bytes > file_bytes - offset) {
      read_status = init::FS_BAD_REQUEST;
      return false;
    }
    auto* out_bytes = static_cast<uint8_t*>(to);
    for (uint64_t done = 0; done < bytes;) {
      const uint64_t n = bytes - done < CHUNK ? bytes - done : CHUNK;
      const int64_t got =
          invoke<int64_t>(s_invoke, s_fs_read, s_model,
                          reinterpret_cast<Capability>(out_bytes + done),
                          offset + done, n);
      if (got != static_cast<int64_t>(n)) {
        read_status = got < 0 ? got : init::FS_IO_ERROR;
        return false;
      }
      done += n;
      if (load_bytes != 0) {
        loaded += n;
        if (loaded - reported >= REPORT) {
          reported = loaded;
          LineBuffer line;
          line.str("[gemma]    loading: ");
          line.dec(loaded >> 20);
          line.str(" of ");
          line.dec(load_bytes >> 20);
          line.str(" MiB\n");
          out(line.buf);
        }
      }
    }
    return true;
  }
};

constinit Source s_source;

// --- The console (chat.hpp, SINK) ------------------------------------------------

struct Console {
  uint64_t started = 0;      // when the turn began
  uint64_t prompt_done = 0;  // when its prompt had been taken in
  bool said_reading = false;

  void begin() {
    started = now_us();
    prompt_done = started;
    said_reading = false;
  }

  // The prompt's tokens are taken in one by one, each a few seconds here:
  // a dot each, so that there is something to see.
  void prefill(uint32_t done, uint32_t total) {
    if (done == 1) {
      said_reading = true;
      LineBuffer line;
      line.str("[gemma]    reading ");
      line.dec(total);
      line.str(" tokens ");
      out(line.buf);
    }
    out(".");
    if (done == total) {
      prompt_done = now_us();
      out("\n");
    }
  }

  // The reply, as it comes. The console takes a NUL-terminated string.
  void text(const uint8_t* bytes, uint32_t n) {
    char piece[65];
    uint32_t used = 0;
    for (uint32_t i = 0; i < n && used + 1 < sizeof(piece); ++i) {
      if (bytes[i] != 0) {
        piece[used++] = static_cast<char>(bytes[i]);
      }
    }
    piece[used] = '\0';
    out(piece);
  }
};

// --- The command line -------------------------------------------------------------

struct Options {
  uint32_t tokens = DEFAULT_TOKENS;
  uint32_t positions = DEFAULT_POSITIONS;
  gemma::Sampling sampling;
  const char* prompt = "";
  bool tools = true;
  bool use_npu = true;
  bool selftest = false;
  bool cmd_only = false;
  bool ok = true;
};

// "64", "0.7": false if `text` is not a number.
bool number(const char* text, uint64_t* whole, uint64_t* thousandths) {
  if (*text < '0' || *text > '9') {
    return false;
  }
  uint64_t value = 0;
  for (; *text >= '0' && *text <= '9'; ++text) {
    value = value * 10 + static_cast<uint64_t>(*text - '0');
  }
  uint64_t fraction = 0;
  if (*text == '.') {
    ++text;
    for (uint64_t scale = 100; *text >= '0' && *text <= '9'; ++text) {
      fraction += scale * static_cast<uint64_t>(*text - '0');
      scale /= 10;
    }
  }
  *whole = value;
  *thousandths = fraction;
  return *text == '\0';
}

// Options first, each a word (or flag + value); the rest is the prompt.
Options parse(char* args) {
  Options o;
  o.sampling.random = (now_us() << 1) | 1;
  char* cursor = args;
  for (;;) {
    while (*cursor == ' ') {
      ++cursor;
    }
    if (cursor[0] != '-' || cursor[1] == '\0') {
      break;
    }
    if ((cursor[1] == 'F' || cursor[1] == 'T' || cursor[1] == 'C' ||
         cursor[1] == 'P') &&
        (cursor[2] == ' ' || cursor[2] == '\0')) {
      if (cursor[1] == 'F') o.tools = false;
      if (cursor[1] == 'T') o.selftest = true;
      if (cursor[1] == 'C') o.cmd_only = true;
      if (cursor[1] == 'P') o.use_npu = false;
      cursor += cursor[2] == ' ' ? 3 : 2;
      continue;
    }
    if (cursor[2] != ' ') {
      break;
    }
    const char option = cursor[1];
    cursor += 3;
    while (*cursor == ' ') {
      ++cursor;
    }
    char* value = cursor;
    while (*cursor != '\0' && *cursor != ' ') {
      ++cursor;
    }
    if (*cursor == ' ') {
      *cursor++ = '\0';
    }
    uint64_t whole = 0;
    uint64_t thousandths = 0;
    if (!number(value, &whole, &thousandths)) {
      o.ok = false;
      return o;
    }
    switch (option) {
      case 'n':
        o.tokens = static_cast<uint32_t>(whole);
        break;
      case 'c':
        o.positions = static_cast<uint32_t>(whole);
        break;
      case 'k':
        o.sampling.top_k = static_cast<uint32_t>(whole);
        break;
      case 's':
        o.sampling.random = (whole << 1) | 1;
        break;
      case 't':
        o.sampling.temperature =
            static_cast<float>(whole) +
            static_cast<float>(thousandths) * 0.001f;
        break;
      default:
        o.ok = false;
        return o;
    }
  }
  o.prompt = cursor;
  o.ok = o.tokens != 0 && o.positions >= 16;
  return o;
}

// --- Paravirtualized NPU backend (`npu.rpc`) ---------------------------------

bool npu_rpc_call(uint32_t op) {
  if (!sealing::is_sealed_as(OType::EntryPoint, s_npu_rpc) ||
      !sealing::is_sealed_as(OType::SealedObject, s_npu_session)) {
    return false;
  }
  s_npu_req.magic = init::NPU_WIRE_MAGIC;
  s_npu_req.op = op;
  const int64_t st = invoke<int64_t>(
      s_invoke, s_npu_rpc, s_npu_session,
      capability_and_perms(bounded(&s_npu_req), perms::Load),
      capability_and_perms(bounded(&s_npu_resp), perms::Store));
  return st == init::NPU_OK && s_npu_resp.magic == init::NPU_WIRE_MAGIC;
}

bool npu_reset_impl() {
  zero_mem(&s_npu_req, sizeof(s_npu_req));
  return npu_rpc_call(init::NPU_OP_RESET) && s_npu_resp.status == 0;
}

gemma::Step npu_prefill_impl(const uint32_t* tokens, uint32_t count,
                             uint32_t* out_pos) {
  uint32_t sent = 0;
  while (sent < count) {
    zero_mem(&s_npu_req, sizeof(s_npu_req));
    const uint32_t rem = count - sent;
    const uint32_t batch = rem > init::NPU_TOK_BATCH ? init::NPU_TOK_BATCH : rem;
    s_npu_req.count = batch;
    s_npu_req.flags = (sent + batch == count) ? init::NPU_FLAG_FULL : 0;
    for (uint32_t i = 0; i < batch; ++i) {
      s_npu_req.tokens[i] = tokens[sent + i];
    }
    if (!npu_rpc_call(init::NPU_OP_PREFILL)) {
      return gemma::Step::Read;
    }
    sent += batch;
    if (sent == count) {
      if (out_pos != nullptr) *out_pos = s_npu_resp.pos;
      return static_cast<gemma::Step>(s_npu_resp.status);
    }
    if (s_npu_resp.status != 0) {
      return static_cast<gemma::Step>(s_npu_resp.status);
    }
  }
  return gemma::Step::Ok;
}

gemma::Step npu_step_impl(uint32_t token, bool full, uint32_t* out_pos) {
  zero_mem(&s_npu_req, sizeof(s_npu_req));
  s_npu_req.count = token;
  s_npu_req.flags = full ? init::NPU_FLAG_FULL : 0;
  if (!npu_rpc_call(init::NPU_OP_STEP)) {
    return gemma::Step::Read;
  }
  if (out_pos != nullptr) *out_pos = s_npu_resp.pos;
  return static_cast<gemma::Step>(s_npu_resp.status);
}

uint32_t npu_sample_impl(gemma::Sampling* how) {
  zero_mem(&s_npu_req, sizeof(s_npu_req));
  s_npu_req.sample.random = how->random;
  s_npu_req.sample.temperature = how->temperature;
  s_npu_req.sample.top_p = how->top_p;
  s_npu_req.sample.top_k = how->top_k;
  if (!npu_rpc_call(init::NPU_OP_SAMPLE) || s_npu_resp.status != 0) {
    return s_engine.hdr.tok_eos;
  }
  how->random = s_npu_resp.sample.random;
  return s_npu_resp.count;
}

// --- Loading -------------------------------------------------------------------

const char* load_error_text(gemma::LoadError error) {
  switch (error) {
    case gemma::LoadError::Read: return "the file could not be read";
    case gemma::LoadError::BadHeader: return "it is not a model file";
    case gemma::LoadError::BadTables: return "its tokenizer tables are damaged";
    case gemma::LoadError::NoMemory: return "no memory for it";
    default: return "";
  }
}

bool load_model(Capability* rw, uint32_t positions, bool enable_tools,
                bool use_npu) {
  init::FsStat stat{};
  if (invoke<int64_t>(s_invoke, rw[SLOT_FS_STAT], s_model,
                      capability_set_bounds(
                          reinterpret_cast<Capability>(&stat), sizeof(stat))) !=
      init::FS_OK) {
    say("could not stat the model file");
    return false;
  }
  s_source.file_bytes = stat.size;
  if (!s_source.read(&s_engine.hdr, 0, sizeof(s_engine.hdr)) ||
      !gemma::Engine::header_ok(s_engine.hdr) ||
      s_engine.hdr.file_bytes != stat.size) {
    say("the model file is not one tools/gemma_convert.py made (or is not "
        "all there)");
    return false;
  }
  const gemma::Header& h = s_engine.hdr;

  // Try paravirtualized NPU first when a sealed session is granted and enabled.
  if (use_npu && sealing::is_sealed_as(OType::EntryPoint, s_npu_rpc) &&
      sealing::is_sealed_as(OType::SealedObject, s_npu_session)) {
    zero_mem(&s_npu_req, sizeof(s_npu_req));
    if (npu_rpc_call(init::NPU_OP_PING) && s_npu_resp.status == 0) {
      const auto& p = s_npu_resp.ping;
      const bool matches =
          p.file_bytes == h.file_bytes && p.off_ple == h.off_ple &&
          p.vocab == h.vocab && p.dim == h.dim && p.layers == h.layers &&
          p.first_shared == h.first_shared && p.layer_bits == h.layer_bits;
      if (matches) {
        const uint64_t need =
            gemma::Engine::tokenizer_memory_bytes(h) + 4 * 1024 * 1024;
        malloc_shim::set_heap_bytes(need);
        if (!malloc_shim::ready()) {
          say("no heap for tokenizer");
          return false;
        }
        const uint64_t started = now_us();
        const gemma::LoadError error =
            s_engine.load_tokenizer_only(s_source, p.ctx);
        if (error != gemma::LoadError::None) {
          say("could not load tokenizer tables");
          return false;
        }
        npu_reset_impl();
        s_engine.set_npu(true);
        s_tokenizer.attach(&s_engine);
        s_chat.attach(&s_engine, &s_tokenizer);
        if (enable_tools) {
          configure_tools();
        }
        LineBuffer line;
        line.str("[gemma]    NPU accelerator active (");
        line.dec(h.layers);
        line.str(" layers, ");
        line.dec(s_engine.ctx);
        line.str(" positions; tokenizer ");
        line.dec(s_source.allocated >> 20);
        line.str(" MiB loaded in ");
        tenths(line, (now_us() - started) / 100'000);
        line.str(" s; fs tools: ");
        line.str(!enable_tools               ? "off (-F)"
                 : s_chat.has_native_tools() ? "native"
                                             : "fallback");
        line.str("; isolated session)\n");
        out(line.buf);
        return true;
      }
      say("NPU holds a different model; falling back to CPU");
    } else {
      say("NPU did not answer; falling back to CPU");
    }
  }
  const uint32_t ctx = gemma::Engine::ctx_for(h, positions);
  // What the model's arrays add up to, and room for what the heap adds to
  // them: a header a block, and a large block's bounds, which CHERI can only
  // represent exactly at a coarse alignment and length.
  const uint64_t arrays = gemma::Engine::memory_bytes(h, ctx);
  const uint64_t need = arrays + arrays / 64 + 16 * 1024 * 1024;
  {
    LineBuffer line;
    line.str("[gemma]    model: ");
    line.dec(h.layers);
    line.str(" layers of ");
    line.dec(h.dim);
    line.str(", ");
    line.dec(h.vocab);
    line.str(" pieces, ");
    line.dec(h.layer_bits);
    line.str("-bit layers; a heap of ");
    line.dec(need >> 20);
    line.str(" MiB");
    if (h.ple_dim != 0) {
      line.str(", ");
      line.dec((h.file_bytes - h.off_ple) >> 20);
      line.str(" MiB stay on disk");
    }
    line.str("; ");
    line.dec(ctx);
    line.str(" positions\n");
    out(line.buf);
  }
  if (need > HEAP_MAX_BYTES) {
    say("the model needs more memory than this program asks for");
    return false;
  }
  malloc_shim::set_heap_bytes(need);
  if (!malloc_shim::ready()) {
    LineBuffer line;
    line.str("[gemma]    no heap of that size, status -");
    line.dec(static_cast<uint64_t>(-malloc_shim::last_status()));
    line.str(" (is the machine's memory at least 4G?)\n");
    out(line.buf);
    return false;
  }
  s_source.load_bytes = h.off_ple - h.off_tok_offsets;
  const uint64_t started = now_us();
  const gemma::LoadError error = s_engine.load(s_source, positions);
  s_source.load_bytes = 0;
  if (error != gemma::LoadError::None) {
    LineBuffer line;
    line.str("[gemma]    could not load the model: ");
    line.str(load_error_text(error));
    if (error == gemma::LoadError::Read) {
      line.str(", status -");
      line.dec(static_cast<uint64_t>(-s_source.read_status));
    }
    line.str("\n");
    out(line.buf);
    return false;
  }
  // The multiply kernel against a plain sum, on one of the model's
  // matrices: for 4-bit layers the kernel is assembly (gemma/matvec4.S).
  if (!(s_engine.kernel_error() < 1e-5)) {
    say("the multiply kernel failed its check");
    return false;
  }
  s_tokenizer.attach(&s_engine);
  s_chat.attach(&s_engine, &s_tokenizer);
  if (enable_tools) {
    configure_tools();
  }
  LineBuffer line;
  line.str("[gemma]    loaded ");
  line.dec(s_source.allocated >> 20);
  line.str(" MiB in ");
  tenths(line, (now_us() - started) / 100'000);
  line.str(" s; fs tools: ");
  line.str(!enable_tools                 ? "off (-F)"
           : s_chat.has_native_tools()   ? "native"
                                         : "fallback");
  line.str("\n");
  out(line.buf);
  return true;
}

// --- A turn ---------------------------------------------------------------------

// One turn of the conversation. False if it could not be completed.
bool turn(const char* text, uint32_t length, Options& o) {
  Console console;
  console.begin();
  const gemma::Reply reply =
      o.tools ? s_chat.turn(s_source, console, s_workspace, text, length,
                            o.tokens, o.sampling)
              : s_chat.turn(s_source, console, text, length, o.tokens,
                            o.sampling);
  const uint64_t ended = now_us();
  out("\n");
  if (reply.too_long) {
    say("that is too long for one turn");
    return true;
  }
  LineBuffer line;
  line.str("[gemma]    prompt: ");
  line.dec(reply.prompt_tokens);
  line.str(" tokens in ");
  tenths(line, (console.prompt_done - console.started) / 100'000);
  line.str(" s; reply: ");
  line.dec(reply.reply_tokens);
  line.str(" tokens in ");
  tenths(line, (ended - console.prompt_done) / 100'000);
  line.str(" s");
  if (reply.reply_tokens != 0) {
    line.str(" (");
    tenths(line, (ended - console.prompt_done) / 100'000 / reply.reply_tokens);
    line.str(" s a token)");
  }
  if (reply.tool_calls != 0) {
    line.str("; ");
    line.dec(reply.tool_calls);
    line.str(" tool call(s)");
  }
  line.str(reply.ended ? "" : "; cut short");
  line.str("\n");
  out(line.buf);
  switch (reply.status) {
    case gemma::Step::Ok:
      return true;
    case gemma::Step::Full:
      say("the conversation has filled its positions; /new starts another "
          "(or run with -c for more)");
      return true;
    case gemma::Step::Read:
      say("could not read the model file");
      return false;
    default:
      say("the model produced a token that is not one");
      return false;
  }
}

// Handles interactive `/` commands; returns true if `line` was a command.
bool handle_slash_command(char* line) {
  if (line[0] != '/') {
    return false;
  }
  static char cmd_out[gemma::Chat::TOOL_RESULT_MAX + 1];
  if (same(line, "/new")) {
    s_chat.reset();
    say("conversation reset");
    return true;
  }
  if (same(line, "/selftest")) {
    run_selftest();
    return true;
  }
  if (same(line, "/files")) {
    s_workspace.list_roots(cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    return true;
  }
  if (same(line, "/ls") || starts_with(line, "/ls ")) {
    const char* arg = line[3] == ' ' ? line + 4 : "";
    while (*arg == ' ') ++arg;
    s_workspace.do_list(arg, cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/read ")) {
    const char* arg = line + 6;
    while (*arg == ' ') ++arg;
    s_workspace.do_read(arg, cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/write ")) {
    char* p = line + 7;
    while (*p == ' ') ++p;
    char* path = p;
    while (*p != '\0' && *p != ' ') ++p;
    char* text = p;
    if (*p == ' ') {
      *p++ = '\0';
      text = p;
    }
    s_workspace.do_write(path, text, str_len(text), cmd_out,
                         sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/rm ")) {
    const char* arg = line + 4;
    while (*arg == ' ') ++arg;
    s_workspace.do_remove(arg, cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/grant ")) {
    char* p = line + 7;
    while (*p == ' ') ++p;
    char* path = p;
    while (*p != '\0' && *p != ' ') ++p;
    const char* mode = "read";
    if (*p == ' ') {
      *p++ = '\0';
      while (*p == ' ') ++p;
      if (*p != '\0') mode = p;
    }
    s_workspace.do_request(path, mode, cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (same(line, "/net")) {
    s_workspace.do_http_list(cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (same(line, "/get") || starts_with(line, "/get ")) {
    char* p = line[4] == ' ' ? line + 5 : line + 4;
    while (*p == ' ') ++p;
    const char* ep = nullptr;
    const char* path = p;
    if (*p != '\0' && *p != '/' && *p != '?') {
      char* first = p;
      while (*p != '\0' && *p != ' ') ++p;
      if (*p == ' ') {
        *p++ = '\0';
        while (*p == ' ') ++p;
        ep = first;
        path = p;
      }
    }
    s_workspace.do_http_request(init::HTTP_METHOD_GET, ep, path, nullptr, 0,
                                nullptr, cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/post ")) {
    char* p = line + 6;
    while (*p == ' ') ++p;
    const char* ep = nullptr;
    char* path = p;
    while (*p != '\0' && *p != ' ') ++p;
    if (*p == ' ') {
      *p++ = '\0';
      while (*p == ' ') ++p;
    }
    if (path[0] != '/' && path[0] != '?') {
      ep = path;
      path = p;
      while (*p != '\0' && *p != ' ') ++p;
      if (*p == ' ') {
        *p++ = '\0';
      }
    }
    s_workspace.do_http_request(init::HTTP_METHOD_POST, ep, path, p, str_len(p),
                                "text/plain", cmd_out, sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  if (starts_with(line, "/httpgrant ")) {
    char* p = line + 11;
    while (*p == ' ') ++p;
    char* host = p;
    while (*p != '\0' && *p != ' ') ++p;
    const char* prefix = "/";
    const char* methods = "get";
    if (*p == ' ') {
      *p++ = '\0';
      while (*p == ' ') ++p;
      if (*p != '\0') {
        prefix = p;
        while (*p != '\0' && *p != ' ') ++p;
        if (*p == ' ') {
          *p++ = '\0';
          while (*p == ' ') ++p;
          if (*p != '\0') methods = p;
        }
      }
    }
    s_workspace.do_http_grant(host, nullptr, prefix, methods, cmd_out,
                              sizeof(cmd_out) - 1);
    out(cmd_out);
    out("\n");
    return true;
  }
  return false;
}

// Reads a line from the keyboard into `s_line`, echoing it. Returns its
// length, or -1 if the keyboard cannot be read.
int64_t read_line() {
  uint32_t length = 0;
  for (;;) {
    char in[16];
    const uint64_t n = invoke<uint64_t>(
        s_invoke, s_uart_read,
        capability_set_bounds(reinterpret_cast<Capability>(in), sizeof(in)));
    if (n == 0 || n > sizeof(in)) {
      return -1;
    }
    for (uint64_t i = 0; i < n; ++i) {
      const char c = in[i];
      if (c == '\r' || c == '\n') {
        out("\n");
        s_line[length] = '\0';
        return length;
      }
      if (c == 0x7f || c == 0x08) {
        if (length > 0) {
          length -= 1;
          out("\b \b");
        }
      } else if (c >= 0x20 && c < 0x7f && length + 1 < sizeof(s_line)) {
        s_line[length++] = c;
        const char echo[2] = {c, '\0'};
        out(echo);
      }
    }
  }
}

int64_t leave(int64_t status) {
  malloc_shim::shutdown();
  s_request->status = status;
  return status;
}

}  // namespace

extern "C" bool gemma_npu_reset() { return npu_reset_impl(); }
extern "C" gemma::Step gemma_npu_prefill(const uint32_t* tokens, uint32_t count,
                                         uint32_t* out_pos) {
  return npu_prefill_impl(tokens, count, out_pos);
}
extern "C" gemma::Step gemma_npu_step(uint32_t token, bool full,
                                      uint32_t* out_pos) {
  return npu_step_impl(token, full, out_pos);
}
extern "C" uint32_t gemma_npu_sample(gemma::Sampling* how) {
  return npu_sample_impl(how);
}

// A fault ends the program with STATUS_FAULT, after the usual report; the
// heap goes with it.
SIGNETOS_FAULT_HANDLER compartment_error_handler(fault::ErrorState* state) {
  if (!s_leaving) {
    s_leaving = true;
    const Capability* t = rw_table();
    report_fault_and_unwind("gemma", *state, t[SLOT_SYS_COMP_INVOKE],
                            t[SLOT_UART_SENTRY]);
    if (s_request != nullptr) {
      s_request->status = STATUS_FAULT;
    }
    malloc_shim::shutdown();
  }
  return fault::UNWIND;
}

SIGNETOS_MALLOC()

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  s_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];
  if (!sealing::is_sealed_as(OType::EntryPoint, s_uart)) {
    return -1;
  }
  if (!capability_is_valid(arg) || sealing::is_sealed(arg) ||
      !capability_has_perms(arg, perms::DataRw) ||
      capability_get_length(arg) < sizeof(init::AppRequest)) {
    out("[gemma]    not invoked with an AppRequest\n");
    return -1;
  }
  s_request = reinterpret_cast<init::AppRequest*>(arg);
  s_ticks_per_us = s_request->ticks_per_us == 0 ? 1 : s_request->ticks_per_us;
  s_uart_read = rw[SLOT_UART_READ];
  s_vm_quota = rw[SLOT_MALLOC_VM_QUOTA];
  s_fs_open = rw[SLOT_FS_OPEN];
  s_fs_close = rw[SLOT_FS_CLOSE];
  s_fs_create = rw[SLOT_FS_CREATE];
  s_fs_read = rw[SLOT_FS_READ];
  s_fs_write = rw[SLOT_FS_WRITE];
  s_fs_list = rw[SLOT_FS_LIST];
  s_fs_remove = rw[SLOT_FS_REMOVE];
  s_fs_stat = rw[SLOT_FS_STAT];
  s_fs_grant = rw[SLOT_FS_GRANT];
  s_http_request = rw[SLOT_HTTP_REQUEST];
  s_http_stat = rw[SLOT_HTTP_STAT];
  s_http_grant = rw[SLOT_HTTP_GRANT];
  s_npu_rpc = rw[SLOT_NPU_RPC];
  s_npu_session = rw[SLOT_NPU_SESSION];
  s_model = rw[SLOT_MODEL];
  s_workspace.init(rw);

  for (size_t i = 0; i < init::APP_ARGS_MAX; ++i) {
    s_args[i] = s_request->args[i];
  }
  s_args[init::APP_ARGS_MAX - 1] = '\0';
  Options options = parse(s_args);
  if (!options.ok) {
    out("[gemma]    usage: run gemma model=<file> [file=<p>[:r|:ra|:rw]] "
        "[dir=<p>[:r|:ra|:rw]] [http=http://<host>[:<port>][/<prefix>][:<methods>]] "
        "[-n TOKENS] [-t TEMP] [-k TOP_K] [-c POS] [-s SEED] [-F] [-P] [-T] [-C] [prompt]\n");
    s_request->status = STATUS_USAGE;
    return STATUS_USAGE;
  }
  if (options.selftest) {
    const bool ok = run_selftest();
    s_request->status = ok ? STATUS_OK : STATUS_FAILED;
    return s_request->status;
  }
  const bool keyboard = sealing::is_sealed_as(OType::EntryPoint, s_uart_read);
  if (options.cmd_only) {
    if (!keyboard) {
      say("no keyboard for -C command mode");
      s_request->status = STATUS_USAGE;
      return STATUS_USAGE;
    }
    say("workspace command mode (-C); empty line ends; /files, /ls, /read, "
        "/write, /rm, /grant, /net, /get, /post, /httpgrant, /selftest");
    for (;;) {
      out("> ");
      const int64_t length = read_line();
      if (length <= 0) break;
      if (!handle_slash_command(s_line)) {
        say("model not loaded (-C); enter a /command or empty line to exit");
      }
    }
    s_request->status = STATUS_OK;
    return STATUS_OK;
  }
  if (options.prompt[0] == '\0' && !keyboard) {
    say("no prompt, and no keyboard to read one from");
    s_request->status = STATUS_USAGE;
    return STATUS_USAGE;
  }

  if (!load_model(rw, options.positions, options.tools, options.use_npu)) {
    return leave(STATUS_FAILED);
  }

  if (options.prompt[0] != '\0') {
    const uint32_t length = str_len(options.prompt);
    return leave(turn(options.prompt, length, options) ? STATUS_OK
                                                       : STATUS_FAILED);
  }

  say("an empty line ends; /new, /files, /ls, /read, /write, /rm, /grant, "
      "/net, /get, /post, /httpgrant, /selftest");
  for (;;) {
    out("> ");
    const int64_t length = read_line();
    if (length <= 0) {
      break;
    }
    if (handle_slash_command(s_line)) {
      continue;
    }
    if (!turn(s_line, static_cast<uint32_t>(length), options)) {
      return leave(STATUS_FAILED);
    }
  }
  return leave(STATUS_OK);
}

}  // namespace signetos::user
