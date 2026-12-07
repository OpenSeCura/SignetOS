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
 * http.cpp - SignetOS PoC HTTP Policy Service Compartment
 *
 * Provides sealed URL/method handles (`HttpEndpoint`) with credential
 * isolation on top of `net` and `sealer`. Callers of `http.request` only
 * need a sealed endpoint handle and never see raw network handles or the
 * attached credential header.
 */

#include "handle_tree.hpp"
#include "runtime.hpp"

namespace signetos::user {
namespace {

#define HTTP_MANIFEST(X)                                     \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)                    \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)                \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)          \
  M_SYSCALL(X, SYS_SENTRY, sentry)                           \
  M_SERVICE(X, UART_SENTRY, "uart")                          \
  M_SERVICE(X, SCHED_LOCK_WAIT, "sched.lock_wait")           \
  M_SERVICE(X, SCHED_LOCK_WAKE, "sched.lock_wake")           \
  M_SERVICE(X, NAMING_PUBLISH, "naming.publish")             \
  M_SERVICE(X, NAMING_LOOKUP, "naming.lookup")

constexpr size_t IMAGE_BYTES = 512 * 1024;
SIGNETOS_MANIFEST(HTTP_MANIFEST, IMAGE_BYTES)

constexpr size_t SLOT_ENTRY_BASE =
    compartment::RW_SLOT_SEED_BASE + MANIFEST_COUNT;

constexpr uint64_t DEFAULT_TIMEOUT_US = 5'000'000;
constexpr uint64_t MAX_TIMEOUT_US = 30'000'000;
constexpr uint64_t DEFAULT_TICKS_PER_US = 10;
constexpr size_t TX_HDR_MAX = 1024;
constexpr size_t RX_HDR_MAX = 4096;
constexpr size_t IO_POOL_SLOTS = 4;

inline uint64_t now_us() {
  uint64_t t = 0;
  __asm__ volatile("csrr %0, time" : "=r"(t));
  return t / DEFAULT_TICKS_PER_US;
}

struct alignas(16) Endpoint {
  Capability page;
  Capability mem_quota;
  Capability net_reach;
  Capability net_quota;
  Endpoint* parent;
  Endpoint* first_child;
  Endpoint* next_sibling;
  uint32_t is_open;
  uint32_t owns_net_reach;
  uint32_t refcount;
  uint32_t ip;
  uint16_t port;
  uint16_t has_cred;
  uint32_t methods;
  uint32_t rights;
  uint32_t max_req_bytes;
  uint32_t max_resp_bytes;
  uint64_t requests_ok;
  uint64_t requests_denied;
  char host[init::HTTP_HOST_MAX];
  char path_prefix[init::HTTP_PREFIX_MAX];
  char cred_header[init::HTTP_CRED_MAX];
};

struct alignas(16) EndpointPage {
  Capability seal_hdr;  // 16-byte header reserved for `sealer`
  Endpoint ep;
};
static_assert(sizeof(EndpointPage) <= vm::PAGE_SIZE);

struct alignas(16) IoSlot {
  uint64_t owner_tid;
  Endpoint* ep_ref;
  Capability active_sock;
  Capability net_reach;
  Capability net_quota;
  Capability mem_quota;
  uint32_t ip;
  uint16_t port;
  uint16_t has_cred;
  uint32_t max_resp_bytes;
  uint32_t pad_;
  char host[init::HTTP_HOST_MAX];
  char cred_header[init::HTTP_CRED_MAX];
  uint8_t tx[TX_HDR_MAX + init::HTTP_REQ_BODY_MAX];
  uint8_t rx[RX_HDR_MAX + init::HTTP_RESP_BODY_MAX];
};

Capability s_self = nullptr;
Capability s_invoke = nullptr;
Capability s_vm_alloc = nullptr;
Capability s_vm_dealloc = nullptr;
Capability s_uart = nullptr;
Capability s_lock_wait = nullptr;
Capability s_lock_wake = nullptr;

Capability s_seal_mint = nullptr;
Capability s_seal_seal = nullptr;
Capability s_seal_unseal = nullptr;
Capability s_type_key = nullptr;
alignas(16) uint8_t s_type_record[16];

Capability s_net_derive = nullptr;
Capability s_net_close = nullptr;
Capability s_net_connect = nullptr;
Capability s_net_send = nullptr;
Capability s_net_recv = nullptr;

uint64_t s_lock = 0;
bool s_lock_poisoned = false;
IoSlot s_io_pool[IO_POOL_SLOTS];
bool s_init_started = false;
bool s_online = false;

// --- Small utilities --------------------------------------------------------

void copy_bytes(void* dst, const void* src, size_t n) {
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

void zero_bytes(void* dst, size_t n) {
  auto* d = static_cast<uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

void secure_zero(void* dst, size_t n) {
  auto* volatile d = static_cast<volatile uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = 0;
}

size_t cstr_len(const char* s, size_t max) {
  size_t n = 0;
  while (n < max && s[n] != '\0') ++n;
  return n;
}

char to_lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool ieq_n(const char* a, const char* b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (to_lower(a[i]) != to_lower(b[i])) return false;
  }
  return true;
}

uint64_t room(Capability cap) { return cap_room(cap); }

bool buffer_ok(Capability buf, uint64_t need, uint64_t bytes) {
  return cap_buffer_ok(buf, need, static_cast<size_t>(bytes));
}

Capability vm_alloc_page(Capability funding) {
  if (!is_global_sealed(OType::QuotaVm, funding, perms::Load)) return nullptr;
  using FnAlloc = decltype(&sys_vm_allocate);
  return syscall::call<FnAlloc>(s_invoke, s_vm_alloc, s_self, funding,
                                vm::PAGE_SIZE, 0);
}

void vm_free_page(Capability funding, Capability page) {
  if (!capability_is_valid(page)) return;
  using FnDealloc = decltype(&sys_vm_deallocate);
  syscall::call<FnDealloc>(s_invoke, s_vm_dealloc, s_self, funding, page);
}

struct LockScope {
  bool taken;
  LockScope() {
    if (__atomic_load_n(&s_lock_poisoned, __ATOMIC_ACQUIRE)) {
      taken = false;
      return;
    }
    const int64_t st = lock(s_invoke, s_lock_wait, &s_lock);
    if (st == init::SCHED_OWNER_DEAD) {
      __atomic_store_n(&s_lock_poisoned, true, __ATOMIC_RELEASE);
      unlock(s_invoke, s_lock_wake, &s_lock);
      print(s_invoke, s_uart,
            "[http]     ERROR: previous lock holder died; refusing calls\n");
      taken = false;
      return;
    }
    taken = (st == init::SCHED_OK);
  }
  ~LockScope() {
    if (taken) unlock(s_invoke, s_lock_wake, &s_lock);
  }
};

// --- Validation -------------------------------------------------------------

bool safe_host(const char* s, size_t max) {
  const size_t n = cstr_len(s, max);
  if (n == 0 || n == max) return false;
  for (size_t i = 0; i < n; ++i) {
    const char c = s[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.' || c == ':';
    if (!ok) return false;
  }
  return true;
}

bool is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

uint8_t hex_val(char c) {
  if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
  if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
  return static_cast<uint8_t>(c - 'A' + 10);
}

// Validates a canonical HTTP path: starts with '/', visible ASCII only, no
// whitespace/control/backslash/fragment, no '//' or '.'/'..' segments, and no
// percent-encoded dot, slash, backslash, NUL, CR, or LF before '?'.
bool safe_path(const char* s, size_t max, bool allow_query) {
  const size_t n = cstr_len(s, max);
  if (n == 0 || n == max || s[0] != '/') return false;
  size_t path_end = n;
  for (size_t i = 0; i < n; ++i) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x21 || c > 0x7e) return false;
    if (c == '\\' || c == '#') return false;
    if (c == '?') {
      if (!allow_query) return false;
      if (path_end == n) path_end = i;
    }
  }
  size_t seg_start = 1;
  for (size_t i = 1; i <= path_end; ++i) {
    if (i < path_end && s[i] == '%') {
      if (i + 2 >= path_end || !is_hex(s[i + 1]) || !is_hex(s[i + 2])) {
        return false;
      }
      const uint8_t dec =
          static_cast<uint8_t>((hex_val(s[i + 1]) << 4) | hex_val(s[i + 2]));
      if (dec == '.' || dec == '/' || dec == '\\' || dec == 0 ||
          dec == '\r' || dec == '\n') {
        return false;
      }
    }
    if (i == path_end || s[i] == '/') {
      const size_t seg_len = i - seg_start;
      if (seg_len == 0 && i < path_end) return false;  // rejects "//"
      if (seg_len == 1 && s[seg_start] == '.') return false;
      if (seg_len == 2 && s[seg_start] == '.' && s[seg_start + 1] == '.') {
        return false;
      }
      seg_start = i + 1;
    }
  }
  return true;
}

bool path_matches_prefix(const char* path, const char* prefix) {
  const size_t plen = cstr_len(prefix, init::HTTP_PREFIX_MAX);
  if (plen == 0) return false;
  if (plen == 1 && prefix[0] == '/') return path[0] == '/';
  for (size_t i = 0; i < plen; ++i) {
    if (path[i] != prefix[i]) return false;
  }
  if (prefix[plen - 1] == '/') return true;
  const char next = path[plen];
  return next == '\0' || next == '/' || next == '?';
}

bool safe_ctype(const char* s, size_t max) {
  const size_t n = cstr_len(s, max);
  if (n == max) return false;
  for (size_t i = 0; i < n; ++i) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

bool safe_cred_header(const char* s, size_t max) {
  const size_t n = cstr_len(s, max);
  if (n == 0 || n == max) return false;
  size_t colon = 0;
  while (colon < n && s[colon] != ':') ++colon;
  if (colon == 0 || colon + 1 >= n) return false;
  for (size_t i = 0; i < colon; ++i) {
    const char c = s[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) return false;
  }
  if ((colon == 4 && ieq_n(s, "host", 4)) ||
      (colon == 10 && ieq_n(s, "connection", 10)) ||
      (colon == 14 && ieq_n(s, "content-length", 14)) ||
      (colon == 17 && ieq_n(s, "transfer-encoding", 17))) {
    return false;
  }
  bool has_val = false;
  for (size_t i = colon + 1; i < n; ++i) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (c != '\t' && (c < 0x20 || c > 0x7e)) return false;
    if (c != ' ' && c != '\t') has_val = true;
  }
  return has_val;
}

const char* method_name(uint32_t m) {
  switch (m) {
    case init::HTTP_METHOD_GET: return "GET";
    case init::HTTP_METHOD_HEAD: return "HEAD";
    case init::HTTP_METHOD_POST: return "POST";
    case init::HTTP_METHOD_PUT: return "PUT";
    case init::HTTP_METHOD_DELETE: return "DELETE";
    default: return nullptr;
  }
}

void log_blocked(const char* method, const char* path, size_t path_max,
                 const char* reason, const char* allowed_prefix = nullptr) {
  LineBuffer line;
  line.str("[http]     BLOCKED: ");
  line.str(method != nullptr ? method : "?");
  line.put(' ');
  for (size_t i = 0; i < path_max && i < 48 && path[i] != '\0'; ++i) {
    const unsigned char c = static_cast<unsigned char>(path[i]);
    line.put((c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?');
  }
  line.str(" (");
  line.str(reason);
  if (allowed_prefix != nullptr && allowed_prefix[0] != '\0') {
    line.put(' ');
    line.str(allowed_prefix);
  }
  line.str(")\n");
  print(s_invoke, s_uart, line.buf);
}

// --- Sealing & handle tree --------------------------------------------------

Capability seal_endpoint(Endpoint* ep) {
  return invoke<Capability>(s_invoke, s_seal_seal, s_type_key, ep->page);
}

Endpoint* unseal_endpoint(Capability h) {
  if (!is_global_sealed(OType::SealedObject, h)) return nullptr;
  Capability raw = invoke<Capability>(s_invoke, s_seal_unseal, s_type_key, h);
  if (!capability_is_valid(raw) || room(raw) < sizeof(Endpoint)) return nullptr;
  return static_cast<Endpoint*>(raw);
}

void attach_endpoint(Endpoint* child, Endpoint* parent) {
  htree::attach(child, parent);
}

void detach_endpoint(Endpoint* ep) { htree::detach(ep); }

void destroy_endpoint_now(Endpoint* ep) {
  Capability page = ep->page;
  Capability funding = ep->mem_quota;
  secure_zero(ep, sizeof(Endpoint));
  vm_free_page(funding, page);
}

// Marks `root` and all descendants closed in O(1) space (no fixed stack cap),
// wipes secrets, collects any endpoints owning a NetReach onto an intrusive
// list so `net.close` runs outside `s_lock` without truncation, and frees
// unreferenced endpoints immediately.
Endpoint* close_tree_locked(Endpoint* root) {
  Endpoint* pending_reaches = nullptr;
  htree::revoke_postorder(root, [&](Endpoint* cur) {
    cur->is_open = 0;
    cur->has_cred = 0;
    secure_zero(cur->cred_header, sizeof(cur->cred_header));
    if (cur->owns_net_reach != 0 && capability_is_valid(cur->net_reach)) {
      cur->owns_net_reach = 0;
      // Transfer the open ref to `pending_reaches` until caller closes
      // `cur->net_reach` outside s_lock.
      cur->next_sibling = pending_reaches;
      pending_reaches = cur;
      return;
    }
    cur->owns_net_reach = 0;
    cur->net_reach = nullptr;
    if (__atomic_sub_fetch(&cur->refcount, uint32_t{1}, __ATOMIC_ACQ_REL) == 0) {
      destroy_endpoint_now(cur);
    }
  });
  return pending_reaches;
}

void release_ep_ref(Endpoint* ep) {
  if (ep == nullptr) return;
  if (__atomic_sub_fetch(&ep->refcount, uint32_t{1}, __ATOMIC_ACQ_REL) == 0) {
    destroy_endpoint_now(ep);
  }
}

IoSlot* acquire_io_slot() {
  const uint64_t tid = self_tid();
  for (size_t i = 0; i < IO_POOL_SLOTS; ++i) {
    uint64_t zero = 0;
    if (__atomic_compare_exchange_n(&s_io_pool[i].owner_tid, &zero, tid, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      return &s_io_pool[i];
    }
  }
  return nullptr;
}

void release_io_slot(IoSlot* slot) {
  if (slot == nullptr) return;
  slot->ep_ref = nullptr;
  slot->active_sock = nullptr;
  slot->net_reach = nullptr;
  slot->net_quota = nullptr;
  slot->mem_quota = nullptr;
  secure_zero(slot->cred_header, sizeof(slot->cred_header));
  secure_zero(slot->tx, sizeof(slot->tx));
  zero_bytes(slot->rx, sizeof(slot->rx));
  __atomic_store_n(&slot->owner_tid, uint64_t{0}, __ATOMIC_RELEASE);
}

// --- HTTP framing & parsing -------------------------------------------------

bool append_bytes(uint8_t* dst, size_t cap, size_t* pos, const void* src,
                  size_t n) {
  if (*pos + n > cap) return false;
  copy_bytes(dst + *pos, src, n);
  *pos += n;
  return true;
}

bool append_str(uint8_t* dst, size_t cap, size_t* pos, const char* s) {
  size_t n = 0;
  while (s[n] != '\0') ++n;
  return append_bytes(dst, cap, pos, s, n);
}

bool append_dec(uint8_t* dst, size_t cap, size_t* pos, uint64_t v) {
  char tmp[24];
  size_t n = 0;
  do {
    tmp[n++] = static_cast<char>('0' + (v % 10));
    v /= 10;
  } while (v != 0 && n < sizeof(tmp));
  if (*pos + n > cap) return false;
  for (size_t i = 0; i < n; ++i) {
    dst[(*pos)++] = static_cast<uint8_t>(tmp[n - 1 - i]);
  }
  return true;
}

// Finds "\r\n\r\n" in `buf[0..len)`. Returns offset of body, or 0 if not found.
size_t find_header_end(const uint8_t* buf, size_t len) {
  for (size_t i = 0; i + 3 < len; ++i) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
        buf[i + 3] == '\n') {
      return i + 4;
    }
  }
  return 0;
}

// Parses status line, optional Content-Length, and optional
// Transfer-Encoding: chunked from `buf[0..hdr_end)`.
bool parse_response_headers(const uint8_t* buf, size_t hdr_end,
                            uint32_t* status_code, bool* has_cl,
                            uint64_t* content_length, bool* chunked) {
  *status_code = 0;
  *has_cl = false;
  *content_length = 0;
  *chunked = false;
  if (hdr_end < 12) return false;
  const char* s = reinterpret_cast<const char*>(buf);
  if (s[0] != 'H' || s[1] != 'T' || s[2] != 'T' || s[3] != 'P' ||
      s[4] != '/' || s[5] != '1' || s[6] != '.' ||
      (s[7] != '0' && s[7] != '1') || s[8] != ' ') {
    return false;
  }
  if (s[9] < '1' || s[9] > '5' || s[10] < '0' || s[10] > '9' ||
      s[11] < '0' || s[11] > '9') {
    return false;
  }
  *status_code = static_cast<uint32_t>((s[9] - '0') * 100 +
                                       (s[10] - '0') * 10 + (s[11] - '0'));

  size_t line_start = 0;
  while (line_start < hdr_end) {
    size_t line_end = line_start;
    while (line_end + 1 < hdr_end &&
           !(s[line_end] == '\r' && s[line_end + 1] == '\n')) {
      ++line_end;
    }
    if (line_start > 0 && line_end > line_start) {
      const size_t len = line_end - line_start;
      if (len >= 15 && ieq_n(s + line_start, "content-length:", 15)) {
        size_t p = line_start + 15;
        while (p < line_end && (s[p] == ' ' || s[p] == '\t')) ++p;
        if (p >= line_end || s[p] < '0' || s[p] > '9') return false;
        uint64_t v = 0;
        while (p < line_end && s[p] >= '0' && s[p] <= '9') {
          v = v * 10 + static_cast<uint64_t>(s[p] - '0');
          if (v > 1ULL << 30) return false;
          ++p;
        }
        while (p < line_end && (s[p] == ' ' || s[p] == '\t')) ++p;
        if (p != line_end) return false;
        if (*has_cl && *content_length != v) return false;
        *has_cl = true;
        *content_length = v;
      } else if (len >= 18 && ieq_n(s + line_start, "transfer-encoding:", 18)) {
        size_t p = line_start + 18;
        size_t end = line_end;
        while (p < end && (s[p] == ' ' || s[p] == '\t')) ++p;
        while (end > p && (s[end - 1] == ' ' || s[end - 1] == '\t')) --end;
        if (end >= p + 7 && ieq_n(s + end - 7, "chunked", 7)) {
          *chunked = true;
        }
      }
    }
    line_start = line_end + 2;
  }
  if (*chunked) {
    *has_cl = false;
    *content_length = 0;
  }
  return true;
}

// Decodes HTTP/1.1 chunked transfer-encoding in place in `buf[0..raw_len)`.
// Returns false if the chunk framing is malformed or incomplete.
bool decode_chunked_inplace(uint8_t* buf, size_t raw_len, size_t* out_len) {
  size_t in = 0;
  size_t out = 0;
  for (;;) {
    if (in >= raw_len) return false;
    uint64_t sz = 0;
    size_t digits = 0;
    while (in < raw_len && is_hex(static_cast<char>(buf[in]))) {
      sz = (sz << 4) | hex_val(static_cast<char>(buf[in]));
      if (sz > init::HTTP_RESP_BODY_MAX) return false;
      ++in;
      ++digits;
    }
    if (digits == 0) return false;
    // Skip optional chunk extensions up to CRLF.
    while (in + 1 < raw_len && !(buf[in] == '\r' && buf[in + 1] == '\n')) {
      if (buf[in] == '\r' || buf[in] == '\n') return false;
      ++in;
    }
    if (in + 1 >= raw_len || buf[in] != '\r' || buf[in + 1] != '\n') {
      return false;
    }
    in += 2;
    if (sz == 0) {
      *out_len = out;
      return true;
    }
    if (sz > raw_len - in || in + sz + 2 > raw_len) return false;
    if (buf[in + sz] != '\r' || buf[in + sz + 1] != '\n') return false;
    for (size_t i = 0; i < sz; ++i) {
      buf[out++] = buf[in + i];
    }
    in += static_cast<size_t>(sz) + 2;
  }
}

// --- Service entry points ---------------------------------------------------

extern "C" Capability http_endpoint_entry(Capability net_reach,
                                          Capability net_quota,
                                          Capability spec_cap,
                                          Capability cred_cap,
                                          Capability mem_quota) {
  if (!s_online) return init::status_cap(init::HTTP_INVALID);
  if (!is_global_sealed(OType::NetReach, net_reach) ||
      !is_global_sealed(OType::NetQuota, net_quota) ||
      !is_global_sealed(OType::QuotaVm, mem_quota, perms::Load) ||
      !buffer_ok(spec_cap, perms::Load, sizeof(init::HttpEndpointSpec))) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  alignas(16) init::HttpEndpointSpec spec;
  copy_bytes(&spec, spec_cap, sizeof(spec));
  if (spec.ip == 0 || spec.port == 0 || spec.methods == 0 ||
      (spec.methods & ~init::HTTP_METHOD_ALL) != 0 ||
      (spec.rights & ~init::HTTP_RIGHT_ALL) != 0 ||
      spec.max_req_bytes > init::HTTP_REQ_BODY_MAX ||
      spec.max_resp_bytes > init::HTTP_RESP_BODY_MAX ||
      !safe_host(spec.host, sizeof(spec.host)) ||
      !safe_path(spec.path_prefix, sizeof(spec.path_prefix), false)) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  char cred[init::HTTP_CRED_MAX];
  zero_bytes(cred, sizeof(cred));
  uint16_t has_cred = 0;
  if (capability_is_valid(cred_cap)) {
    if (sealing::is_sealed(cred_cap) ||
        !capability_has_perms(cred_cap, perms::Load)) {
      return init::status_cap(init::HTTP_BAD_REQUEST);
    }
    const uint64_t avail = room(cred_cap);
    const size_t scan = avail < sizeof(cred) ? static_cast<size_t>(avail)
                                             : sizeof(cred);
    copy_bytes(cred, cred_cap, scan);
    // Reject credentials that do not fit with a NUL terminator instead of
    // silently truncating them.
    if (avail >= sizeof(cred) && cstr_len(cred, sizeof(cred)) == sizeof(cred)) {
      secure_zero(cred, sizeof(cred));
      return init::status_cap(init::HTTP_BAD_REQUEST);
    }
    if (scan < sizeof(cred)) cred[scan] = '\0';
    if (cred[0] != '\0') {
      if (!safe_cred_header(cred, sizeof(cred))) {
        secure_zero(cred, sizeof(cred));
        return init::status_cap(init::HTTP_BAD_REQUEST);
      }
      has_cred = 1;
    }
  }

  // Derive a private NetReach pinned to ip/32:port/tcp, client-only.
  alignas(16) init::NetReach pinned;
  zero_bytes(&pinned, sizeof(pinned));
  pinned.addr = spec.ip;
  pinned.bits = 32;
  pinned.protos = init::NET_PROTO_TCP;
  pinned.port_lo = spec.port;
  pinned.port_hi = spec.port;
  pinned.lport_lo = 1;
  pinned.lport_hi = 65535;
  Capability pinned_cap = capability_and_perms(
      capability_set_bounds(reinterpret_cast<Capability>(&pinned),
                            sizeof(pinned)),
      perms::Load);
  Capability derived_reach =
      invoke<Capability>(s_invoke, s_net_derive, net_reach, pinned_cap,
                         uint64_t{init::NET_RIGHT_CLIENT}, mem_quota);
  if (!sealing::is_sealed_as(OType::NetReach, derived_reach)) {
    secure_zero(cred, sizeof(cred));
    const int64_t nerr = init::cap_error(derived_reach, init::NET_REACH);
    if (nerr == init::NET_NO_MEMORY) return init::status_cap(init::HTTP_NO_MEMORY);
    if (nerr == init::NET_PERMISSION || nerr == init::NET_REACH) {
      return init::status_cap(init::HTTP_PERMISSION);
    }
    return init::status_cap(init::HTTP_NET_ERROR);
  }

  Capability page = vm_alloc_page(mem_quota);
  if (!capability_is_valid(page)) {
    secure_zero(cred, sizeof(cred));
    invoke<int64_t>(s_invoke, s_net_close, derived_reach);
    return init::status_cap(init::HTTP_NO_MEMORY);
  }

  auto* ep_page = static_cast<EndpointPage*>(page);
  Endpoint* ep = &ep_page->ep;
  zero_bytes(ep, sizeof(Endpoint));
  ep->page = page;
  ep->mem_quota = mem_quota;
  ep->net_reach = derived_reach;
  ep->net_quota = net_quota;
  ep->is_open = 1;
  ep->refcount = 1;
  ep->owns_net_reach = 1;
  ep->ip = spec.ip;
  ep->port = spec.port;
  ep->has_cred = has_cred;
  ep->methods = spec.methods;
  ep->rights = spec.rights;
  ep->max_req_bytes = spec.max_req_bytes;
  ep->max_resp_bytes = spec.max_resp_bytes;
  copy_bytes(ep->host, spec.host, sizeof(ep->host));
  copy_bytes(ep->path_prefix, spec.path_prefix, sizeof(ep->path_prefix));
  copy_bytes(ep->cred_header, cred, sizeof(ep->cred_header));
  secure_zero(cred, sizeof(cred));

  Capability handle = seal_endpoint(ep);
  if (!capability_is_valid(handle)) {
    invoke<int64_t>(s_invoke, s_net_close, derived_reach);
    destroy_endpoint_now(ep);
    return init::status_cap(init::HTTP_NO_MEMORY);
  }
  return handle;
}

extern "C" Capability http_derive_entry(Capability parent_cap,
                                        Capability spec_cap,
                                        Capability mem_quota) {
  if (!s_online) return init::status_cap(init::HTTP_INVALID);
  if (!is_global_sealed(OType::QuotaVm, mem_quota, perms::Load) ||
      !buffer_ok(spec_cap, perms::Load, sizeof(init::HttpDeriveSpec))) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  alignas(16) init::HttpDeriveSpec spec;
  copy_bytes(&spec, spec_cap, sizeof(spec));
  if (spec.methods == 0 || (spec.methods & ~init::HTTP_METHOD_ALL) != 0 ||
      (spec.rights & ~init::HTTP_RIGHT_ALL) != 0 ||
      (spec.flags & ~init::HTTP_DERIVE_DROP_CRED) != 0) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }
  if (spec.path_prefix[0] != '\0' &&
      !safe_path(spec.path_prefix, sizeof(spec.path_prefix), false)) {
    return init::status_cap(init::HTTP_BAD_REQUEST);
  }

  Capability page = vm_alloc_page(mem_quota);
  if (!capability_is_valid(page)) {
    return init::status_cap(init::HTTP_NO_MEMORY);
  }

  Endpoint* child = nullptr;
  int64_t err = init::HTTP_OK;
  {
    LockScope locked;
    if (!locked.taken) {
      err = init::HTTP_BUSY;
    } else {
      Endpoint* parent = unseal_endpoint(parent_cap);
      if (parent == nullptr || parent->is_open == 0) {
        err = init::HTTP_INVALID;
      } else if ((parent->rights & init::HTTP_RIGHT_DERIVE) == 0 ||
                 (spec.methods & ~parent->methods) != 0 ||
                 (spec.rights & ~parent->rights) != 0 ||
                 spec.max_req_bytes > parent->max_req_bytes ||
                 spec.max_resp_bytes > parent->max_resp_bytes) {
        err = init::HTTP_PERMISSION;
      } else if (spec.path_prefix[0] != '\0' &&
                 !path_matches_prefix(spec.path_prefix, parent->path_prefix)) {
        err = init::HTTP_PATH;
      } else {
        auto* ep_page = static_cast<EndpointPage*>(page);
        child = &ep_page->ep;
        zero_bytes(child, sizeof(Endpoint));
        child->page = page;
        child->mem_quota = mem_quota;
        child->net_reach = parent->net_reach;
        child->net_quota = parent->net_quota;
        child->is_open = 1;
        child->owns_net_reach = 0;
        child->ip = parent->ip;
        child->port = parent->port;
        child->methods = spec.methods;
        child->rights = spec.rights;
        child->max_req_bytes = spec.max_req_bytes;
        child->max_resp_bytes = spec.max_resp_bytes;
        copy_bytes(child->host, parent->host, sizeof(child->host));
        if (spec.path_prefix[0] != '\0') {
          copy_bytes(child->path_prefix, spec.path_prefix,
                     sizeof(child->path_prefix));
        } else {
          copy_bytes(child->path_prefix, parent->path_prefix,
                     sizeof(child->path_prefix));
        }
        if ((spec.flags & init::HTTP_DERIVE_DROP_CRED) == 0 &&
            parent->has_cred != 0) {
          child->has_cred = 1;
          copy_bytes(child->cred_header, parent->cred_header,
                     sizeof(child->cred_header));
        }
        // 1 open ref + 1 sealing pin while sealing outside s_lock so a
        // concurrent http.close(parent) cannot free `child` before
        // `seal_endpoint` finishes.
        child->refcount = 2;
        attach_endpoint(child, parent);
      }
    }
  }

  if (err != init::HTTP_OK) {
    vm_free_page(mem_quota, page);
    return init::status_cap(err);
  }

  Capability handle = seal_endpoint(child);
  bool still_open = false;
  {
    LockScope locked;
    if (locked.taken) {
      if (!capability_is_valid(handle) && child->is_open != 0) {
        detach_endpoint(child);
        child->is_open = 0;
        child->has_cred = 0;
        secure_zero(child->cred_header, sizeof(child->cred_header));
        // Drop the open ref; our sealing pin keeps `child` alive below.
        __atomic_sub_fetch(&child->refcount, uint32_t{1}, __ATOMIC_ACQ_REL);
      }
      still_open = (child->is_open != 0);
    }
  }
  release_ep_ref(child);
  if (!capability_is_valid(handle)) {
    return init::status_cap(init::HTTP_NO_MEMORY);
  }
  if (!still_open) {
    return init::status_cap(init::HTTP_INVALID);
  }
  return handle;
}

extern "C" int64_t http_close_entry(Capability ep_cap) {
  if (!s_online) return init::HTTP_INVALID;
  Endpoint* pending_reaches = nullptr;
  {
    LockScope locked;
    if (!locked.taken) return init::HTTP_BUSY;
    Endpoint* ep = unseal_endpoint(ep_cap);
    if (ep == nullptr || ep->is_open == 0) return init::HTTP_INVALID;
    pending_reaches = close_tree_locked(ep);
  }
  while (pending_reaches != nullptr) {
    Endpoint* cur = pending_reaches;
    pending_reaches = cur->next_sibling;
    cur->next_sibling = nullptr;
    Capability reach = cur->net_reach;
    cur->net_reach = nullptr;
    if (capability_is_valid(reach)) {
      invoke<int64_t>(s_invoke, s_net_close, reach);
    }
    release_ep_ref(cur);
  }
  return init::HTTP_OK;
}

extern "C" int64_t http_stat_entry(Capability ep_cap, Capability out_cap) {
  if (!s_online) return init::HTTP_INVALID;
  if (!buffer_ok(out_cap, perms::Store, sizeof(init::HttpStat))) {
    return init::HTTP_BAD_REQUEST;
  }
  alignas(16) init::HttpStat st;
  zero_bytes(&st, sizeof(st));
  {
    LockScope locked;
    if (!locked.taken) return init::HTTP_BUSY;
    Endpoint* ep = unseal_endpoint(ep_cap);
    if (ep == nullptr || ep->is_open == 0) return init::HTTP_INVALID;
    st.ip = ep->ip;
    st.port = ep->port;
    st.methods = ep->methods;
    st.rights = ep->rights;
    st.max_req_bytes = ep->max_req_bytes;
    st.max_resp_bytes = ep->max_resp_bytes;
    st.has_credential = ep->has_cred;
    st.requests_ok = ep->requests_ok;
    st.requests_denied = ep->requests_denied;
    copy_bytes(st.host, ep->host, sizeof(st.host));
    copy_bytes(st.path_prefix, ep->path_prefix, sizeof(st.path_prefix));
  }
  copy_bytes(out_cap, &st, sizeof(st));
  return init::HTTP_OK;
}

extern "C" int64_t http_request_entry(Capability ep_cap, Capability req_cap,
                                      Capability req_body_cap,
                                      Capability resp_buf_cap,
                                      Capability out_cap) {
  if (!s_online) return init::HTTP_INVALID;
  if (!buffer_ok(req_cap, perms::Load, sizeof(init::HttpRequest)) ||
      !buffer_ok(out_cap, perms::Store, sizeof(init::HttpResponse))) {
    return init::HTTP_BAD_REQUEST;
  }

  alignas(16) init::HttpRequest req;
  copy_bytes(&req, req_cap, sizeof(req));
  const char* mstr = method_name(req.method);
  if (mstr == nullptr ||
      !safe_ctype(req.content_type, sizeof(req.content_type))) {
    return init::HTTP_BAD_REQUEST;
  }
  if (!safe_path(req.path, sizeof(req.path), true)) {
    bool valid_ep = false;
    {
      LockScope locked;
      if (locked.taken) {
        Endpoint* ep = unseal_endpoint(ep_cap);
        if (ep != nullptr && ep->is_open != 0) {
          ep->requests_denied += 1;
          valid_ep = true;
        }
      }
    }
    if (!valid_ep) return init::HTTP_INVALID;
    log_blocked(mstr, req.path, sizeof(req.path), "invalid path or traversal");
    return init::HTTP_PATH;
  }
  if (req.req_len > 0 && !buffer_ok(req_body_cap, perms::Load, req.req_len)) {
    return init::HTTP_BAD_REQUEST;
  }
  if (req.resp_cap > 0 && !buffer_ok(resp_buf_cap, perms::Store, req.resp_cap)) {
    return init::HTTP_BAD_REQUEST;
  }

  IoSlot* slot = acquire_io_slot();
  if (slot == nullptr) return init::HTTP_BUSY;

  Endpoint* ep = nullptr;
  int64_t err = init::HTTP_OK;
  const char* deny_reason = nullptr;
  char deny_prefix[init::HTTP_PREFIX_MAX];
  deny_prefix[0] = '\0';
  {
    LockScope locked;
    if (!locked.taken) {
      err = init::HTTP_BUSY;
    } else {
      ep = unseal_endpoint(ep_cap);
      if (ep == nullptr || ep->is_open == 0) {
        ep = nullptr;
        err = init::HTTP_INVALID;
      } else if ((ep->rights & init::HTTP_RIGHT_CALL) == 0) {
        ep->requests_denied += 1;
        ep = nullptr;
        err = init::HTTP_PERMISSION;
        deny_reason = "endpoint lacks call right";
      } else if ((req.method & ep->methods) == 0) {
        ep->requests_denied += 1;
        ep = nullptr;
        err = init::HTTP_METHOD;
        deny_reason = "method not allowed on endpoint";
      } else if (!path_matches_prefix(req.path, ep->path_prefix)) {
        ep->requests_denied += 1;
        copy_bytes(deny_prefix, ep->path_prefix, sizeof(deny_prefix));
        ep = nullptr;
        err = init::HTTP_PATH;
        deny_reason = "outside allowed prefix";
      } else if (req.req_len > ep->max_req_bytes) {
        ep->requests_denied += 1;
        ep = nullptr;
        err = init::HTTP_TOO_LARGE;
        deny_reason = "request body exceeds endpoint limit";
      } else {
        __atomic_fetch_add(&ep->refcount, uint32_t{1}, __ATOMIC_ACQ_REL);
        slot->ep_ref = ep;
        slot->net_reach = ep->net_reach;
        slot->net_quota = ep->net_quota;
        slot->mem_quota = ep->mem_quota;
        slot->ip = ep->ip;
        slot->port = ep->port;
        slot->has_cred = ep->has_cred;
        slot->max_resp_bytes = ep->max_resp_bytes;
        copy_bytes(slot->host, ep->host, sizeof(slot->host));
        copy_bytes(slot->cred_header, ep->cred_header, sizeof(slot->cred_header));
      }
    }
  }
  if (err != init::HTTP_OK) {
    release_io_slot(slot);
    if (deny_reason != nullptr) {
      log_blocked(mstr, req.path, sizeof(req.path), deny_reason, deny_prefix);
    }
    return err;
  }

  // Build HTTP/1.1 request in slot->tx (including secret credential header).
  size_t tx_len = 0;
  bool built = append_str(slot->tx, sizeof(slot->tx), &tx_len, mstr) &&
               append_str(slot->tx, sizeof(slot->tx), &tx_len, " ") &&
               append_str(slot->tx, sizeof(slot->tx), &tx_len, req.path) &&
               append_str(slot->tx, sizeof(slot->tx), &tx_len, " HTTP/1.1\r\nHost: ") &&
               append_str(slot->tx, sizeof(slot->tx), &tx_len, slot->host) &&
               append_str(slot->tx, sizeof(slot->tx), &tx_len,
                          "\r\nAccept-Encoding: identity\r\nConnection: close\r\n");
  if (built && slot->has_cred != 0) {
    built = append_str(slot->tx, sizeof(slot->tx), &tx_len, slot->cred_header) &&
            append_str(slot->tx, sizeof(slot->tx), &tx_len, "\r\n");
  }
  if (built && req.content_type[0] != '\0') {
    built = append_str(slot->tx, sizeof(slot->tx), &tx_len, "Content-Type: ") &&
            append_str(slot->tx, sizeof(slot->tx), &tx_len, req.content_type) &&
            append_str(slot->tx, sizeof(slot->tx), &tx_len, "\r\n");
  }
  if (built && (req.req_len > 0 || req.method == init::HTTP_METHOD_POST ||
                req.method == init::HTTP_METHOD_PUT)) {
    built = append_str(slot->tx, sizeof(slot->tx), &tx_len, "Content-Length: ") &&
            append_dec(slot->tx, sizeof(slot->tx), &tx_len, req.req_len) &&
            append_str(slot->tx, sizeof(slot->tx), &tx_len, "\r\n");
  }
  built = built && append_str(slot->tx, sizeof(slot->tx), &tx_len, "\r\n");
  if (built && req.req_len > 0) {
    built = append_bytes(slot->tx, sizeof(slot->tx), &tx_len, req_body_cap,
                         req.req_len);
  }
  if (!built) {
    release_ep_ref(ep);
    release_io_slot(slot);
    return init::HTTP_TOO_LARGE;
  }

  Capability sock = invoke<Capability>(
      s_invoke, s_net_connect, slot->net_reach, slot->net_quota,
      uint64_t{slot->ip}, uint64_t{slot->port}, slot->mem_quota);
  if (!sealing::is_sealed_as(OType::NetSocket, sock)) {
    const int64_t nerr = init::cap_error(sock, init::NET_UNREACHABLE);
    release_ep_ref(ep);
    release_io_slot(slot);
    return nerr == init::NET_INVALID ? init::HTTP_INVALID : init::HTTP_NET_ERROR;
  }
  slot->active_sock = sock;

  // Send request.
  size_t sent = 0;
  int64_t io_err = init::HTTP_OK;
  while (sent < tx_len) {
    Capability chunk = capability_and_perms(
        capability_set_bounds(reinterpret_cast<Capability>(slot->tx + sent),
                              tx_len - sent),
        perms::Load);
    const int64_t n =
        invoke<int64_t>(s_invoke, s_net_send, sock, chunk, uint64_t{tx_len - sent});
    if (n <= 0) {
      io_err = n == init::NET_INVALID ? init::HTTP_INVALID : init::HTTP_NET_ERROR;
      break;
    }
    sent += static_cast<size_t>(n);
  }
  // Wipe TX buffer containing the credential header right after send.
  secure_zero(slot->tx, tx_len);

  // Receive response with a capped total deadline across all recv calls.
  uint64_t timeout =
      req.timeout_us > 0 ? uint64_t{req.timeout_us} : DEFAULT_TIMEOUT_US;
  if (timeout > MAX_TIMEOUT_US) timeout = MAX_TIMEOUT_US;
  const uint64_t rx_start = now_us();
  size_t rx_len = 0;
  size_t hdr_end = 0;
  uint32_t status_code = 0;
  bool has_cl = false;
  uint64_t content_length = 0;
  bool chunked = false;
  bool saw_eof = false;

  while (io_err == init::HTTP_OK && rx_len < sizeof(slot->rx)) {
    const uint64_t elapsed = now_us() - rx_start;
    if (elapsed >= timeout) {
      io_err = init::HTTP_NET_ERROR;
      break;
    }
    const uint64_t remaining = timeout - elapsed;
    const size_t avail = sizeof(slot->rx) - rx_len;
    Capability chunk = capability_set_bounds(
        reinterpret_cast<Capability>(slot->rx + rx_len), avail);
    const int64_t n = invoke<int64_t>(s_invoke, s_net_recv, sock, chunk,
                                      uint64_t{avail}, remaining);
    if (n > 0) {
      rx_len += static_cast<size_t>(n);
      if (hdr_end == 0) {
        hdr_end = find_header_end(slot->rx, rx_len);
        if (hdr_end > 0) {
          if (!parse_response_headers(slot->rx, hdr_end, &status_code, &has_cl,
                                      &content_length, &chunked)) {
            io_err = init::HTTP_BAD_RESPONSE;
            break;
          }
          if (req.method == init::HTTP_METHOD_HEAD) break;
          if (has_cl && content_length > slot->max_resp_bytes) {
            io_err = init::HTTP_TOO_LARGE;
            break;
          }
        } else if (rx_len >= RX_HDR_MAX) {
          io_err = init::HTTP_BAD_RESPONSE;
          break;
        }
      }
      if (hdr_end > 0) {
        const size_t body_got = rx_len - hdr_end;
        // Allow small framing headroom for chunked encoding; decoded length
        // is enforced strictly against slot->max_resp_bytes below.
        const size_t wire_limit =
            chunked ? (sizeof(slot->rx) - hdr_end) : slot->max_resp_bytes;
        if (body_got > wire_limit) {
          io_err = init::HTTP_TOO_LARGE;
          break;
        }
        if (has_cl && body_got >= content_length) break;
      }
    } else if (n == 0 || n == init::NET_NOT_CONNECTED) {
      saw_eof = true;
      break;
    } else {
      io_err = n == init::NET_INVALID ? init::HTTP_INVALID : init::HTTP_NET_ERROR;
      break;
    }
  }

  slot->active_sock = nullptr;
  invoke<int64_t>(s_invoke, s_net_close, sock);

  if (io_err == init::HTTP_OK && hdr_end == 0) {
    io_err = init::HTTP_BAD_RESPONSE;
  }

  if (io_err == init::HTTP_OK) {
    size_t body_len = rx_len - hdr_end;
    if (req.method == init::HTTP_METHOD_HEAD) {
      body_len = 0;
    } else if (chunked) {
      if (!decode_chunked_inplace(slot->rx + hdr_end, body_len, &body_len)) {
        io_err = init::HTTP_BAD_RESPONSE;
      }
    } else if (has_cl) {
      if (body_len < content_length) {
        io_err = init::HTTP_BAD_RESPONSE;
      } else if (body_len > content_length) {
        body_len = static_cast<size_t>(content_length);
      }
    } else if (!saw_eof && rx_len == sizeof(slot->rx)) {
      io_err = init::HTTP_TOO_LARGE;
    }
    if (io_err == init::HTTP_OK && body_len > slot->max_resp_bytes) {
      io_err = init::HTTP_TOO_LARGE;
    } else if (io_err == init::HTTP_OK) {
      const size_t copy_len =
          body_len < req.resp_cap ? body_len : static_cast<size_t>(req.resp_cap);
      if (copy_len > 0) {
        copy_bytes(resp_buf_cap, slot->rx + hdr_end, copy_len);
      }
      alignas(16) init::HttpResponse resp;
      resp.status_code = status_code;
      resp.body_len = static_cast<uint32_t>(copy_len);
      resp.total_len =
          static_cast<uint32_t>(has_cl ? content_length : body_len);
      resp.truncated = body_len > copy_len ? 1u : 0u;
      copy_bytes(out_cap, &resp, sizeof(resp));
    }
  }

  slot->ep_ref = nullptr;
  {
    LockScope locked;
    if (locked.taken) {
      if (io_err == init::HTTP_OK) ep->requests_ok += 1;
      else if (io_err == init::HTTP_TOO_LARGE) ep->requests_denied += 1;
    }
  }
  release_ep_ref(ep);
  release_io_slot(slot);
  return io_err;
}

bool publish_entry(Capability* rw, const char* name, const void* fn,
                   size_t slot) {
  Capability entry = mint_entry(s_invoke, rw[SLOT_SYS_SENTRY], s_self, fn);
  if (!capability_is_valid(entry)) return false;
  rw[slot] = entry;
  return publish_name(s_invoke, rw[SLOT_NAMING_PUBLISH], name, entry) ==
         init::NAMING_OK;
}

}  // namespace

SIGNETOS_FAULT_HANDLER compartment_error_handler(::signetos::fault::ErrorState*) {
  const uint64_t me = self_tid();
  if ((__atomic_load_n(&s_lock, __ATOMIC_ACQUIRE) & ~init::LOCK_WAITERS) == me) {
    unlock(s_invoke, s_lock_wake, &s_lock);
  }
  for (size_t i = 0; i < IO_POOL_SLOTS; ++i) {
    if (__atomic_load_n(&s_io_pool[i].owner_tid, __ATOMIC_ACQUIRE) == me) {
      Endpoint* ep = s_io_pool[i].ep_ref;
      Capability sock = s_io_pool[i].active_sock;
      release_io_slot(&s_io_pool[i]);
      if (capability_is_valid(sock)) {
        invoke<int64_t>(s_invoke, s_net_close, sock);
      }
      release_ep_ref(ep);
    }
  }
  return fault::UNWIND;
}

extern "C" int64_t compartment_main(Capability) {
  if (__atomic_exchange_n(&s_init_started, true, __ATOMIC_ACQ_REL)) {
    return s_online ? 0 : -1;
  }
  Capability* rw = rw_table();
  s_self = rw[compartment::SLOT_SELF];
  s_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_vm_alloc = rw[SLOT_SYS_VM_ALLOC];
  s_vm_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  s_uart = rw[SLOT_UART_SENTRY];
  s_lock_wait = rw[SLOT_SCHED_LOCK_WAIT];
  s_lock_wake = rw[SLOT_SCHED_LOCK_WAKE];

  Capability naming_lookup = rw[SLOT_NAMING_LOOKUP];
  if (!sealing::is_sealed_as(OType::Compartment, s_self) ||
      !capability_is_valid(s_invoke) ||
      !is_global_sealed(OType::EntryPoint, s_vm_alloc) ||
      !is_global_sealed(OType::EntryPoint, s_vm_dealloc) ||
      !is_global_sealed(OType::EntryPoint, s_lock_wait) ||
      !is_global_sealed(OType::EntryPoint, s_lock_wake) ||
      !is_global_sealed(OType::EntryPoint, naming_lookup)) {
    return -1;
  }

  s_seal_mint = lookup_name(s_invoke, naming_lookup, "seal.mint");
  s_seal_seal = lookup_name(s_invoke, naming_lookup, "seal.seal");
  s_seal_unseal = lookup_name(s_invoke, naming_lookup, "seal.unseal");
  s_net_derive = lookup_name(s_invoke, naming_lookup, "net.derive");
  s_net_close = lookup_name(s_invoke, naming_lookup, "net.close");
  s_net_connect = lookup_name(s_invoke, naming_lookup, "net.connect");
  s_net_send = lookup_name(s_invoke, naming_lookup, "net.send");
  s_net_recv = lookup_name(s_invoke, naming_lookup, "net.recv");

  if (!is_global_sealed(OType::EntryPoint, s_seal_mint) ||
      !is_global_sealed(OType::EntryPoint, s_seal_seal) ||
      !is_global_sealed(OType::EntryPoint, s_seal_unseal) ||
      !is_global_sealed(OType::EntryPoint, s_net_derive) ||
      !is_global_sealed(OType::EntryPoint, s_net_close) ||
      !is_global_sealed(OType::EntryPoint, s_net_connect) ||
      !is_global_sealed(OType::EntryPoint, s_net_send) ||
      !is_global_sealed(OType::EntryPoint, s_net_recv)) {
    print(s_invoke, s_uart, "[http]     WARNING: missing seal.* or net.*\n");
    return -1;
  }

  Capability rec = capability_set_bounds(
      reinterpret_cast<Capability>(s_type_record), sizeof(s_type_record));
  s_type_key = invoke<Capability>(s_invoke, s_seal_mint, rec);
  if (!is_global_sealed(OType::TypeKey, s_type_key)) {
    print(s_invoke, s_uart, "[http]     WARNING: could not mint TypeKey\n");
    return -1;
  }

  const void* const entries[init::HTTP_CALLS] = {
      reinterpret_cast<const void*>(&http_endpoint_entry),
      reinterpret_cast<const void*>(&http_derive_entry),
      reinterpret_cast<const void*>(&http_close_entry),
      reinterpret_cast<const void*>(&http_stat_entry),
      reinterpret_cast<const void*>(&http_request_entry)};
  for (uint32_t i = 0; i < init::HTTP_CALLS; ++i) {
    if (!publish_entry(rw, init::HTTP_CALL_NAMES[i], entries[i],
                       SLOT_ENTRY_BASE + i)) {
      print(s_invoke, s_uart, "[http]     WARNING: failed to publish http.*\n");
      return -1;
    }
  }
  rw[SLOT_SYS_SENTRY] = nullptr;
  rw[SLOT_NAMING_PUBLISH] = nullptr;
  rw[SLOT_NAMING_LOOKUP] = nullptr;
  s_seal_mint = nullptr;

  s_online = true;
  print(s_invoke, s_uart,
        "[http]     HTTP policy service online: http.* published\n");
  return 0;
}

}  // namespace signetos::user
