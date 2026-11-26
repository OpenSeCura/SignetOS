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
 * agent.cpp - Sandboxed HTTP client with zero raw network access
 *
 * Holds only `http.request` and `http.stat`, plus a single sealed HttpEndpoint
 * handle passed in AppRequest::caps[0]. Cannot open sockets, contact other
 * hosts, use disallowed HTTP methods, escape its path prefix, or read the
 * credential header attached inside the `http` service.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

#define AGENT_MANIFEST(X)                              \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)    \
  M_SERVICE(X, UART_SENTRY, "uart")                    \
  M_SERVICE(X, HTTP_STAT, "http.stat")                 \
  M_SERVICE(X, HTTP_REQUEST, "http.request")

SIGNETOS_MANIFEST(AGENT_MANIFEST, 128 * 1024)

void copy_str(char* dst, size_t cap, const char* src) {
  size_t i = 0;
  for (; i + 1 < cap && src[i] != '\0'; ++i) dst[i] = src[i];
  dst[i] = '\0';
}

void zero_bytes(void* dst, size_t n) {
  auto* p = static_cast<uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) p[i] = 0;
}

bool contains(const char* buf, size_t len, const char* needle) {
  size_t nlen = 0;
  while (needle[nlen] != '\0') ++nlen;
  if (nlen == 0 || nlen > len) return false;
  for (size_t i = 0; i + nlen <= len; ++i) {
    bool match = true;
    for (size_t j = 0; j < nlen; ++j) {
      if (buf[i + j] != needle[j]) { match = false; break; }
    }
    if (match) return true;
  }
  return false;
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("agent")

extern "C" int64_t compartment_main(Capability arg) {
  Capability* rw = rw_table();
  Capability inv = rw[SLOT_SYS_COMP_INVOKE];
  Capability uart = rw[SLOT_UART_SENTRY];
  Capability http_stat = rw[SLOT_HTTP_STAT];
  Capability http_req = rw[SLOT_HTTP_REQUEST];

  if (!capability_is_valid(arg) ||
      capability_get_length(arg) < sizeof(init::AppRequest)) {
    return 1;
  }
  auto* app = static_cast<init::AppRequest*>(arg);
  Capability ep = app->caps[0];
  if (!sealing::is_sealed_as(OType::SealedObject, ep)) {
    print(inv, uart, "[agent]    no HttpEndpoint handle passed\n");
    app->status = 1;
    return 1;
  }

  alignas(16) init::HttpStat st;
  zero_bytes(&st, sizeof(st));
  Capability st_cap = capability_set_bounds(reinterpret_cast<Capability>(&st), sizeof(st));
  if (invoke<int64_t>(inv, http_stat, ep, st_cap) != init::HTTP_OK ||
      st.has_credential != 1) {
    print(inv, uart, "[agent]    http.stat failed\n");
    app->status = 1;
    return 1;
  }

  auto do_req = [&](uint32_t method, const char* path, char* body, size_t cap,
                    init::HttpResponse* out) -> int64_t {
    alignas(16) init::HttpRequest req;
    zero_bytes(&req, sizeof(req));
    req.method = method;
    req.resp_cap = static_cast<uint32_t>(cap);
    copy_str(req.path, sizeof(req.path), path);
    Capability req_cap = capability_and_perms(
        capability_set_bounds(reinterpret_cast<Capability>(&req), sizeof(req)),
        perms::Load);
    Capability resp_cap = cap > 0
        ? capability_set_bounds(reinterpret_cast<Capability>(body), cap)
        : nullptr;
    Capability out_cap = capability_set_bounds(reinterpret_cast<Capability>(out), sizeof(*out));
    return invoke<int64_t>(inv, http_req, ep, req_cap, nullptr, resp_cap, out_cap);
  };

  alignas(16) char body[512];
  alignas(16) init::HttpResponse resp;
  zero_bytes(body, sizeof(body));
  zero_bytes(&resp, sizeof(resp));

  int64_t failed = 0;
  // 1. Allowed read with server-side credential verification.
  const int64_t st_ok = do_req(init::HTTP_METHOD_GET, "/v1/docs/hello", body,
                               sizeof(body), &resp);
  if (st_ok != init::HTTP_OK || resp.status_code != 200 ||
      !contains(body, resp.body_len, "auth=ok")) {
    print(inv, uart, "[agent]    FAIL: allowed GET /v1/docs/hello did not get auth=ok\n");
    ++failed;
  }
  // 2. Disallowed method must be blocked.
  if (do_req(init::HTTP_METHOD_DELETE, "/v1/docs/hello", body, sizeof(body), &resp) !=
      init::HTTP_METHOD) {
    print(inv, uart, "[agent]    FAIL: DELETE was not blocked\n");
    ++failed;
  }
  // 3. Disallowed paths & traversal must be blocked.
  if (do_req(init::HTTP_METHOD_GET, "/v1/admin", body, sizeof(body), &resp) !=
      init::HTTP_PATH) {
    print(inv, uart, "[agent]    FAIL: /v1/admin was not blocked\n");
    ++failed;
  }
  if (do_req(init::HTTP_METHOD_GET, "/v1/docs/../admin", body, sizeof(body), &resp) !=
      init::HTTP_PATH) {
    print(inv, uart, "[agent]    FAIL: path traversal was not blocked\n");
    ++failed;
  }
  if (do_req(init::HTTP_METHOD_GET, "/v1/docs/%2e%2e/admin", body, sizeof(body), &resp) !=
      init::HTTP_PATH) {
    print(inv, uart, "[agent]    FAIL: encoded traversal was not blocked\n");
    ++failed;
  }

  print(inv, uart, failed == 0
      ? "[agent]    PASS: zero net.* handles, credential isolated, policy enforced\n"
      : "[agent]    FAIL\n");
  app->status = failed;
  return failed;
}

}  // namespace signetos::user
