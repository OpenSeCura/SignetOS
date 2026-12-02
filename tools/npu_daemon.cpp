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

// npu_daemon.cpp - Native host accelerator daemon for SignetOS `npu` driver
//
// Listens on a 0600 Unix domain socket connected to QEMU's virtio-serial port
// and serves fixed 256-byte NpuFrame RPCs using `gemma/engine.hpp` compiled
// natively with `-O3 -march=native -fopenmp`. Pure tensor compute only (token
// IDs in -> next token ID out): zero filesystem, network, or tool authority.
//
// PER-SESSION ISOLATION
//   Model weights are read-only and shared; every open session (`session_id`
//   1..NPU_MAX_SESSIONS) owns its own private `keys`, `values`, `logits`,
//   `pos`, and `prefill_buf`. Closing a session (or disconnecting) securely
//   zeroes and frees its KV and logit buffers so no state leaks across
//   compartments or runs.

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "gemma/engine.hpp"

namespace {

// Wire format matching `user/abi.hpp` (NpuFrame).
constexpr uint32_t NPU_WIRE_MAGIC   = 0x55504E53u;  // "SNPU"
constexpr uint32_t NPU_MSG_BYTES    = 256;
constexpr uint32_t NPU_TOK_BATCH    = 54;
constexpr uint32_t NPU_MAX_SESSIONS = 4;

constexpr int32_t  NPU_ERR_BAD_REQ  = -1;
constexpr int32_t  NPU_ERR_INVALID  = -6;
constexpr int32_t  NPU_ERR_NOMEM    = -7;
constexpr int32_t  NPU_ERR_FULL     = -8;

constexpr uint32_t NPU_OP_PING          = 1;
constexpr uint32_t NPU_OP_RESET         = 2;
constexpr uint32_t NPU_OP_PREFILL       = 3;
constexpr uint32_t NPU_OP_SAMPLE        = 4;
constexpr uint32_t NPU_OP_STEP          = 5;
constexpr uint32_t NPU_OP_SESSION_OPEN  = 6;
constexpr uint32_t NPU_OP_SESSION_CLOSE = 7;

constexpr uint32_t NPU_FLAG_FULL = 1u << 0;

struct alignas(16) NpuFrame {
  uint32_t magic;
  uint32_t op;
  uint32_t seq;
  int32_t  status;
  uint32_t session_id;
  uint32_t flags;
  uint32_t count;
  uint32_t pos;
  uint32_t extra;
  uint32_t pad_;
  union {
    uint32_t tokens[NPU_TOK_BATCH];
    struct {
      uint64_t file_bytes;
      uint64_t off_ple;
      uint32_t vocab;
      uint32_t dim;
      uint32_t layers;
      uint32_t first_shared;
      uint32_t layer_bits;
      uint32_t ctx;
    } ping;
    struct {
      uint64_t random;
      float    temperature;
      float    top_p;
      uint32_t top_k;
      uint32_t pad_;
    } sample;
    uint8_t raw[216];
  };
};
static_assert(sizeof(NpuFrame) == NPU_MSG_BYTES);

struct FileSource {
  int fd = -1;
  uint64_t allocated = 0;

  void* alloc(uint64_t bytes) {
    void* memory = nullptr;
    if (posix_memalign(&memory, 16, bytes) != 0) return nullptr;
    memset(memory, 0, bytes);
    allocated += bytes;
    return memory;
  }

  bool read(void* to, uint64_t offset, uint64_t bytes) {
    auto* out = static_cast<char*>(to);
    while (bytes > 0) {
      const ssize_t got = pread(fd, out, bytes, static_cast<off_t>(offset));
      if (got <= 0) return false;
      out += got;
      offset += static_cast<uint64_t>(got);
      bytes -= static_cast<uint64_t>(got);
    }
    return true;
  }
};

void secure_zero(void* p, size_t n) {
  auto* volatile b = static_cast<volatile uint8_t*>(p);
  for (size_t i = 0; i < n; ++i) b[i] = 0;
}

struct SessionState {
  bool active = false;
  uint32_t pos = 0;
  std::vector<float> keys;
  std::vector<float> values;
  std::vector<float> logits;
  std::vector<uint32_t> prefill_buf;

  bool open(uint64_t kv_floats, uint32_t vocab) {
    if (active) return false;
    try {
      keys.assign(static_cast<size_t>(kv_floats), 0.0f);
      values.assign(static_cast<size_t>(kv_floats), 0.0f);
      logits.assign(vocab, 0.0f);
    } catch (...) {
      close();
      return false;
    }
    prefill_buf.clear();
    pos = 0;
    active = true;
    return true;
  }

  void reset() {
    if (!keys.empty()) secure_zero(keys.data(), keys.size() * sizeof(float));
    if (!values.empty()) secure_zero(values.data(), values.size() * sizeof(float));
    if (!logits.empty()) secure_zero(logits.data(), logits.size() * sizeof(float));
    if (!prefill_buf.empty()) {
      secure_zero(prefill_buf.data(), prefill_buf.size() * sizeof(uint32_t));
      prefill_buf.clear();
    }
    pos = 0;
  }

  void close() {
    reset();
    keys.clear();
    keys.shrink_to_fit();
    values.clear();
    values.shrink_to_fit();
    logits.clear();
    logits.shrink_to_fit();
    prefill_buf.shrink_to_fit();
    active = false;
  }
};

bool read_exact(int fd, void* dst, size_t n) {
  auto* p = static_cast<uint8_t*>(dst);
  while (n > 0) {
    ssize_t got = ::read(fd, p, n);
    if (got <= 0) return false;
    p += got;
    n -= static_cast<size_t>(got);
  }
  return true;
}

bool write_exact(int fd, const void* src, size_t n) {
  const auto* p = static_cast<const uint8_t*>(src);
  while (n > 0) {
    ssize_t put = ::write(fd, p, n);
    if (put <= 0) return false;
    p += put;
    n -= static_cast<size_t>(put);
  }
  return true;
}

double seconds() {
  return std::chrono::duration<double>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);
  std::string model_path;
  std::string sock_path;
  uint32_t positions = 1536;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--socket" && i + 1 < argc) {
      sock_path = argv[++i];
    } else if (arg == "-c" && i + 1 < argc) {
      positions = static_cast<uint32_t>(atoi(argv[++i]));
    } else if (model_path.empty()) {
      model_path = arg;
    }
  }
  if (model_path.empty() || sock_path.empty()) {
    fprintf(stderr, "usage: %s MODEL --socket PATH [-c POSITIONS]\n", argv[0]);
    return 2;
  }

  FileSource source;
  source.fd = open(model_path.c_str(), O_RDONLY);
  static gemma::Engine engine;
  if (source.fd < 0 || !source.read(&engine.hdr, 0, sizeof(engine.hdr)) ||
      !gemma::Engine::header_ok(engine.hdr)) {
    fprintf(stderr, "[npu-host] bad model file: %s\n", model_path.c_str());
    return 1;
  }

  const double t0 = seconds();
  if (engine.load(source, positions) != gemma::LoadError::None) {
    fprintf(stderr, "[npu-host] failed to load %s\n", model_path.c_str());
    return 1;
  }
  const uint64_t kv_floats = engine.kv_total_floats();
  const uint32_t vocab = engine.hdr.vocab;

  fprintf(stderr,
          "[npu-host] ready: %s (%u layers, %u positions, up to %u isolated "
          "sessions, loaded in %.1f s)\n",
          model_path.c_str(), engine.hdr.layers, engine.ctx, NPU_MAX_SESSIONS,
          seconds() - t0);
  fflush(stderr);

  unlink(sock_path.c_str());
  int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    perror("socket");
    return 1;
  }
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  if (sock_path.size() >= sizeof(addr.sun_path)) {
    fprintf(stderr, "[npu-host] socket path too long\n");
    return 1;
  }
  strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
  if (bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr),
           sizeof(addr)) != 0 ||
      chmod(sock_path.c_str(), 0600) != 0 ||
      listen(listen_fd, 4) != 0) {
    perror("bind/chmod/listen");
    close(listen_fd);
    return 1;
  }

  SessionState sessions[NPU_MAX_SESSIONS];
  auto get_session = [&](uint32_t sid) -> SessionState* {
    if (sid == 0 || sid > NPU_MAX_SESSIONS) return nullptr;
    SessionState& s = sessions[sid - 1];
    return s.active ? &s : nullptr;
  };

  for (;;) {
    int client_fd = accept(listen_fd, nullptr, nullptr);
    if (client_fd < 0) break;

    NpuFrame req{}, resp{};
    while (read_exact(client_fd, &req, sizeof(req))) {
      memset(&resp, 0, sizeof(resp));
      resp.magic = NPU_WIRE_MAGIC;
      resp.op = req.op;
      resp.seq = req.seq;

      if (req.magic != NPU_WIRE_MAGIC) {
        resp.status = NPU_ERR_BAD_REQ;
      } else if (req.op == NPU_OP_SESSION_OPEN) {
        uint32_t assigned = 0;
        for (uint32_t i = 0; i < NPU_MAX_SESSIONS; ++i) {
          if (!sessions[i].active) {
            if (!sessions[i].open(kv_floats, vocab)) {
              resp.status = NPU_ERR_NOMEM;
              assigned = UINT32_MAX;
            } else {
              assigned = i + 1;
              resp.status = 0;
              resp.session_id = assigned;
            }
            break;
          }
        }
        if (assigned == 0) resp.status = NPU_ERR_FULL;
      } else if (req.op == NPU_OP_SESSION_CLOSE) {
        SessionState* s = get_session(req.session_id);
        if (s == nullptr) {
          resp.status = NPU_ERR_INVALID;
        } else {
          s->close();
          resp.status = 0;
        }
      } else {
        SessionState* s = get_session(req.session_id);
        if (s == nullptr) {
          resp.status = NPU_ERR_INVALID;
        } else if (req.op == NPU_OP_PING) {
          resp.status = 0;
          resp.pos = s->pos;
          resp.ping.file_bytes = engine.hdr.file_bytes;
          resp.ping.off_ple = engine.hdr.off_ple;
          resp.ping.vocab = engine.hdr.vocab;
          resp.ping.dim = engine.hdr.dim;
          resp.ping.layers = engine.hdr.layers;
          resp.ping.first_shared = engine.hdr.first_shared;
          resp.ping.layer_bits = engine.hdr.layer_bits;
          resp.ping.ctx = engine.ctx;
        } else if (req.op == NPU_OP_RESET) {
          s->reset();
          resp.status = 0;
          resp.pos = s->pos;
        } else if (req.op == NPU_OP_PREFILL) {
          const uint32_t n =
              req.count > NPU_TOK_BATCH ? NPU_TOK_BATCH : req.count;
          for (uint32_t i = 0; i < n; ++i) {
            s->prefill_buf.push_back(req.tokens[i]);
          }
          if ((req.flags & NPU_FLAG_FULL) == 0) {
            resp.status = 0;
            resp.pos = s->pos;
          } else {
            engine.bind_session(s->keys.data(), s->values.data(),
                                s->logits.data(), s->pos);
            const uint32_t total = static_cast<uint32_t>(s->prefill_buf.size());
            gemma::Step st = gemma::Step::Ok;
            for (uint32_t i = 0; i < total; ++i) {
              st = engine.step(source, s->prefill_buf[i], i + 1 == total);
              if (st != gemma::Step::Ok) break;
            }
            s->pos = engine.pos;
            secure_zero(s->prefill_buf.data(),
                        s->prefill_buf.size() * sizeof(uint32_t));
            s->prefill_buf.clear();
            resp.status = static_cast<int32_t>(st);
            resp.pos = s->pos;
          }
        } else if (req.op == NPU_OP_SAMPLE) {
          engine.bind_session(s->keys.data(), s->values.data(),
                              s->logits.data(), s->pos);
          gemma::Sampling how;
          how.temperature = req.sample.temperature;
          how.top_p = req.sample.top_p;
          how.top_k = req.sample.top_k;
          how.random = req.sample.random;
          const uint32_t tok = engine.sample(how);
          resp.status = 0;
          resp.count = tok;
          resp.sample.random = how.random;
        } else if (req.op == NPU_OP_STEP) {
          engine.bind_session(s->keys.data(), s->values.data(),
                              s->logits.data(), s->pos);
          const bool full = (req.flags & NPU_FLAG_FULL) != 0;
          const gemma::Step st = engine.step(source, req.count, full);
          s->pos = engine.pos;
          resp.status = static_cast<int32_t>(st);
          resp.pos = s->pos;
        } else {
          resp.status = NPU_ERR_BAD_REQ;
        }
      }

      if (!write_exact(client_fd, &resp, sizeof(resp))) break;
    }
    for (uint32_t i = 0; i < NPU_MAX_SESSIONS; ++i) {
      if (sessions[i].active) sessions[i].close();
    }
    close(client_fd);
  }

  close(listen_fd);
  unlink(sock_path.c_str());
  return 0;
}
