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

// gemma_host.cpp - The model code of external/apps/gemma, run on the host
//
//     g++ -O2 -std=c++20 -Iexternal/apps tools/gemma_host.cpp -o gemma_host
//     gemma_host MODEL [-n TOKENS] [-t TEMPERATURE] [-k TOP_K] [-s SEED]
//                [-c POSITIONS] [--scratch DIR] [--file PATH]
//                [--http http://HOST[:PORT][/PREFIX]]
//                [--math] [--tokens] [--kernel] PROMPT...
//
// The same engine, tokenizer and chat code as the SignetOS program
// (external/apps/gemma.cpp), with the host's file and memory behind them: a
// way to try a converted model (tools/gemma_convert.py), and changes to the
// model code and tool calling, at native speed.

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "gemma/chat.hpp"

namespace {

struct FileSource {
  int fd = -1;
  uint64_t allocated = 0;

  void* alloc(uint64_t bytes) {
    void* memory = nullptr;
    if (posix_memalign(&memory, 16, bytes) != 0) {
      return nullptr;
    }
    memset(memory, 0, bytes);
    allocated += bytes;
    return memory;
  }

  bool read(void* to, uint64_t offset, uint64_t bytes) {
    auto* out = static_cast<char*>(to);
    while (bytes > 0) {
      const ssize_t got = pread(fd, out, bytes, static_cast<off_t>(offset));
      if (got <= 0) {
        return false;
      }
      out += got;
      offset += static_cast<uint64_t>(got);
      bytes -= static_cast<uint64_t>(got);
    }
    return true;
  }
};

struct Console {
  void prefill(uint32_t, uint32_t) {}
  void text(const uint8_t* bytes, uint32_t n) {
    fwrite(bytes, 1, n, stdout);
    fflush(stdout);
  }
};

// Host mirror of the SignetOS confined Workspace for testing Gemma 4 tool
// calling at native speed.
struct HostWorkspace {
  std::string scratch_dir;
  std::string file_path;  // read-only
  std::string http_host;
  uint16_t http_port = 80;
  std::string http_prefix;

  bool has_http() const { return !http_host.empty() && !http_prefix.empty(); }

  bool set_http(const std::string& url) {
    if (url.rfind("http://", 0) != 0) return false;
    std::string rest = url.substr(7);
    size_t slash = rest.find('/');
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    http_prefix = slash == std::string::npos ? "/" : rest.substr(slash);
    size_t colon = authority.find(':');
    if (colon == std::string::npos) {
      http_host = authority;
      http_port = 80;
    } else {
      http_host = authority.substr(0, colon);
      http_port = static_cast<uint16_t>(atoi(authority.substr(colon + 1).c_str()));
    }
    return !http_host.empty() && http_port > 0;
  }

  static bool prefix_matches(const std::string& path, const std::string& pfx) {
    if (pfx == "/") return !path.empty() && path[0] == '/';
    if (path.rfind(pfx, 0) != 0) return false;
    if (pfx.back() == '/') return true;
    return path.size() == pfx.size() || path[pfx.size()] == '/' ||
           path[pfx.size()] == '?';
  }

  std::string do_http_get(const std::string& raw_path) {
    if (!has_http()) return "error: no HTTP endpoint granted";
    std::string path = raw_path.empty() ? http_prefix
                       : raw_path[0] == '?' ? (http_prefix + raw_path)
                                            : raw_path;
    // Encode spaces after '?' as %20.
    size_t qpos = path.find('?');
    if (qpos != std::string::npos) {
      std::string enc = path.substr(0, qpos);
      for (size_t i = qpos; i < path.size(); ++i) {
        if (path[i] == ' ') enc += "%20";
        else enc.push_back(path[i]);
      }
      path = enc;
    }
    if (!prefix_matches(path, http_prefix) || path.find("..") != std::string::npos ||
        path.find('\r') != std::string::npos || path.find('\n') != std::string::npos) {
      return "error: path not allowed";
    }
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string port_s = std::to_string(http_port);
    if (getaddrinfo(http_host.c_str(), port_s.c_str(), &hints, &res) != 0 ||
        res == nullptr) {
      return "error: network error";
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
      if (fd >= 0) close(fd);
      freeaddrinfo(res);
      return "error: network error";
    }
    freeaddrinfo(res);
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + http_host +
                      "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";
    if (send(fd, req.data(), req.size(), 0) < 0) {
      close(fd);
      return "error: network error";
    }
    std::string raw;
    char buf[1024];
    ssize_t n = 0;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0 && raw.size() < 16384) {
      raw.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos || raw.size() < 12) return "error: bad response";
    std::string status = raw.substr(9, 3);
    std::string body = raw.substr(sep + 4);
    if (body.size() > 2048) body.resize(2048);
    if (status == "200" && !body.empty()) return body;
    return "HTTP " + status + (body.empty() ? " (empty)" : "\n" + body);
  }

  static bool rel_ok(const std::string& rel) {
    if (rel.empty() || rel[0] == '/') return false;
    size_t i = 0;
    while (i < rel.size()) {
      size_t j = rel.find('/', i);
      if (j == std::string::npos) j = rel.size();
      const std::string seg = rel.substr(i, j - i);
      if (seg.empty() || seg == "." || seg == "..") return false;
      if (j == rel.size()) break;
      i = j + 1;
      if (i == rel.size()) return false;
    }
    return true;
  }

  uint32_t ret(const std::string& s, char* out, uint32_t cap) {
    const uint32_t n =
        s.size() < cap ? static_cast<uint32_t>(s.size()) : cap;
    memcpy(out, s.data(), n);
    out[n] = '\0';
    fprintf(stderr, "[host-tool] -> %s\n", out);
    return n;
  }

  uint32_t call(const gemma::ToolCall& tc, char* out, uint32_t cap) {
    namespace fs = std::filesystem;
    fprintf(stderr, "\n[host-tool] %s(", tc.name);
    for (uint32_t i = 0; i < tc.arg_count; ++i) {
      fprintf(stderr, "%s%s=%s", i ? ", " : "", tc.args[i].key,
              tc.args[i].value);
    }
    fprintf(stderr, ")\n");

    const std::string name = tc.name;
    const char* p = tc.find("path");
    const std::string path = p ? p : "";

    if (name == "fs_list") {
      if (path.empty()) {
        std::string res = "scratch/ (rac)\n";
        if (!file_path.empty()) res += "file (r--)\n";
        return ret(res, out, cap);
      }
      if (path == "scratch" || path.rfind("scratch/", 0) == 0) {
        std::string rel = path.size() > 8 ? path.substr(8) : "";
        if (!rel.empty() && !rel_ok(rel)) return ret("error: bad path", out, cap);
        fs::path target = rel.empty() ? fs::path(scratch_dir)
                                      : fs::path(scratch_dir) / rel;
        if (!fs::is_directory(target)) return ret("error: not found", out, cap);
        std::string res;
        for (const auto& e : fs::directory_iterator(target)) {
          res += e.path().filename().string();
          res += e.is_directory() ? "/\n" : "\n";
        }
        if (res.empty()) res = "(empty)";
        return ret(res, out, cap);
      }
      return ret("error: no access to '" + path + "'", out, cap);
    }
    if (name == "fs_read") {
      fs::path target;
      if (path == "file" && !file_path.empty()) {
        target = file_path;
      } else if (path.rfind("scratch/", 0) == 0 && rel_ok(path.substr(8))) {
        target = fs::path(scratch_dir) / path.substr(8);
      } else {
        return ret("error: no access to '" + path + "'", out, cap);
      }
      std::ifstream in(target, std::ios::binary);
      if (!in) return ret("error: not found", out, cap);
      std::string data((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
      if (data.size() > 2048) data.resize(2048);
      return ret(data, out, cap);
    }
    if (name == "fs_write") {
      if (path.rfind("scratch/", 0) != 0 || !rel_ok(path.substr(8))) {
        return ret("error: permission denied", out, cap);
      }
      const char* c = tc.find("content");
      std::string content = c ? c : "";
      fs::path target = fs::path(scratch_dir) / path.substr(8);
      std::ofstream f(target, std::ios::binary | std::ios::trunc);
      if (!f) return ret("error: cannot write", out, cap);
      f.write(content.data(), static_cast<std::streamsize>(content.size()));
      return ret("wrote " + std::to_string(content.size()) + " bytes to " +
                     path,
                 out, cap);
    }
    if (name == "fs_remove") {
      if (path.rfind("scratch/", 0) != 0 || !rel_ok(path.substr(8))) {
        return ret("error: permission denied", out, cap);
      }
      fs::path target = fs::path(scratch_dir) / path.substr(8);
      std::error_code ec;
      if (!fs::remove(target, ec)) return ret("error: not found", out, cap);
      return ret("removed " + path, out, cap);
    }
    if (name == "http_list") {
      if (!has_http()) return ret("(no HTTP endpoints granted)", out, cap);
      return ret("http: GET http://" + http_host + ":" +
                     std::to_string(http_port) + http_prefix + "\n",
                 out, cap);
    }
    if (name == "http_get") {
      return ret(do_http_get(path), out, cap);
    }
    return ret("error: unknown tool", out, cap);
  }
};

double seconds() {
  return std::chrono::duration<double>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// fmath.hpp against libm: the largest error of each function over its range.
int check_math() {
  double worst_exp = 0, worst_log = 0, worst_tanh = 0, worst_sin = 0;
  for (double x = -50; x <= 50; x += 0.0137) {
    worst_exp = std::fmax(worst_exp,
                          std::fabs(gemma::exp_d(x) / std::exp(x) - 1));
    worst_tanh = std::fmax(worst_tanh,
                           std::fabs(gemma::tanh_d(x) - std::tanh(x)));
  }
  for (double x = 1e-6; x <= 2e6; x *= 1.0173) {
    worst_log = std::fmax(worst_log, std::fabs(gemma::log_d(x) - std::log(x)));
  }
  for (double x = 0; x <= 140000; x += 0.7391) {
    double s = 0, c = 0;
    gemma::sincos_d(x, &s, &c);
    worst_sin = std::fmax(worst_sin, std::fabs(s - std::sin(x)));
    worst_sin = std::fmax(worst_sin, std::fabs(c - std::cos(x)));
  }
  const float root = gemma::sqrt_f(2.0f);
  printf("exp: relative error %.3g\nlog: error %.3g\ntanh: error %.3g\n"
         "sin, cos: error %.3g\nsqrt(2) = %.9g\n",
         worst_exp, worst_log, worst_tanh, worst_sin, root);
  const bool ok = worst_exp < 1e-12 && worst_log < 1e-12 &&
                  worst_tanh < 1e-12 && worst_sin < 1e-9 &&
                  std::fabs(root - 1.41421356f) < 1e-6;
  printf("%s\n", ok ? "math ok" : "MATH FAILED");
  return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  uint32_t max_new = 128;
  uint32_t positions = 1536;
  bool tokens_only = false;
  bool check_kernel = false;
  bool fs_grant = false;
  bool http_grant = false;
  bool http_post = false;
  bool force_tools = false;
  std::string dir_rights;
  std::string file_rights;
  std::string http_prefix_override;
  std::string http_methods = "GET";
  gemma::Sampling how;
  HostWorkspace workspace;
  std::vector<std::string> prompts;
  const char* path = nullptr;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--math") {
      return check_math();
    } else if (arg == "--tokens") {
      tokens_only = true;
    } else if (arg == "--kernel") {
      check_kernel = true;
    } else if (arg == "--fs-grant") {
      fs_grant = true;
      force_tools = true;
    } else if (arg == "--http-grant") {
      http_grant = true;
      force_tools = true;
    } else if (arg == "--http-post") {
      http_post = true;
      force_tools = true;
    } else if (arg == "--tools") {
      force_tools = true;
    } else if (arg == "--dir-rights" && i + 1 < argc) {
      dir_rights = argv[++i];
      force_tools = true;
    } else if (arg == "--file-rights" && i + 1 < argc) {
      file_rights = argv[++i];
      force_tools = true;
    } else if (arg == "--http-prefix" && i + 1 < argc) {
      http_prefix_override = argv[++i];
      force_tools = true;
    } else if (arg == "--http-methods" && i + 1 < argc) {
      http_methods = argv[++i];
      force_tools = true;
    } else if (arg == "--scratch" && i + 1 < argc) {
      workspace.scratch_dir = argv[++i];
    } else if (arg == "--file" && i + 1 < argc) {
      workspace.file_path = argv[++i];
    } else if (arg == "--http" && i + 1 < argc) {
      if (!workspace.set_http(argv[++i])) {
        fprintf(stderr, "bad --http URL (expected http://host[:port][/prefix])\n");
        return 2;
      }
    } else if (arg == "-n" && i + 1 < argc) {
      max_new = static_cast<uint32_t>(atoi(argv[++i]));
    } else if (arg == "-t" && i + 1 < argc) {
      how.temperature = static_cast<float>(atof(argv[++i]));
    } else if (arg == "-k" && i + 1 < argc) {
      how.top_k = static_cast<uint32_t>(atoi(argv[++i]));
    } else if (arg == "-s" && i + 1 < argc) {
      how.random = strtoull(argv[++i], nullptr, 10) * 2 + 1;
    } else if (arg == "-c" && i + 1 < argc) {
      positions = static_cast<uint32_t>(atoi(argv[++i]));
    } else if (path == nullptr) {
      path = argv[i];
    } else {
      prompts.push_back(arg);
    }
  }
  if (path == nullptr) {
    fprintf(stderr, "usage: %s MODEL [-n TOKENS] [-t TEMPERATURE] [-k TOP_K] "
                    "[-s SEED] [-c POSITIONS] [--scratch DIR] [--file PATH] "
                    "[--http URL] [--save-kv PATH] [--kv PATH] "
                    "[--math] [--tokens] [--kernel] PROMPT...\n",
            argv[0]);
    return 2;
  }

  FileSource source;
  source.fd = open(path, O_RDONLY);
  static gemma::Engine engine;
  static gemma::Tokenizer tokenizer;
  static gemma::Chat chat;
  if (source.fd < 0 ||
      !source.read(&engine.hdr, 0, sizeof(engine.hdr)) ||
      !gemma::Engine::header_ok(engine.hdr)) {
    fprintf(stderr, "%s: not a model file\n", path);
    return 1;
  }
  const double started = seconds();
  const gemma::LoadError error = engine.load(source, positions);
  if (error != gemma::LoadError::None) {
    fprintf(stderr, "%s: load failed (%u)\n", path,
            static_cast<unsigned>(error));
    return 1;
  }
  tokenizer.attach(&engine);
  chat.attach(&engine, &tokenizer);
  const std::string eff_http_prefix =
      !http_prefix_override.empty() ? http_prefix_override : workspace.http_prefix;
  const bool have_http = !eff_http_prefix.empty() || http_grant;
  const bool use_tools = force_tools || !workspace.scratch_dir.empty() || have_http;
  std::string sys_prompt;
  if (use_tools) {
    gemma::ToolDecl tools[gemma::Chat::TOOLS_MAX] = {};
    uint32_t nt = 0;
    tools[nt++] = {"fs_list", "List roots or dir entries.",
                   {{"path", "Dir path or empty", false}}, 1};
    tools[nt++] = {"fs_read", "Read a file.",
                   {{"path", "File path", true}}, 1};
    tools[nt++] = {"fs_write", "Write text to a file.",
                   {{"path", "File path", true}, {"content", "Text", true}}, 2};
    tools[nt++] = {"fs_remove", "Delete a file.",
                   {{"path", "File path", true}}, 1};
    if (fs_grant) {
      tools[nt++] = {"fs_request", "Ask user for a /home file.",
                     {{"path", "Filename under /home (e.g. notes.txt)", true},
                      {"mode", "read or write", false}}, 2};
    }
    if (have_http) {
      if (eff_http_prefix.empty()) {
        tools[nt++] = {"http_list", "List HTTP endpoints.", {}, 0};
      }
      tools[nt++] = {"http_get", "HTTP GET from granted endpoint.",
                     {{"path", "URL path/query", true},
                      {"endpoint", "Endpoint name", false}}, 2};
      if (http_post) {
        tools[nt++] = {"http_post", "HTTP POST to granted endpoint.",
                       {{"path", "URL path", true}, {"body", "Body", true}}, 2};
      }
      if (http_grant) {
        tools[nt++] = {"http_grant", "Ask user for HTTP access.",
                       {{"host", "Host", true},
                        {"path_prefix", "Path prefix", true},
                        {"port", "Port", false},
                        {"methods", "Methods", false}}, 4};
      }
    }
    sys_prompt = "Confined SignetOS assistant. Writable: scratch/";
    if (!dir_rights.empty()) {
      sys_prompt += ", dir/(" + dir_rights + ")";
    }
    if (!file_rights.empty()) {
      sys_prompt += ", file(" + file_rights + ")";
    } else if (!workspace.file_path.empty()) {
      sys_prompt += ", file(r--)";
    }
    sys_prompt += ". ";
    if (!eff_http_prefix.empty()) {
      sys_prompt += "HTTP 'http': " + http_methods + " " + eff_http_prefix +
                    " (use http_get with " + eff_http_prefix + "?q=topic). ";
    }
    chat.set_tools(sys_prompt.c_str(), tools, nt);
  }
  fprintf(stderr,
          "[%u layers, %u wide, %u pieces, %u-bit layers; %.0f MiB in memory "
          "(estimate %.0f), %u positions; tools=%s; loaded in %.1f s]\n",
          engine.hdr.layers, engine.hdr.dim, engine.hdr.vocab,
          engine.hdr.layer_bits,
          source.allocated / 1048576.0,
          gemma::Engine::memory_bytes(engine.hdr, engine.ctx) / 1048576.0,
          engine.ctx,
          !use_tools ? "off" : (chat.has_native_tools() ? "native" : "fallback"),
          seconds() - started);

  if (check_kernel) {
    const double error = engine.kernel_error();
    printf("kernel: largest difference %.3g of the largest result: %s\n", error,
           error < 1e-5 ? "ok" : "KERNEL FAILED");
    if (!(error < 1e-5)) {
      return 1;
    }
  }

  Console console;
  for (const std::string& prompt : prompts) {
    if (tokens_only) {
      static uint32_t ids[4096];
      const uint32_t n = tokenizer.encode(
          prompt.c_str(), static_cast<uint32_t>(prompt.size()), ids, 4096);
      printf("%u:", n);
      for (uint32_t i = 0; i < n && i < 4096; ++i) {
        printf(" %u", ids[i]);
      }
      printf("\n");
      continue;
    }
    const double t0 = seconds();
    printf("> %s\n", prompt.c_str());
    const gemma::Reply reply =
        use_tools
            ? chat.turn(source, console, workspace, prompt.c_str(),
                        static_cast<uint32_t>(prompt.size()), max_new, how)
            : chat.turn(source, console, prompt.c_str(),
                        static_cast<uint32_t>(prompt.size()), max_new, how);
    const double elapsed = seconds() - t0;
    printf("\n");
    fprintf(stderr,
            "[%u prompt tokens, %u reply tokens, %u tool calls, %.1f s%s%s]\n",
            reply.prompt_tokens, reply.reply_tokens, reply.tool_calls, elapsed,
            reply.ended ? "" : ", cut short",
            reply.status == gemma::Step::Ok ? "" : ", stopped by an error");
  }
  return 0;
}
