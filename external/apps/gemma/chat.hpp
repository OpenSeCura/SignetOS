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

// chat.hpp - A conversation with the model: turns in, replies and tool calls out
//
// Gemma 4's chat format, as its chat template writes it for plain text with
// thinking off (and optional native tool calling):
//
//     <bos><|turn>system
//     {system}<|tool>declaration:...<tool|><turn|>
//     <|turn>user
//     {text}<turn|>
//     <|turn>model
//     <|channel>thought
//     <channel|><|tool_call>call:name{arg:<|"|>val<|"|>}<tool_call|>
//     <|tool_response>response:name{result:<|"|>...<|"|>}<tool_response|>
//     {reply}<turn|>
//
// The control tokens are put in by id; the text between them is encoded
// (tokenizer.hpp), so nothing a user types or a file contains can forge a
// control token. `turn` feeds one user turn, executes any tool calls through
// a HANDLER, and writes the reply to a SINK as it is generated:
//
//     void prefill(uint32_t done, uint32_t total)   prompt tokens taken in
//     void text(const uint8_t* bytes, uint32_t n)   the next part of the reply
//
// When a model lacks Gemma 4's native tool tokens (e.g. Gemma 3 270M), tools
// fall back to a compact text instruction inside the first user turn and
// `CALL: name{...}` line parsing.
//
// The positions add up over the turns of a conversation; `reset` starts a
// new one.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "engine.hpp"
#include "tokenizer.hpp"

namespace gemma {

struct Reply {
  uint32_t prompt_tokens = 0;
  uint32_t reply_tokens = 0;
  uint32_t tool_calls = 0;
  Step status = Step::Ok;  // not Ok: the turn stopped early
  bool too_long = false;   // the text was refused: longer than a turn may be
  bool ended = false;      // the model ended its reply itself
};

struct ToolParam {
  const char* name = nullptr;
  const char* description = nullptr;
  bool required = true;
};

struct ToolDecl {
  static constexpr uint32_t PARAMS_MAX = 4;
  const char* name = nullptr;
  const char* description = nullptr;
  ToolParam params[PARAMS_MAX] = {};
  uint32_t param_count = 0;
};

struct ToolArg {
  static constexpr uint32_t KEY_MAX = 32;
  static constexpr uint32_t VAL_MAX = 2048;
  char key[KEY_MAX] = {};
  char value[VAL_MAX] = {};
  uint32_t value_len = 0;
};

struct ToolCall {
  static constexpr uint32_t NAME_MAX = 48;
  static constexpr uint32_t ARGS_MAX = 4;
  char name[NAME_MAX] = {};
  ToolArg args[ARGS_MAX] = {};
  uint32_t arg_count = 0;

  const char* find(const char* key, uint32_t* out_len = nullptr) const {
    for (uint32_t i = 0; i < arg_count; ++i) {
      const char* a = args[i].key;
      const char* b = key;
      while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
      }
      if (*a == *b) {
        if (out_len != nullptr) {
          *out_len = args[i].value_len;
        }
        return args[i].value;
      }
    }
    if (out_len != nullptr) {
      *out_len = 0;
    }
    return nullptr;
  }
};

struct NoTools {
  uint32_t call(const ToolCall&, char* out, uint32_t cap) {
    if (cap > 0) {
      out[0] = '\0';
    }
    return 0;
  }
};

class Chat {
 public:
  // The longest text of one turn, in bytes.
  static constexpr uint32_t TURN_MAX = 1024;
  static constexpr uint32_t TOOLS_MAX = 10;
  static constexpr uint32_t TOOL_ROUNDS_MAX = 6;
  static constexpr uint32_t TOOL_RESULT_MAX = 2560;

  void attach(Engine* engine, Tokenizer* tokenizer) {
    engine_ = engine;
    tokenizer_ = tokenizer;
    open_ = false;
    tok_tool_start_ = tokenizer_->find_control("<|tool>");
    tok_tool_end_ = tokenizer_->find_control("<tool|>");
    tok_call_start_ = tokenizer_->find_control("<|tool_call>");
    tok_call_end_ = tokenizer_->find_control("<tool_call|>");
    tok_resp_start_ = tokenizer_->find_control("<|tool_response>");
    tok_resp_end_ = tokenizer_->find_control("<tool_response|>");
    tok_quote_ = tokenizer_->find_control("<|\"|>");
    tok_chan_start_ = tokenizer_->find_control("<|channel>");
    tok_chan_end_ = tokenizer_->find_control("<channel|>");
  }

  bool has_native_tools() const {
    return tok_tool_start_ != NO_TOKEN && tok_tool_end_ != NO_TOKEN &&
           tok_call_start_ != NO_TOKEN && tok_call_end_ != NO_TOKEN &&
           tok_resp_start_ != NO_TOKEN && tok_resp_end_ != NO_TOKEN &&
           tok_quote_ != NO_TOKEN;
  }

  void set_tools(const char* system_prompt, const ToolDecl* tools,
                 uint32_t count) {
    system_prompt_ = system_prompt;
    tool_count_ = count > TOOLS_MAX ? TOOLS_MAX : count;
    for (uint32_t i = 0; i < tool_count_; ++i) {
      tools_[i] = tools[i];
    }
  }

  void reset() {
    engine_->reset();
    open_ = false;
  }

  // One turn without tools.
  template <typename Source, typename Sink>
  Reply turn(Source& source, Sink& sink, const char* text, uint32_t length,
             uint32_t max_new, Sampling& how) {
    NoTools none;
    return turn(source, sink, none, text, length, max_new, how);
  }

  // One turn with optional tool calling: `text` from the user, then up to
  // `max_new` tokens of model generation (executing tool calls via `handler`
  // up to TOOL_ROUNDS_MAX times).
  template <typename Source, typename Sink, typename Handler>
  Reply turn(Source& source, Sink& sink, Handler& handler, const char* text,
             uint32_t length, uint32_t max_new, Sampling& how) {
    Engine& e = *engine_;
    Reply reply;
    while (length > 0 && is_blank(text[0])) {
      ++text;
      --length;
    }
    while (length > 0 && is_blank(text[length - 1])) {
      --length;
    }
    if (length > TURN_MAX) {
      reply.too_long = true;
      return reply;
    }

    const bool native = has_native_tools() && tool_count_ > 0;
    const bool fallback = !has_native_tools() && tool_count_ > 0;

    uint32_t count = 0;
    if (e.pos == 0) {
      push_tok(count, e.hdr.tok_bos);
      if (native) {
        emit_native_system(count);
      }
    }
    if (open_) {
      push_tok(count, e.hdr.tok_turn_end);
      count += encode_text("\n", 1, count);
    }
    push_tok(count, e.hdr.tok_turn_start);
    if (e.pos == 0 && fallback) {
      emit_fallback_user(count, text, length);
    } else {
      count += encode_user(text, length, count);
    }
    push_tok(count, e.hdr.tok_turn_end);
    count += encode_text("\n", 1, count);
    push_tok(count, e.hdr.tok_turn_start);
    count += encode_text("model\n", 6, count);
    // For Gemma 4 with thinking off, empty thought channel primes direct output
    // and tool calls as in the official template.
    if (native && tok_chan_start_ != NO_TOKEN && tok_chan_end_ != NO_TOKEN) {
      push_tok(count, tok_chan_start_);
      count += encode_text("thought\n", 8, count);
      push_tok(count, tok_chan_end_);
    }
    reply.prompt_tokens = count;

    if (!prefill_tokens(source, sink, count, &reply)) {
      return reply;
    }
    open_ = true;

    bool in_thought = false;
    bool in_call = false;
    uint32_t call_len = 0;
    uint32_t fallback_len = 0;

    while (reply.reply_tokens < max_new) {
      const uint32_t token = e.sample(how);
      if (e.is_stop(token)) {
        // Flush any buffered fallback line before ending.
        if (fallback && fallback_len > 0) {
          if (try_fallback_tool(source, sink, handler, fallback_len, &reply)) {
            fallback_len = 0;
            continue;
          }
          sink.text(reinterpret_cast<const uint8_t*>(call_buf_), fallback_len);
          fallback_len = 0;
        }
        reply.ended = true;
        break;
      }

      if (native && token == tok_chan_start_) {
        in_thought = true;
      } else if (native && token == tok_chan_end_) {
        in_thought = false;
      } else if (native && token == tok_call_start_) {
        in_call = true;
        call_len = 0;
      } else if (native && token == tok_call_end_ && in_call) {
        in_call = false;
        reply.reply_tokens += 1;
        reply.status = e.step(source, token, false);
        if (reply.status != Step::Ok) {
          break;
        }
        call_buf_[call_len] = '\0';
        if (reply.tool_calls >= TOOL_ROUNDS_MAX) {
          break;
        }
        if (!run_native_tool(source, sink, handler, call_len, &reply)) {
          break;
        }
        continue;
      } else if (in_call) {
        append_call_token(token, &call_len);
      } else if (!in_thought) {
        if (fallback) {
          append_fallback_token(sink, token, &fallback_len);
          if (fallback_len > 0 && call_buf_[fallback_len - 1] == '\n') {
            if (try_fallback_tool(source, sink, handler, fallback_len,
                                  &reply)) {
              fallback_len = 0;
              continue;
            }
            sink.text(reinterpret_cast<const uint8_t*>(call_buf_),
                      fallback_len);
            fallback_len = 0;
          }
        } else {
          write(sink, token);
        }
      }

      reply.reply_tokens += 1;
      reply.status = e.step(source, token, true);
      if (reply.status != Step::Ok) {
        break;
      }
    }
    return reply;
  }

 private:
  static constexpr uint32_t TOKENS_MAX = 4096;
  static constexpr uint32_t CALL_BUF_MAX = 2560;
  static constexpr char QUOTE_SENTINEL = '\x01';

  Engine* engine_ = nullptr;
  Tokenizer* tokenizer_ = nullptr;
  bool open_ = false;

  uint32_t tok_tool_start_ = NO_TOKEN;
  uint32_t tok_tool_end_ = NO_TOKEN;
  uint32_t tok_call_start_ = NO_TOKEN;
  uint32_t tok_call_end_ = NO_TOKEN;
  uint32_t tok_resp_start_ = NO_TOKEN;
  uint32_t tok_resp_end_ = NO_TOKEN;
  uint32_t tok_quote_ = NO_TOKEN;
  uint32_t tok_chan_start_ = NO_TOKEN;
  uint32_t tok_chan_end_ = NO_TOKEN;

  const char* system_prompt_ = nullptr;
  ToolDecl tools_[TOOLS_MAX] = {};
  uint32_t tool_count_ = 0;

  uint32_t tokens_[TOKENS_MAX] = {};
  char buffer_[Tokenizer::TEXT_MAX] = {};
  char call_buf_[CALL_BUF_MAX + 1] = {};
  char result_buf_[TOOL_RESULT_MAX + 1] = {};
  ToolCall parsed_call_ = {};

  static bool is_blank(char c) {
    return c == ' ' || c == '\n' || c == '\t' || c == '\r';
  }

  static uint32_t str_len(const char* s) {
    if (s == nullptr) {
      return 0;
    }
    uint32_t n = 0;
    while (s[n] != '\0') {
      ++n;
    }
    return n;
  }

  void push_tok(uint32_t& count, uint32_t id) {
    if (id != NO_TOKEN && count + 1 < TOKENS_MAX) {
      tokens_[count++] = id;
    }
  }

  uint32_t encode_text(const char* text, uint32_t length, uint32_t at) {
    if (length == 0 || at + 16 >= TOKENS_MAX) {
      return 0;
    }
    uint32_t total = 0;
    uint32_t done = 0;
    while (done < length && at + total + 16 < TOKENS_MAX) {
      uint32_t chunk = length - done;
      if (chunk > Tokenizer::TEXT_MAX) {
        chunk = Tokenizer::TEXT_MAX;
      }
      const uint32_t room = TOKENS_MAX - 16 - (at + total);
      const uint32_t n =
          tokenizer_->encode(text + done, chunk, tokens_ + at + total, room);
      total += n > room ? room : n;
      done += chunk;
    }
    return total;
  }

  uint32_t encode_cstr(const char* s, uint32_t at) {
    return encode_text(s, str_len(s), at);
  }

  uint32_t encode_quoted(const char* s, uint32_t len, uint32_t at) {
    uint32_t count = at;
    push_tok(count, tok_quote_);
    count += encode_text(s, len, count);
    push_tok(count, tok_quote_);
    return count - at;
  }

  uint32_t encode_user(const char* text, uint32_t length, uint32_t at) {
    uint32_t used = 0;
    for (const char* c = "user\n"; *c != '\0'; ++c) {
      buffer_[used++] = *c;
    }
    for (uint32_t i = 0; i < length && used < Tokenizer::TEXT_MAX; ++i) {
      buffer_[used++] = text[i];
    }
    return encode_text(buffer_, used, at);
  }

  // Emits Gemma 4's native system turn and <|tool>declaration:...<tool|> blocks.
  void emit_native_system(uint32_t& count) {
    Engine& e = *engine_;
    push_tok(count, e.hdr.tok_turn_start);
    count += encode_cstr("system\n", count);
    if (system_prompt_ != nullptr && system_prompt_[0] != '\0') {
      count += encode_cstr(system_prompt_, count);
    }
    for (uint32_t t = 0; t < tool_count_; ++t) {
      const ToolDecl& td = tools_[t];
      push_tok(count, tok_tool_start_);
      count += encode_cstr("declaration:", count);
      count += encode_cstr(td.name, count);
      count += encode_cstr("{description:", count);
      count += encode_quoted(td.description, str_len(td.description), count);
      count += encode_cstr(",parameters:{properties:{", count);
      for (uint32_t p = 0; p < td.param_count; ++p) {
        if (p > 0) {
          count += encode_cstr(",", count);
        }
        count += encode_cstr(td.params[p].name, count);
        count += encode_cstr(":{description:", count);
        count += encode_quoted(td.params[p].description,
                               str_len(td.params[p].description), count);
        count += encode_cstr(",type:", count);
        count += encode_quoted("STRING", 6, count);
        count += encode_cstr("}", count);
      }
      count += encode_cstr("}", count);
      bool any_req = false;
      for (uint32_t p = 0; p < td.param_count; ++p) {
        if (td.params[p].required) {
          if (!any_req) {
            count += encode_cstr(",required:[", count);
            any_req = true;
          } else {
            count += encode_cstr(",", count);
          }
          count += encode_quoted(td.params[p].name, str_len(td.params[p].name),
                                 count);
        }
      }
      if (any_req) {
        count += encode_cstr("]", count);
      }
      count += encode_cstr(",type:", count);
      count += encode_quoted("OBJECT", 6, count);
      count += encode_cstr("}}", count);
      push_tok(count, tok_tool_end_);
    }
    push_tok(count, e.hdr.tok_turn_end);
    count += encode_cstr("\n", count);
  }

  // Compact fallback instructions for models without native tool tokens.
  void emit_fallback_user(uint32_t& count, const char* text, uint32_t length) {
    count += encode_cstr("user\n", count);
    if (system_prompt_ != nullptr && system_prompt_[0] != '\0') {
      count += encode_cstr(system_prompt_, count);
      count += encode_cstr("\n", count);
    }
    count += encode_cstr(
        "To call a tool, output a line: CALL: name{arg:\"value\"}\nTools:",
        count);
    for (uint32_t t = 0; t < tool_count_; ++t) {
      count += encode_cstr(" ", count);
      count += encode_cstr(tools_[t].name, count);
      count += encode_cstr("(", count);
      for (uint32_t p = 0; p < tools_[t].param_count; ++p) {
        if (p > 0) {
          count += encode_cstr(",", count);
        }
        count += encode_cstr(tools_[t].params[p].name, count);
      }
      count += encode_cstr(")", count);
    }
    count += encode_cstr("\n\n", count);
    count += encode_text(text, length, count);
  }

  template <typename Source, typename Sink>
  bool prefill_tokens(Source& source, Sink& sink, uint32_t count,
                      Reply* reply) {
    Engine& e = *engine_;
    if (e.has_npu()) {
      reply->status = e.npu_prefill(tokens_, count);
      if (reply->status != Step::Ok) {
        return false;
      }
      sink.prefill(1, count);
      if (count > 1) {
        sink.prefill(count, count);
      }
      return true;
    }
    for (uint32_t i = 0; i < count; ++i) {
      reply->status = e.step(source, tokens_[i], i + 1 == count);
      if (reply->status != Step::Ok) {
        return false;
      }
      sink.prefill(i + 1, count);
    }
    return true;
  }

  void append_piece_bytes(uint32_t token, char* dst, uint32_t* len,
                          uint32_t cap) {
    if (tokenizer_->type(token) == PIECE_CONTROL) {
      return;
    }
    uint32_t plen = 0;
    const uint8_t* p = tokenizer_->piece(token, &plen);
    for (uint32_t i = 0; i < plen;) {
      char c = 0;
      if (i + 2 < plen && p[i] == 0xE2 && p[i + 1] == 0x96 &&
          p[i + 2] == 0x81) {
        c = ' ';
        i += 3;
      } else {
        c = static_cast<char>(p[i++]);
      }
      if (*len < cap) {
        dst[(*len)++] = c;
      }
    }
  }

  void append_call_token(uint32_t token, uint32_t* call_len) {
    if (token == tok_quote_) {
      if (*call_len < CALL_BUF_MAX) {
        call_buf_[(*call_len)++] = QUOTE_SENTINEL;
      }
      return;
    }
    append_piece_bytes(token, call_buf_, call_len, CALL_BUF_MAX);
  }

  template <typename Sink>
  void append_fallback_token(Sink& sink, uint32_t token,
                             uint32_t* fallback_len) {
    const uint32_t before = *fallback_len;
    append_piece_bytes(token, call_buf_, fallback_len, CALL_BUF_MAX);
    // If the buffer cannot start with "CALL:" and is not a prefix of it,
    // stream directly to the sink so normal text prints immediately.
    static constexpr const char PREFIX[] = "CALL:";
    bool match = true;
    const uint32_t check = *fallback_len < 5 ? *fallback_len : 5;
    for (uint32_t i = 0; i < check; ++i) {
      if (call_buf_[i] != PREFIX[i]) {
        match = false;
        break;
      }
    }
    if (!match && *fallback_len > 0) {
      sink.text(reinterpret_cast<const uint8_t*>(call_buf_), *fallback_len);
      *fallback_len = 0;
      (void)before;
    }
  }

  // Parses `call:name{k:<|"|>v<|"|>,...}` or `CALL: name{k:"v",...}`.
  bool parse_call(const char* src, uint32_t len, ToolCall* out) {
    out->name[0] = '\0';
    out->arg_count = 0;
    uint32_t i = 0;
    while (i < len && is_blank(src[i])) {
      ++i;
    }
    // Optional "call:" or "CALL:" prefix.
    if (i + 5 <= len &&
        (src[i] == 'c' || src[i] == 'C') &&
        (src[i + 1] == 'a' || src[i + 1] == 'A') &&
        (src[i + 2] == 'l' || src[i + 2] == 'L') &&
        (src[i + 3] == 'l' || src[i + 3] == 'L') &&
        src[i + 4] == ':') {
      i += 5;
    }
    while (i < len && is_blank(src[i])) {
      ++i;
    }
    uint32_t nlen = 0;
    while (i < len && !is_blank(src[i]) && src[i] != '{' && src[i] != '(') {
      if (nlen + 1 < ToolCall::NAME_MAX) {
        out->name[nlen++] = src[i];
      }
      ++i;
    }
    out->name[nlen] = '\0';
    if (nlen == 0) {
      return false;
    }
    while (i < len && is_blank(src[i])) {
      ++i;
    }
    if (i >= len || src[i] != '{') {
      return true;  // zero-arg call
    }
    ++i;  // skip '{'
    while (i < len && out->arg_count < ToolCall::ARGS_MAX) {
      while (i < len && (is_blank(src[i]) || src[i] == ',')) {
        ++i;
      }
      if (i >= len || src[i] == '}') {
        break;
      }
      // Key (optionally quoted).
      const bool quoted_key = (src[i] == '"' || src[i] == QUOTE_SENTINEL);
      const char key_delim = src[i];
      if (quoted_key) {
        ++i;
      }
      ToolArg& arg = out->args[out->arg_count];
      uint32_t klen = 0;
      while (i < len &&
             (quoted_key ? src[i] != key_delim
                         : (src[i] != ':' && src[i] != '=' && !is_blank(src[i])))) {
        if (klen + 1 < ToolArg::KEY_MAX) {
          arg.key[klen++] = src[i];
        }
        ++i;
      }
      arg.key[klen] = '\0';
      if (quoted_key && i < len && src[i] == key_delim) {
        ++i;
      }
      while (i < len && is_blank(src[i])) {
        ++i;
      }
      if (i >= len || (src[i] != ':' && src[i] != '=')) {
        break;
      }
      ++i;
      while (i < len && is_blank(src[i])) {
        ++i;
      }
      uint32_t vlen = 0;
      if (i < len && (src[i] == QUOTE_SENTINEL || src[i] == '"')) {
        const char delim = src[i++];
        while (i < len && src[i] != delim) {
          char c = src[i++];
          if (delim == '"' && c == '\\' && i < len) {
            const char esc = src[i++];
            c = esc == 'n' ? '\n' : esc == 't' ? '\t' : esc == 'r' ? '\r' : esc;
          }
          if (vlen + 1 < ToolArg::VAL_MAX) {
            arg.value[vlen++] = c;
          }
        }
        if (i < len && src[i] == delim) {
          ++i;
        }
      } else {
        while (i < len && src[i] != ',' && src[i] != '}') {
          if (vlen + 1 < ToolArg::VAL_MAX) {
            arg.value[vlen++] = src[i];
          }
          ++i;
        }
        while (vlen > 0 && is_blank(arg.value[vlen - 1])) {
          --vlen;
        }
      }
      arg.value[vlen] = '\0';
      arg.value_len = vlen;
      if (klen > 0) {
        out->arg_count += 1;
      }
    }
    return true;
  }

  template <typename Source, typename Sink, typename Handler>
  bool run_native_tool(Source& source, Sink& sink, Handler& handler,
                       uint32_t call_len, Reply* reply) {
    if (!parse_call(call_buf_, call_len, &parsed_call_)) {
      return true;
    }
    reply->tool_calls += 1;
    uint32_t rlen = handler.call(parsed_call_, result_buf_, TOOL_RESULT_MAX);
    if (rlen > TOOL_RESULT_MAX) {
      rlen = TOOL_RESULT_MAX;
    }
    result_buf_[rlen] = '\0';

    uint32_t count = 0;
    push_tok(count, tok_resp_start_);
    count += encode_cstr("response:", count);
    count += encode_cstr(parsed_call_.name, count);
    count += encode_cstr("{result:", count);
    count += encode_quoted(result_buf_, rlen, count);
    count += encode_cstr("}", count);
    push_tok(count, tok_resp_end_);
    reply->prompt_tokens += count;
    return prefill_tokens(source, sink, count, reply);
  }

  template <typename Source, typename Sink, typename Handler>
  bool try_fallback_tool(Source& source, Sink& sink, Handler& handler,
                         uint32_t len, Reply* reply) {
    if (len < 6 || reply->tool_calls >= TOOL_ROUNDS_MAX) {
      return false;
    }
    if (call_buf_[0] != 'C' || call_buf_[1] != 'A' || call_buf_[2] != 'L' ||
        call_buf_[3] != 'L' || call_buf_[4] != ':') {
      return false;
    }
    if (!parse_call(call_buf_, len, &parsed_call_)) {
      return false;
    }
    reply->tool_calls += 1;
    uint32_t rlen = handler.call(parsed_call_, result_buf_, TOOL_RESULT_MAX);
    if (rlen > TOOL_RESULT_MAX) {
      rlen = TOOL_RESULT_MAX;
    }
    result_buf_[rlen] = '\0';

    Engine& e = *engine_;
    uint32_t count = 0;
    push_tok(count, e.hdr.tok_turn_end);
    count += encode_cstr("\n", count);
    push_tok(count, e.hdr.tok_turn_start);
    count += encode_cstr("user\nTool result for ", count);
    count += encode_cstr(parsed_call_.name, count);
    count += encode_cstr(":\n", count);
    count += encode_text(result_buf_, rlen, count);
    push_tok(count, e.hdr.tok_turn_end);
    count += encode_cstr("\n", count);
    push_tok(count, e.hdr.tok_turn_start);
    count += encode_cstr("model\n", count);
    reply->prompt_tokens += count;
    return prefill_tokens(source, sink, count, reply);
  }

  // Writes piece `token` as text: U+2581 is a space, a control token nothing.
  template <typename Sink>
  void write(Sink& sink, uint32_t token) {
    if (tokenizer_->type(token) == PIECE_CONTROL) {
      return;
    }
    uint32_t length = 0;
    const uint8_t* piece = tokenizer_->piece(token, &length);
    uint8_t out[64];
    uint32_t used = 0;
    for (uint32_t i = 0; i < length;) {
      if (i + 2 < length && piece[i] == 0xE2 && piece[i + 1] == 0x96 &&
          piece[i + 2] == 0x81) {
        out[used++] = ' ';
        i += 3;
      } else {
        out[used++] = piece[i++];
      }
      if (used == sizeof(out)) {
        sink.text(out, used);
        used = 0;
      }
    }
    if (used != 0) {
      sink.text(out, used);
    }
  }
};

}  // namespace gemma
