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

// engine.hpp - Gemma inference: one token in, the next token's scores out
//
// The model is the text decoder of a Gemma 4 with per-layer embeddings (E2B,
// E4B; format.hpp has the file), written after the reference implementation
// (Hugging Face transformers, models/gemma4/modeling_gemma4.py). A Gemma 3
// text model (270M, 1B) is the same with less: no per-layer input, no
// shared layers, every rotary pair turning in both kinds of layer, and the
// attention scores scaled instead of the values normalised. The file's
// header says which of these a model has.
//
//   - an embedding, then `layers` blocks on a residual stream of `dim`
//     floats, then the embedding again to score every piece;
//   - a block is attention, an MLP, and the PER-LAYER INPUT: a second, small
//     embedding of the token that each layer mixes in for itself. Its table
//     is most of the file and never in memory: `step` reads one row of it
//     from the source for each token;
//   - a layer is LOCAL (it sees the last `sliding_window` positions, small
//     heads, every rotary pair turns) or GLOBAL (it sees everything, larger
//     heads, only the first `rope_global_fraction` of the pairs turn);
//   - the layers from `first_shared` on are SHARED: they compute no keys or
//     values, and attend to those of the last local or global layer below
//     them. So only the layers below `first_shared` add to the cache, and a
//     token whose scores nobody wants -- all of a prompt but its last -- need
//     not go through the shared layers at all (`step` with `full` false).
//
// Nothing here knows what it runs on: no system calls, no C library, no
// allocation. Memory and the file come from a SOURCE the caller passes in:
//
//     void* alloc(uint64_t bytes)     zeroed, 16-byte aligned, or null
//     bool read(void* to, uint64_t offset, uint64_t bytes)
//
// so the same code is a SignetOS program (gemma.cpp) and a host test
// (tools/gemma_host.cpp).
//
// MATVEC
//   Nearly all the time goes into multiplying a matrix of 8-bit weights by
//   a vector, and under emulation the cost of that is instructions and,
//   above all, loads. So the kernel does eight rows with each load: the file
//   stores, for each column, the weights of rows 8g .. 8g+7 in one 64-bit
//   word, as unsigned bytes (weight + 128). Masked into two 32-bit lanes,
//   such a word times one unsigned activation is two products, and four
//   masks cover the eight rows; the products add up in the lanes with no
//   carry between them, because the activations are scaled so that a whole
//   row's sum stays below 2^32 (`act_level`). The signs come back at the
//   end: with u = w + 128 and a = x + L,
//       sum(w x) = sum(u a) - L sum(u) - 128 sum(x),
//   and the file has sum(u) for every row. The activations keep 10 to 13
//   bits that way, so the weights' 8 bits are what limits the precision.
//
// MATVEC4
//   The model's quantisation-aware checkpoints are trained to be run with
//   4-bit weights (Q4_0: format.hpp), and a file made from one has the
//   layers' matrices that way. The kernel is the same idea with twice the
//   weights to a load: a word holds one column of fifteen rows, a nibble
//   each, and a mask picks every fifth nibble, so that one multiply by the
//   activation gives three products 20 bits apart and five multiplies cover
//   the fifteen rows. A lane holds the sum over one block of 32 columns,
//   which is as far as one weight scale reaches; after each block the
//   fifteen sums are taken out, corrected for the block's activations, and
//   added to the rows' totals times the block's scale, an integer. Under
//   emulation a store or a floating-point operation costs as much as dozens
//   of integer ones, so nothing in a group's loop does either: the fifteen
//   totals have to stay in registers, and fifteen rows are what fit.
//
// WHAT IS LEFT OUT
//   Text only: no vision or audio tower. One sequence, one thread. No
//   mixture-of-experts blocks (the larger Gemma 4 models). At most `ctx`
//   positions, chosen at `load`.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "fmath.hpp"
#include "format.hpp"

#if defined(GEMMA_MATVEC4_ASM)
// gemma/matvec4.S: `Engine::matvec4_totals`, for CHERI RISC-V.
extern "C" void gemma_matvec4(const uint64_t* stream,
                              const uint64_t* activations, uint64_t groups,
                              uint64_t blocks, int64_t* totals);
#endif
#if defined(GEMMA_MATVEC8_ASM)
// gemma/matvec8.S: 8-bit lane sums (`s0..s3` per 8-row group), for CHERI RISC-V.
extern "C" void gemma_matvec8(const uint64_t* weights,
                              const uint64_t* activations, uint64_t groups,
                              uint64_t cols, uint64_t* lanes_out);
#endif

namespace gemma {

struct Matrix {
  const uint64_t* blocked = nullptr;  // 8-bit: the weights
  const float* scale = nullptr;
  const int32_t* sum = nullptr;       // 8-bit
  const uint64_t* stream = nullptr;   // 4-bit: the weights and block scales
  const int64_t* k = nullptr;         // 4-bit
  uint32_t rows = 0;
  uint32_t cols = 0;
  uint32_t bits = 8;
};

struct Layer {
  const float* norm_attn_in = nullptr;
  const float* norm_attn_out = nullptr;
  const float* norm_mlp_in = nullptr;
  const float* norm_mlp_out = nullptr;
  const float* norm_ple_out = nullptr;
  const float* norm_q = nullptr;
  const float* norm_k = nullptr;  // null in a shared layer
  float scalar = 1.0f;
  Matrix q, k, v, o, gate, up, down, ple_gate, ple_proj;
  uint32_t head_dim = 0;
  bool global = false;
  bool shared = false;
  uint32_t kv_layer = 0;   // whose keys and values it attends to
  uint64_t kv_offset = 0;  // its own, in `keys_` and `values_`, if not shared
};

// What `load` can say went wrong.
enum class LoadError : uint32_t {
  None,
  Read,       // the source could not read
  BadHeader,  // not a model file, or sizes that do not fit each other
  BadTables,  // tokenizer tables that point outside themselves
  NoMemory,   // the source could not allocate
};

enum class Step : uint32_t {
  Ok,
  Full,      // no position left
  BadToken,  // not a piece of the vocabulary
  Read,      // the source could not read the token's per-layer embedding
};

// How the next token is drawn from the scores.
struct Sampling {
  float temperature = 1.0f;  // 0: always the most likely
  uint32_t top_k = 64;       // among this many of the most likely
  float top_p = 0.95f;       // and of those, the first that add up to this
  uint64_t random = 0x9E3779B97F4A7C15ULL;  // not 0
};
constexpr uint32_t TOP_K_MAX = 128;

#if defined(GEMMA_NPU_BACKEND)
// Direct PC-relative hooks implemented by `external/apps/gemma.cpp` (avoids
// indirect function-pointer capabilities under CHERI ReadOnly `.got` relocs).
extern "C" bool gemma_npu_reset();
extern "C" Step gemma_npu_prefill(const uint32_t* tokens, uint32_t count,
                                  uint32_t* out_pos);
extern "C" Step gemma_npu_step(uint32_t token, bool full, uint32_t* out_pos);
extern "C" uint32_t gemma_npu_sample(Sampling* how);
#endif

// The largest activation magnitude L for a matrix with `cols` columns: an
// unsigned activation is at most 2L and a weight byte at most 255, and a
// row's sum of products must stay below 2^32 (MATVEC).
constexpr uint32_t act_level(uint32_t cols) {
  const uint32_t level = (0xFFFFFFFFu / (255u * cols)) / 2;
  return level > 32767 ? 32767 : level;
}

// The same for a 4-bit matrix: a lane is 20 bits and holds 32 products of an
// activation and a weight of at most 15.
constexpr uint32_t Q4_LEVEL = ((1u << 20) - 1) / (15 * Q4_BLOCK) / 2;

// A vector quantised for `matvec`: four unsigned 16-bit activations a word.
// For a 4-bit matrix, after every 8 words (a block) comes a word that holds
// 8 times the sum of the block's signed values.
struct Activations {
  const uint64_t* words;
  float scale;    // x[i] is about (a[i] - level) * scale
  int64_t sum;    // of the signed values (8-bit matrices)
  uint32_t level;
};

class Engine {
 public:
  Header hdr = {};
  // Tokenizer tables (tokenizer.hpp reads them).
  const uint32_t* tok_offsets = nullptr;
  const uint8_t* tok_text = nullptr;
  const uint8_t* tok_types = nullptr;
  const uint32_t* tok_lookup = nullptr;
  const uint32_t* tok_user = nullptr;
  const uint32_t* tok_byte_ids = nullptr;
  const uint64_t* tok_merge_keys = nullptr;
  const uint32_t* tok_merge_results = nullptr;
  const uint32_t* tok_merge_ranks = nullptr;

  uint32_t ctx = 0;  // positions `step` can fill
  uint32_t pos = 0;  // the next one
  float* logits = nullptr;  // [vocab], after a full `step`

  // True if `h` is a header this code can run, with every size consistent.
  static bool header_ok(const Header& h) {
    if (h.magic != FILE_MAGIC || h.version != FILE_VERSION ||
        h.header_bytes != HEADER_BYTES) {
      return false;
    }
    const uint32_t hd_max =
        h.head_dim_local > h.head_dim_global ? h.head_dim_local
                                             : h.head_dim_global;
    if (h.vocab == 0 || h.vocab > (1u << 22) || h.vocab % 8 != 0 ||
        h.dim == 0 || h.dim > 8192 || h.dim % 8 != 0 ||
        h.layers == 0 || h.layers > 64 || h.first_shared > h.layers ||
        h.heads == 0 || h.heads > 64 || h.kv_heads == 0 ||
        h.heads % h.kv_heads != 0 ||
        h.head_dim_local == 0 || h.head_dim_local % 8 != 0 ||
        h.head_dim_global == 0 || h.head_dim_global % 8 != 0 ||
        hd_max > 4096 || uint64_t{h.heads} * hd_max > 32768 ||
        h.hidden == 0 || h.hidden > 65536 || h.hidden % 8 != 0 ||
        h.mlp_shared_factor == 0 || h.mlp_shared_factor > 4 ||
        h.ple_dim > 4096 || h.ple_dim % 8 != 0 || !(h.attn_scale > 0.0f) ||
        h.sliding_window == 0 || h.ctx_max == 0 ||
        (h.layer_bits != 8 && h.layer_bits != 4) ||
        (h.layer_bits == 4 &&
         (h.dim % Q4_BLOCK != 0 || h.head_dim_local % Q4_BLOCK != 0 ||
          h.head_dim_global % Q4_BLOCK != 0 || h.hidden % Q4_BLOCK != 0 ||
          h.ple_dim % Q4_BLOCK != 0)) ||
        !(h.rope_global_fraction >= 0.0f && h.rope_global_fraction <= 1.0f) ||
        !(h.rope_local_base > 1.0f) || !(h.rope_global_base > 1.0f)) {
      return false;
    }
    if (h.tok_text_bytes > (1u << 28) || h.tok_lookup_count > h.vocab ||
        h.tok_user_count > h.vocab || h.tok_merge_count > (1u << 24) ||
        h.tok_stop_count > STOPS_MAX) {
      return false;
    }
    // A shared layer needs a layer of its kind below `first_shared`.
    for (uint32_t l = h.first_shared; l < h.layers; ++l) {
      if (kv_source(h, l) >= h.first_shared) {
        return false;
      }
    }
    const bool ple = h.ple_dim != 0;
    if (h.ple_record_bytes !=
        (ple ? pad16(uint64_t{h.layers} * h.ple_dim + 4 * uint64_t{h.layers})
             : 0)) {
      return false;
    }
    // The sections, in order, must be exactly where the header says.
    uint64_t at = HEADER_BYTES;
    if (h.off_tok_offsets != at) return false;
    at += pad16((uint64_t{h.vocab} + 1) * 4);
    if (h.off_tok_text != at) return false;
    at += pad16(h.tok_text_bytes);
    if (h.off_tok_types != at) return false;
    at += pad16(h.vocab);
    if (h.off_tok_lookup != at) return false;
    at += pad16(uint64_t{h.tok_lookup_count} * 4);
    if (h.off_tok_user != at) return false;
    at += pad16(uint64_t{h.tok_user_count} * 4);
    if (h.off_tok_byte_ids != at) return false;
    at += pad16(256 * 4);
    if (h.off_tok_merge_keys != at) return false;
    at += pad16(uint64_t{h.tok_merge_count} * 8);
    if (h.off_tok_merge_results != at) return false;
    at += pad16(uint64_t{h.tok_merge_count} * 4);
    if (h.off_tok_merge_ranks != at) return false;
    at += pad16(uint64_t{h.tok_merge_count} * 4);
    if (h.off_weights != at) return false;
    at += matrix_bytes(h.vocab, h.dim);
    if (ple) {
      at += matrix_bytes(uint64_t{h.layers} * h.ple_dim, h.dim);
      at += vector_bytes(h.ple_dim);
    }
    for (uint32_t l = 0; l < h.layers; ++l) {
      const uint64_t hd = head_dim(h, l);
      const bool shared = l >= h.first_shared;
      const uint64_t mlp = mlp_width(h, l);
      at += (ple ? 5 : 4) * vector_bytes(h.dim) + vector_bytes(hd) +
            (shared ? 0 : vector_bytes(hd)) + 16;
      const uint32_t bits = h.layer_bits;
      at += layer_matrix_bytes(bits, h.heads * hd, h.dim) +
            (shared ? 0
                    : 2 * layer_matrix_bytes(bits, h.kv_heads * hd, h.dim)) +
            layer_matrix_bytes(bits, h.dim, h.heads * hd) +
            2 * layer_matrix_bytes(bits, mlp, h.dim) +
            layer_matrix_bytes(bits, h.dim, mlp) +
            (ple ? layer_matrix_bytes(bits, h.ple_dim, h.dim) +
                       layer_matrix_bytes(bits, h.dim, h.ple_dim)
                 : 0);
    }
    at += vector_bytes(h.dim);
    if (h.off_ple != at) return false;
    at += uint64_t{h.vocab} * h.ple_record_bytes;
    return h.file_bytes == at;
  }

  // The positions a run can have: no more than asked for or than the model
  // was trained for.
  static uint32_t ctx_for(const Header& h, uint32_t wanted) {
    const uint32_t n = wanted > h.ctx_max ? h.ctx_max : wanted;
    return n == 0 ? 1 : n;
  }

  // The memory `load` asks the source for, for `ctx_positions` positions:
  // what it reads from the file, and (an upper bound) what it works in.
  static uint64_t memory_bytes(const Header& h, uint32_t ctx_positions) {
    const uint64_t widest = widest_vector(h);
    uint64_t cache = 0;
    for (uint32_t l = 0; l < h.first_shared; ++l) {
      cache += uint64_t{ctx_positions} * h.kv_heads * head_dim(h, l) * 4 * 2;
    }
    const uint64_t file = h.off_ple - h.off_tok_offsets;
    const uint64_t work =
        cache + uint64_t{h.vocab} * 4 + uint64_t{h.layers} * sizeof(Layer) +
        h.ple_record_bytes + uint64_t{h.layers} * h.ple_dim * 4 +
        widest * (5 * 4 + 3 + 8) + uint64_t{ctx_positions} * 4 +
        (GELU_STEPS + 2) * 4 +
        uint64_t{h.head_dim_local + h.head_dim_global} * 16;
    // Every array is its own allocation: room for their headers and padding.
    return file + work + (uint64_t{h.layers} * 40 + 64) * 64;
  }

  // Memory needed for tokenizer tables only (when inference runs on the NPU).
  static uint64_t tokenizer_memory_bytes(const Header& h) {
    return (h.off_weights - h.off_tok_offsets) + 2 * 1024 * 1024;
  }

  // Loads only the tokenizer tables (used when an external NPU runs inference).
  template <typename Source>
  LoadError load_tokenizer_only(Source& source, uint32_t ctx_wanted) {
    if (!header_ok(hdr)) {
      return LoadError::BadHeader;
    }
    Cursor<Source> in{source, hdr.off_tok_offsets, LoadError::None};
    in.array(&tok_offsets, uint64_t{hdr.vocab} + 1);
    in.array(&tok_text, hdr.tok_text_bytes);
    in.array(&tok_types, hdr.vocab);
    in.array(&tok_lookup, hdr.tok_lookup_count);
    in.array(&tok_user, hdr.tok_user_count);
    in.array(&tok_byte_ids, 256);
    in.array(&tok_merge_keys, hdr.tok_merge_count);
    in.array(&tok_merge_results, hdr.tok_merge_count);
    in.array(&tok_merge_ranks, hdr.tok_merge_count);
    if (in.error != LoadError::None) {
      return in.error;
    }
    if (!tables_ok()) {
      return LoadError::BadTables;
    }
    ctx = ctx_for(hdr, ctx_wanted);
    pos = 0;
    return LoadError::None;
  }

  void set_npu(bool on) { use_npu_ = on; }
  bool has_npu() const {
#if defined(GEMMA_NPU_BACKEND)
    return use_npu_;
#else
    return false;
#endif
  }

  Step npu_prefill(const uint32_t* tokens, uint32_t count) {
#if defined(GEMMA_NPU_BACKEND)
    if (use_npu_) {
      return gemma_npu_prefill(tokens, count, &pos);
    }
#else
    (void)tokens;
    (void)count;
#endif
    return Step::Read;
  }

  // Reads the model from `source` and gets ready for `ctx_wanted` positions.
  // `hdr` must already hold the file's header.
  template <typename Source>
  LoadError load(Source& source, uint32_t ctx_wanted) {
    if (!header_ok(hdr)) {
      return LoadError::BadHeader;
    }
    Cursor<Source> in{source, hdr.off_tok_offsets, LoadError::None};
    in.array(&tok_offsets, uint64_t{hdr.vocab} + 1);
    in.array(&tok_text, hdr.tok_text_bytes);
    in.array(&tok_types, hdr.vocab);
    in.array(&tok_lookup, hdr.tok_lookup_count);
    in.array(&tok_user, hdr.tok_user_count);
    in.array(&tok_byte_ids, 256);
    in.array(&tok_merge_keys, hdr.tok_merge_count);
    in.array(&tok_merge_results, hdr.tok_merge_count);
    in.array(&tok_merge_ranks, hdr.tok_merge_count);
    if (in.error != LoadError::None) {
      return in.error;
    }
    if (!tables_ok()) {
      return LoadError::BadTables;
    }

    ctx = ctx_for(hdr, ctx_wanted);
    const bool ple = hdr.ple_dim != 0;
    in.matrix(&embedding_, hdr.vocab, hdr.dim);
    if (ple) {
      in.matrix(&ple_model_, hdr.layers * hdr.ple_dim, hdr.dim);
      in.array(&norm_ple_, hdr.ple_dim);
    }
    layers_ = static_cast<Layer*>(
        source.alloc(pad16(uint64_t{hdr.layers} * sizeof(Layer))));
    if (layers_ == nullptr) {
      return LoadError::NoMemory;
    }
    uint64_t cache_floats = 0;
    for (uint32_t l = 0; l < hdr.layers && in.error == LoadError::None; ++l) {
      Layer& layer = layers_[l];
      layer.head_dim = head_dim(hdr, l);
      layer.global = is_global(hdr, l);
      layer.shared = l >= hdr.first_shared;
      layer.kv_layer = layer.shared ? kv_source(hdr, l) : l;
      const uint32_t hd = layer.head_dim;
      const uint32_t mlp = mlp_width(hdr, l);
      in.array(&layer.norm_attn_in, hdr.dim);
      in.array(&layer.norm_attn_out, hdr.dim);
      in.array(&layer.norm_mlp_in, hdr.dim);
      in.array(&layer.norm_mlp_out, hdr.dim);
      if (ple) {
        in.array(&layer.norm_ple_out, hdr.dim);
      }
      in.array(&layer.norm_q, hd);
      layer.norm_k = nullptr;
      if (!layer.shared) {
        in.array(&layer.norm_k, hd);
      }
      const float* scalar = nullptr;
      in.array(&scalar, 4);
      layer.scalar = scalar != nullptr ? scalar[0] : 1.0f;
      const uint32_t bits = hdr.layer_bits;
      in.matrix(&layer.q, hdr.heads * hd, hdr.dim, bits);
      if (!layer.shared) {
        in.matrix(&layer.k, hdr.kv_heads * hd, hdr.dim, bits);
        in.matrix(&layer.v, hdr.kv_heads * hd, hdr.dim, bits);
        layer.kv_offset = cache_floats;
        cache_floats += uint64_t{ctx} * hdr.kv_heads * hd;
      }
      in.matrix(&layer.o, hdr.dim, hdr.heads * hd, bits);
      in.matrix(&layer.gate, mlp, hdr.dim, bits);
      in.matrix(&layer.up, mlp, hdr.dim, bits);
      in.matrix(&layer.down, hdr.dim, mlp, bits);
      if (ple) {
        in.matrix(&layer.ple_gate, hdr.ple_dim, hdr.dim, bits);
        in.matrix(&layer.ple_proj, hdr.dim, hdr.ple_dim, bits);
      }
    }
    in.array(&norm_final_, hdr.dim);
    if (in.error != LoadError::None) {
      return in.error;
    }

    // Working memory.
    const uint32_t widest = static_cast<uint32_t>(widest_vector(hdr));
    const uint32_t half_local = hdr.head_dim_local / 2;
    turning_global_ = static_cast<uint32_t>(
        hdr.rope_global_fraction * static_cast<float>(hdr.head_dim_global) /
        2.0f);
    if (turning_global_ > hdr.head_dim_global / 2) {
      turning_global_ = hdr.head_dim_global / 2;
    }
    bool ok = true;
    ok &= take(source, &x_, hdr.dim);
    ok &= take(source, &t0_, hdr.dim);
    ok &= take(source, &q_, widest);
    ok &= take(source, &mixed_, widest);
    ok &= take(source, &gate_, widest);
    ok &= take(source, &up_, widest);
    ok &= take(source, &scores_, ctx);
    // The widest vector quantised, either way: four values a word, and for
    // a 4-bit matrix a ninth word after every eight.
    ok &= take(source, &act_, widest / 4 + widest / Q4_BLOCK + 1);
    ok &= take(source, &totals_, widest + Q4_ROWS);
    ok &= take(source, &keys_, cache_floats);
    ok &= take(source, &values_, cache_floats);
    ok &= take(source, &logits, hdr.vocab);
    ok &= take(source, &ple_, uint64_t{hdr.layers} * hdr.ple_dim);
    ok &= take(source, &ple_record_, hdr.ple_record_bytes);
    ok &= take(source, &gelu_, GELU_STEPS + 2);
    ok &= take(source, &inv_freq_local_, half_local);
    ok &= take(source, &inv_freq_global_, turning_global_ + 1);
    ok &= take(source, &rope_local_, 2 * half_local);
    ok &= take(source, &rope_global_, 2 * turning_global_ + 2);
    if (!ok) {
      return LoadError::NoMemory;
    }
    for (uint32_t i = 0; i < GELU_STEPS + 2; ++i) {
      gelu_[i] = gelu_exact(static_cast<float>(i) / GELU_PER_UNIT - GELU_RANGE);
    }
    const double log_local = log_d(hdr.rope_local_base);
    const double log_global = log_d(hdr.rope_global_base);
    for (uint32_t i = 0; i < half_local; ++i) {
      inv_freq_local_[i] = exp_d(-static_cast<double>(2 * i) /
                                 hdr.head_dim_local * log_local);
    }
    for (uint32_t i = 0; i < turning_global_; ++i) {
      inv_freq_global_[i] = exp_d(-static_cast<double>(2 * i) /
                                  hdr.head_dim_global * log_global);
    }
    pos = 0;
    return LoadError::None;
  }

  // Forgets the sequence: the next `step` is position 0.
  void reset() {
    pos = 0;
#if defined(GEMMA_NPU_BACKEND)
    if (use_npu_) {
      gemma_npu_reset();
    }
#endif
  }

  // Total floats in each of `keys_` and `values_` for all `ctx` positions.
  uint64_t kv_total_floats() const {
    uint64_t n = 0;
    for (uint32_t l = 0; l < hdr.first_shared; ++l) {
      n += uint64_t{ctx} * hdr.kv_heads * layers_[l].head_dim;
    }
    return n;
  }

  // Binds an isolated session's private KV and logit buffers (used by
  // multi-session host NPU daemon; read-only model weights stay shared).
  void bind_session(float* session_keys, float* session_values,
                    float* session_logits, uint32_t session_pos) {
    keys_ = session_keys;
    values_ = session_values;
    logits = session_logits;
    pos = session_pos;
  }

  // True if `token` ends a reply.
  bool is_stop(uint32_t token) const {
    for (uint32_t i = 0; i < hdr.tok_stop_count; ++i) {
      if (hdr.tok_stop[i] == token) {
        return true;
      }
    }
    return false;
  }

  // Runs `token` at the next position. With `full`, through every layer,
  // and `logits` then holds the score of every piece as the token after it;
  // without, through the layers that keep keys and values only, which is all
  // a token needs if nobody wants what follows it.
  template <typename Source>
  Step step(Source& source, uint32_t token, bool full) {
#if defined(GEMMA_NPU_BACKEND)
    if (use_npu_) {
      return gemma_npu_step(token, full, &pos);
    }
#endif
    if (pos >= ctx) {
      return Step::Full;
    }
    if (token >= hdr.vocab) {
      return Step::BadToken;
    }
    const uint32_t dim = hdr.dim;
    const uint32_t ple_dim = hdr.ple_dim;
    if (ple_dim != 0 &&
        !source.read(ple_record_,
                     hdr.off_ple + uint64_t{token} * hdr.ple_record_bytes,
                     hdr.ple_record_bytes)) {
      return Step::Read;
    }
    const bool value_norm = (hdr.flags & FLAG_VALUE_NORM) != 0;
    const uint32_t limit = full ? hdr.layers : hdr.first_shared;

    // The rotary angles of this position, for local and for global layers.
    const uint32_t half_local = hdr.head_dim_local / 2;
    for (uint32_t i = 0; i < half_local; ++i) {
      double s = 0;
      double c = 0;
      sincos_d(static_cast<double>(pos) * inv_freq_local_[i], &s, &c);
      rope_local_[i] = static_cast<float>(c);
      rope_local_[half_local + i] = static_cast<float>(s);
    }
    for (uint32_t i = 0; i < turning_global_; ++i) {
      double s = 0;
      double c = 0;
      sincos_d(static_cast<double>(pos) * inv_freq_global_[i], &s, &c);
      rope_global_[i] = static_cast<float>(c);
      rope_global_[turning_global_ + i] = static_cast<float>(s);
    }

    embed(token, x_);

    // The per-layer inputs: for each layer, what the token's own row says
    // and what the embedding projects to, in equal parts.
    if (ple_dim != 0) {
      const Activations act = quantise(x_, dim);
      matvec(ple_model_, act, ple_, limit * ple_dim);
      const float project = 1.0f / sqrt_f(static_cast<float>(dim));
      constexpr float HALF_SQRT = 0.70710678118654752f;
      const uint8_t* bytes = ple_record_;
      const uint8_t* scales = ple_record_ + uint64_t{hdr.layers} * ple_dim;
      for (uint32_t l = 0; l < limit; ++l) {
        float* out = ple_ + l * ple_dim;
        for (uint32_t i = 0; i < ple_dim; ++i) {
          out[i] *= project;
        }
        rms_norm(out, norm_ple_, ple_dim, out);
        float scale;
        __builtin_memcpy(&scale, scales + 4 * l, sizeof(scale));
        scale *= hdr.ple_embed_scale;
        const uint8_t* row = bytes + l * ple_dim;
        for (uint32_t i = 0; i < ple_dim; ++i) {
          const float own =
              static_cast<float>(static_cast<int32_t>(row[i]) - 128) * scale;
          out[i] = (out[i] + own) * HALF_SQRT;
        }
      }
    }

    for (uint32_t l = 0; l < limit; ++l) {
      const Layer& layer = layers_[l];
      const uint32_t hd = layer.head_dim;
      const uint32_t qd = hdr.heads * hd;
      const uint32_t kd = hdr.kv_heads * hd;
      const float* cosines = layer.global ? rope_global_ : rope_local_;
      const uint32_t turning = layer.global ? turning_global_ : hd / 2;
      const float* sines = cosines + turning;

      // Attention.
      rms_norm(x_, layer.norm_attn_in, dim, t0_);
      Activations act = quantise_layer(t0_, dim);
      matvec(layer.q, act, q_, qd);
      for (uint32_t h = 0; h < hdr.heads; ++h) {
        rms_norm(q_ + h * hd, layer.norm_q, hd, q_ + h * hd);
        rotate(q_ + h * hd, cosines, sines, turning, hd / 2);
      }
      const Layer& source_layer = layers_[layer.kv_layer];
      const float* past_keys = keys_ + source_layer.kv_offset;
      const float* past_values = values_ + source_layer.kv_offset;
      if (!layer.shared) {
        // This position's keys and values. `act` is still the layer's input.
        float* keys = keys_ + layer.kv_offset + uint64_t{pos} * kd;
        float* values = values_ + layer.kv_offset + uint64_t{pos} * kd;
        matvec(layer.k, act, keys, kd);
        matvec(layer.v, act, values, kd);
        for (uint32_t h = 0; h < hdr.kv_heads; ++h) {
          rms_norm(keys + h * hd, layer.norm_k, hd, keys + h * hd);
          rotate(keys + h * hd, cosines, sines, turning, hd / 2);
          if (value_norm) {
            rms_norm(values + h * hd, nullptr, hd, values + h * hd);
          }
        }
      }
      const uint32_t first =
          !layer.global && pos + 1 > hdr.sliding_window
              ? pos + 1 - hdr.sliding_window
              : 0;
      const uint32_t per_kv = hdr.heads / hdr.kv_heads;
      for (uint32_t h = 0; h < hdr.heads; ++h) {
        const uint32_t kv = (h / per_kv) * hd;
        const float* query = q_ + h * hd;
        float best = -3.0e38f;
        for (uint32_t j = first; j <= pos; ++j) {
          const float s = dot(query, past_keys + uint64_t{j} * kd + kv, hd) *
                          hdr.attn_scale;
          scores_[j] = s;
          best = s > best ? s : best;
        }
        float total = 0;
        for (uint32_t j = first; j <= pos; ++j) {
          const float p = static_cast<float>(exp_d(scores_[j] - best));
          scores_[j] = p;
          total += p;
        }
        float* out = mixed_ + h * hd;
        for (uint32_t i = 0; i < hd; ++i) {
          out[i] = 0;
        }
        const float inv_total = 1.0f / total;
        for (uint32_t j = first; j <= pos; ++j) {
          add_scaled(out, past_values + uint64_t{j} * kd + kv,
                     scores_[j] * inv_total, hd);
        }
      }
      act = quantise_layer(mixed_, qd);
      matvec(layer.o, act, t0_, dim);
      rms_norm(t0_, layer.norm_attn_out, dim, t0_);
      for (uint32_t i = 0; i < dim; ++i) {
        x_[i] += t0_[i];
      }

      // MLP: down(gelu(gate(x)) * up(x)).
      const uint32_t mlp = layer.gate.rows;
      rms_norm(x_, layer.norm_mlp_in, dim, t0_);
      act = quantise_layer(t0_, dim);
      matvec(layer.gate, act, gate_, mlp);
      matvec(layer.up, act, up_, mlp);
      for (uint32_t i = 0; i < mlp; ++i) {
        gate_[i] = gelu(gate_[i]) * up_[i];
      }
      act = quantise_layer(gate_, mlp);
      matvec(layer.down, act, t0_, dim);
      rms_norm(t0_, layer.norm_mlp_out, dim, t0_);
      for (uint32_t i = 0; i < dim; ++i) {
        x_[i] += t0_[i];
      }

      // The per-layer input, gated by the stream.
      if (ple_dim != 0) {
        act = quantise_layer(x_, dim);
        matvec(layer.ple_gate, act, gate_, ple_dim);
        const float* own = ple_ + l * ple_dim;
        for (uint32_t i = 0; i < ple_dim; ++i) {
          gate_[i] = gelu(gate_[i]) * own[i];
        }
        act = quantise_layer(gate_, ple_dim);
        matvec(layer.ple_proj, act, t0_, dim);
        rms_norm(t0_, layer.norm_ple_out, dim, t0_);
        for (uint32_t i = 0; i < dim; ++i) {
          x_[i] += t0_[i];
        }
      }
      const float scalar = layer.scalar;
      if (scalar != 1.0f) {
        for (uint32_t i = 0; i < dim; ++i) {
          x_[i] *= scalar;
        }
      }
    }
    pos += 1;
    if (full) {
      rms_norm(x_, norm_final_, dim, t0_);
      const Activations act = quantise(t0_, dim);
      matvec(embedding_, act, logits, hdr.vocab);
    }
    return Step::Ok;
  }

  // A check of the multiply kernels, for a test: the first layer's query
  // matrix (4-bit on Q4 models) and a slice of the 8-bit embedding matrix
  // (33 groups = 264 rows, exercising both 4-group and tail paths) times
  // made-up vectors, compared against plain scalar sums. Returns the largest
  // difference as a fraction of the largest result; rounding apart, it is 0.
  double kernel_error() {
    auto check_matrix = [&](const Matrix& m, uint32_t test_rows) -> double {
      uint64_t random = 0x2545F4914F6CDD1DULL ^ (uint64_t{test_rows} << 17);
      for (uint32_t i = 0; i < m.cols; ++i) {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        t0_[i] = static_cast<float>(static_cast<int64_t>(random >> 40) -
                                    (1 << 23)) *
                 (1.0f / (1 << 20));
      }
      const Activations act =
          m.bits == 4 ? quantise4(t0_, m.cols) : quantise(t0_, m.cols);
      matvec(m, act, q_, test_rows);
      const int64_t level = act.level;
      double worst = 0;
      double largest = 0;
      for (uint32_t r = 0; r < test_rows; ++r) {
        double sum = 0;
        if (m.bits == 4) {
          const uint32_t blocks = m.cols / Q4_BLOCK;
          const uint64_t* group =
              m.stream + uint64_t{r / Q4_ROWS} * blocks * Q4_WORDS;
          for (uint32_t b = 0; b < blocks; ++b) {
            const uint64_t* words = group + uint64_t{b} * Q4_WORDS;
            const uint64_t* acts = act.words + uint64_t{b} * (Q4_BLOCK / 4 + 1);
            int64_t block = 0;
            for (uint32_t c = 0; c < Q4_BLOCK; ++c) {
              const int64_t u = (words[c] >> (4 * (r % Q4_ROWS))) & 15;
              const int64_t a = (acts[c / 4] >> (16 * (c % 4))) & 0xFFFF;
              block += (u - 8) * (a - level);
            }
            sum += static_cast<double>(
                block * block_scale(words + Q4_BLOCK, r % Q4_ROWS));
          }
          sum *= static_cast<double>(m.scale[r]) * act.scale;
        } else {
          const auto* bytes = reinterpret_cast<const uint8_t*>(m.blocked) +
                              uint64_t{r / 8} * m.cols * 8 + r % 8;
          int64_t total = 0;
          for (uint32_t c = 0; c < m.cols; ++c) {
            const int64_t w = static_cast<int64_t>(bytes[uint64_t{c} * 8]) - 128;
            const int64_t a = (act.words[c / 4] >> (16 * (c % 4))) & 0xFFFF;
            total += w * (a - level);
          }
          sum = static_cast<double>(total) * m.scale[r] * act.scale;
        }
        const double difference = sum > q_[r] ? sum - q_[r] : q_[r] - sum;
        const double size = sum < 0 ? -sum : sum;
        worst = difference > worst ? difference : worst;
        largest = size > largest ? size : largest;
      }
      return largest > 0 ? worst / largest : 1.0;
    };

    const double err_layer = check_matrix(layers_[0].q, layers_[0].q.rows);
    uint32_t emb_rows = 264;  // 33 groups of 8 (4-group fast path + 1-group tail)
    if (emb_rows > embedding_.rows) emb_rows = embedding_.rows;
    if (emb_rows > hdr.dim) emb_rows = (hdr.dim / 8) * 8;
    const double err_emb = check_matrix(embedding_, emb_rows);
    return err_layer > err_emb ? err_layer : err_emb;
  }

  // Draws the next token from `logits`.
  uint32_t sample(Sampling& how) const {
#if defined(GEMMA_NPU_BACKEND)
    if (use_npu_) {
      return gemma_npu_sample(&how);
    }
#endif
    uint32_t k = how.temperature <= 0 ? 1 : how.top_k;
    k = k == 0 ? 1 : k > TOP_K_MAX ? TOP_K_MAX : k;
    // The k most likely, best first.
    uint32_t ids[TOP_K_MAX];
    float values[TOP_K_MAX];
    uint32_t count = 0;
    for (uint32_t i = 0; i < hdr.vocab; ++i) {
      const float value = logits[i];
      if (count == k && !(value > values[count - 1])) {
        continue;
      }
      if (value != value) {
        continue;  // not a number
      }
      uint32_t at = count < k ? count : k - 1;
      for (; at > 0 && values[at - 1] < value; --at) {
        values[at] = values[at - 1];
        ids[at] = ids[at - 1];
      }
      values[at] = value;
      ids[at] = i;
      count = count < k ? count + 1 : k;
    }
    if (count == 0) {
      return hdr.tok_eos;
    }
    if (count == 1 || how.temperature <= 0) {
      return ids[0];
    }
    // Their probabilities at this temperature, cut where they reach top_p.
    // The model caps its scores smoothly; that keeps their order, so only
    // these few need it.
    const double cap = hdr.logit_softcap;
    double weights[TOP_K_MAX];
    double top = values[0];
    if (cap > 0) {
      top = tanh_d(top / cap) * cap;
    }
    double total = 0;
    for (uint32_t i = 0; i < count; ++i) {
      double value = values[i];
      if (cap > 0) {
        value = tanh_d(value / cap) * cap;
      }
      weights[i] = exp_d((value - top) / how.temperature);
      total += weights[i];
    }
    double kept = 0;
    uint32_t keep = count;
    for (uint32_t i = 0; i < count; ++i) {
      kept += weights[i];
      if (kept >= how.top_p * total) {
        keep = i + 1;
        break;
      }
    }
    // xorshift64*: a number in [0, kept).
    how.random ^= how.random >> 12;
    how.random ^= how.random << 25;
    how.random ^= how.random >> 27;
    const uint64_t bits = how.random * 0x2545F4914F6CDD1DULL;
    double pick = static_cast<double>(bits >> 11) *
                  (1.0 / 9007199254740992.0) * kept;
    for (uint32_t i = 0; i < keep; ++i) {
      pick -= weights[i];
      if (pick < 0) {
        return ids[i];
      }
    }
    return ids[keep - 1];
  }

 private:
  bool use_npu_ = false;
  Matrix embedding_;
  Matrix ple_model_;
  const float* norm_ple_ = nullptr;
  Layer* layers_ = nullptr;
  const float* norm_final_ = nullptr;

  float* x_ = nullptr;       // [dim] the residual stream
  float* t0_ = nullptr;      // [dim]
  float* q_ = nullptr;       // queries
  float* mixed_ = nullptr;   // attention's output
  float* gate_ = nullptr;    // the MLP's two halves
  float* up_ = nullptr;
  float* scores_ = nullptr;  // [ctx]
  uint64_t* act_ = nullptr;  // the widest vector, quantised
  int64_t* totals_ = nullptr;  // a 4-bit matrix's rows' totals (MATVEC4)
  float* keys_ = nullptr;    // per unshared layer: [ctx][kv_heads * head_dim]
  float* values_ = nullptr;  // the same
  float* ple_ = nullptr;     // [layers][ple_dim] this token's per-layer inputs
  uint8_t* ple_record_ = nullptr;  // its row of the table, as read
  float* gelu_ = nullptr;          // GELU at GELU_STEPS + 2 points
  double* inv_freq_local_ = nullptr;
  double* inv_freq_global_ = nullptr;
  float* rope_local_ = nullptr;   // cos, then sin, of this position's angles
  float* rope_global_ = nullptr;
  uint32_t turning_global_ = 0;   // the pairs of a global head that turn

  static constexpr bool is_global(const Header& h, uint32_t layer) {
    return ((h.global_layers >> layer) & 1) != 0;
  }
  static constexpr uint32_t head_dim(const Header& h, uint32_t layer) {
    return is_global(h, layer) ? h.head_dim_global : h.head_dim_local;
  }
  static constexpr uint32_t mlp_width(const Header& h, uint32_t layer) {
    return h.hidden * (layer >= h.first_shared ? h.mlp_shared_factor : 1);
  }
  // The layer a shared layer takes keys and values from: the last of its
  // kind below `first_shared`, or `first_shared` if there is none.
  static constexpr uint32_t kv_source(const Header& h, uint32_t layer) {
    for (uint32_t l = h.first_shared; l > 0; --l) {
      if (is_global(h, l - 1) == is_global(h, layer)) {
        return l - 1;
      }
    }
    return h.first_shared;
  }
  // The longest vector any matrix takes or gives, the scores apart.
  static constexpr uint64_t widest_vector(const Header& h) {
    const uint64_t hd = h.head_dim_local > h.head_dim_global
                            ? h.head_dim_local
                            : h.head_dim_global;
    uint64_t widest = h.dim;
    const uint64_t qd = uint64_t{h.heads} * hd;
    const uint64_t mlp = uint64_t{h.hidden} * h.mlp_shared_factor;
    widest = qd > widest ? qd : widest;
    widest = mlp > widest ? mlp : widest;
    widest = h.ple_dim > widest ? h.ple_dim : widest;
    return widest;
  }

  template <typename Source, typename T>
  static bool take(Source& source, T** out, uint64_t count) {
    *out = static_cast<T*>(
        source.alloc(pad16((count == 0 ? 1 : count) * sizeof(T))));
    return *out != nullptr;
  }

  // Reads the file's arrays in order.
  template <typename Source>
  struct Cursor {
    Source& source;
    uint64_t at;
    LoadError error;

    template <typename T>
    void array(const T** out, uint64_t count) {
      if (error != LoadError::None) {
        return;
      }
      const uint64_t bytes = pad16(count * sizeof(T));
      void* memory = source.alloc(bytes == 0 ? 16 : bytes);
      if (memory == nullptr) {
        error = LoadError::NoMemory;
        return;
      }
      if (bytes != 0 && !source.read(memory, at, bytes)) {
        error = LoadError::Read;
        return;
      }
      at += bytes;
      *out = static_cast<const T*>(memory);
    }

    void matrix(Matrix* m, uint32_t rows, uint32_t cols, uint32_t bits = 8) {
      m->rows = rows;
      m->cols = cols;
      m->bits = bits;
      if (bits == 4) {
        const uint64_t groups = (uint64_t{rows} + Q4_ROWS - 1) / Q4_ROWS;
        array(&m->stream, groups * (cols / Q4_BLOCK) * Q4_WORDS);
        array(&m->scale, groups * Q4_ROWS);
        array(&m->k, groups * Q4_ROWS);
        return;
      }
      array(&m->blocked, uint64_t{rows} * cols / 8);
      array(&m->scale, rows);
      array(&m->sum, rows);
    }
  };

  // The tokenizer's tables refer only to themselves.
  bool tables_ok() const {
    if (tok_offsets[0] != 0 || tok_offsets[hdr.vocab] != hdr.tok_text_bytes) {
      return false;
    }
    for (uint32_t i = 0; i < hdr.vocab; ++i) {
      if (tok_offsets[i] > tok_offsets[i + 1]) {
        return false;
      }
    }
    for (uint32_t i = 0; i < hdr.tok_lookup_count; ++i) {
      if (tok_lookup[i] >= hdr.vocab) {
        return false;
      }
    }
    for (uint32_t i = 0; i < hdr.tok_user_count; ++i) {
      if (tok_user[i] >= hdr.vocab) {
        return false;
      }
    }
    for (uint32_t i = 0; i < 256; ++i) {
      if (tok_byte_ids[i] != NO_TOKEN && tok_byte_ids[i] >= hdr.vocab) {
        return false;
      }
    }
    for (uint32_t i = 0; i < hdr.tok_merge_count; ++i) {
      if (tok_merge_results[i] >= hdr.vocab) {
        return false;
      }
    }
    const uint32_t specials[] = {hdr.tok_bos, hdr.tok_eos, hdr.tok_unk,
                                 hdr.tok_turn_start, hdr.tok_turn_end};
    for (const uint32_t id : specials) {
      if (id >= hdr.vocab) {
        return false;
      }
    }
    return true;
  }

  // The input embedding of `token`: one row of the matrix, picked out of
  // the words it shares with seven others.
  void embed(uint32_t token, float* out) const {
    const uint32_t cols = embedding_.cols;
    const auto* bytes = reinterpret_cast<const uint8_t*>(embedding_.blocked) +
                        uint64_t{token / 8} * cols * 8 + token % 8;
    const float scale = embedding_.scale[token] * hdr.embed_scale;
    for (uint32_t i = 0; i < cols; ++i) {
      out[i] = static_cast<float>(static_cast<int32_t>(bytes[uint64_t{i} * 8]) -
                                  128) *
               scale;
    }
  }

  // out = x / rms(x) * weight, or just x / rms(x) with no weight. `out` may
  // be `x`.
  void rms_norm(const float* x, const float* weight, uint32_t n,
                float* out) const {
    float squares = 0;
    for (uint32_t i = 0; i < n; ++i) {
      squares += x[i] * x[i];
    }
    const float inv =
        1.0f / sqrt_f(squares / static_cast<float>(n) + hdr.norm_eps);
    if (weight == nullptr) {
      for (uint32_t i = 0; i < n; ++i) {
        out[i] = x[i] * inv;
      }
      return;
    }
    for (uint32_t i = 0; i < n; ++i) {
      out[i] = x[i] * inv * weight[i];
    }
  }

  // Rotary position: turns each of the first `turning` pairs (v[i],
  // v[i + half]) by its angle.
  static void rotate(float* v, const float* cosines, const float* sines,
                     uint32_t turning, uint32_t half) {
    for (uint32_t i = 0; i < turning; ++i) {
      const float a = v[i];
      const float b = v[i + half];
      v[i] = a * cosines[i] - b * sines[i];
      v[i + half] = b * cosines[i] + a * sines[i];
    }
  }

  static float dot(const float* a, const float* b, uint32_t n) {
    float s0 = 0;
    float s1 = 0;
    float s2 = 0;
    float s3 = 0;
    uint32_t i = 0;
    for (; i + 4 <= n; i += 4) {
      s0 += a[i] * b[i];
      s1 += a[i + 1] * b[i + 1];
      s2 += a[i + 2] * b[i + 2];
      s3 += a[i + 3] * b[i + 3];
    }
    for (; i < n; ++i) {
      s0 += a[i] * b[i];
    }
    return (s0 + s1) + (s2 + s3);
  }

  static void add_scaled(float* out, const float* v, float scale, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) {
      out[i] += v[i] * scale;
    }
  }

  // GELU, the tanh form the model was trained with.
  static float gelu_exact(float x) {
    const double v = x;
    return static_cast<float>(
        0.5 * v *
        (1.0 + tanh_d(0.7978845608028654 * (v + 0.044715 * v * v * v))));
  }

  // The same from a table, a straight line between its points: the MLPs
  // call it tens of thousands of times a layer, and the exact one is an
  // `exp` each. Between -GELU_RANGE and GELU_RANGE the line is within 2e-6
  // of the curve; beyond, the curve is 0 or x to more places than a float
  // has.
  static constexpr float GELU_RANGE = 8.0f;
  static constexpr float GELU_PER_UNIT = 256.0f;
  static constexpr uint32_t GELU_STEPS =
      static_cast<uint32_t>(2 * GELU_RANGE * GELU_PER_UNIT);

  float gelu(float x) const {
    if (!(x > -GELU_RANGE)) {
      return 0.0f;
    }
    if (!(x < GELU_RANGE)) {
      return x;
    }
    const float at = (x + GELU_RANGE) * GELU_PER_UNIT;
    const uint32_t index = static_cast<uint32_t>(at);
    const float below = gelu_[index];
    return below + (at - static_cast<float>(index)) * (gelu_[index + 1] - below);
  }

  // Quantises `x` (n values, n a multiple of 4) into `act_` (MATVEC).
  Activations quantise(const float* x, uint32_t n) {
    const uint32_t level = act_level(n);
    float peak = 0;
    for (uint32_t i = 0; i < n; ++i) {
      const float v = x[i] < 0 ? -x[i] : x[i];
      peak = v > peak ? v : peak;
    }
    const float inv = peak > 0 ? static_cast<float>(level) / peak : 0.0f;
    const int32_t limit = static_cast<int32_t>(level);
    int64_t sum = 0;
    for (uint32_t i = 0; i < n; i += 4) {
      uint64_t word = 0;
      for (uint32_t lane = 0; lane < 4; ++lane) {
        const float f = x[i + lane] * inv;
        int32_t q = static_cast<int32_t>(f + (f >= 0 ? 0.5f : -0.5f));
        q = q > limit ? limit : q < -limit ? -limit : q;
        sum += q;
        word |= static_cast<uint64_t>(static_cast<uint32_t>(q + limit))
                << (16 * lane);
      }
      act_[i / 4] = word;
    }
    return Activations{act_, peak > 0 ? peak / static_cast<float>(level) : 0.0f,
                       sum, level};
  }

  // The same for a 4-bit matrix (MATVEC4): `n` is a multiple of Q4_BLOCK.
  Activations quantise4(const float* x, uint32_t n) {
    constexpr int32_t LIMIT = static_cast<int32_t>(Q4_LEVEL);
    float peak = 0;
    for (uint32_t i = 0; i < n; ++i) {
      const float v = x[i] < 0 ? -x[i] : x[i];
      peak = v > peak ? v : peak;
    }
    const float inv = peak > 0 ? static_cast<float>(Q4_LEVEL) / peak : 0.0f;
    uint64_t* out = act_;
    for (uint32_t block = 0; block < n; block += Q4_BLOCK) {
      int64_t sum = 0;
      for (uint32_t i = block; i < block + Q4_BLOCK; i += 4) {
        uint64_t word = 0;
        for (uint32_t lane = 0; lane < 4; ++lane) {
          const float f = x[i + lane] * inv;
          int32_t q = static_cast<int32_t>(f + (f >= 0 ? 0.5f : -0.5f));
          q = q > LIMIT ? LIMIT : q < -LIMIT ? -LIMIT : q;
          sum += q;
          word |= static_cast<uint64_t>(static_cast<uint32_t>(q + LIMIT))
                  << (16 * lane);
        }
        *out++ = word;
      }
      *out++ = static_cast<uint64_t>(8 * sum);
    }
    return Activations{
        act_, peak > 0 ? peak / static_cast<float>(Q4_LEVEL) : 0.0f, 0,
        Q4_LEVEL};
  }

  // Quantises `x` for the matrices of the layers.
  Activations quantise_layer(const float* x, uint32_t n) {
    return hdr.layer_bits == 4 ? quantise4(x, n) : quantise(x, n);
  }

  // y = the first `rows` rows of m, times x.
  void matvec(const Matrix& m, const Activations& x, float* y,
              uint32_t rows) {
    if (m.bits == 4) {
      matvec4(m, x, y, rows);
    } else {
      matvec8(m, x, y, rows);
    }
  }

  // The 16-bit scale of row `r` of a group, from the four words after a
  // block's weights.
  static int64_t block_scale(const uint64_t* scales, uint32_t r) {
    return static_cast<int16_t>(scales[r / 4] >> (16 * (r % 4)));
  }

  // The 4-bit kernel (MATVEC4): for each of `groups` groups of a 4-bit
  // matrix's rows, with `blocks` blocks of columns each, the rows' Q4_ROWS
  // totals: the sum over the blocks of the block's scale times (the sum of
  // weight * activation over the block, less 8 times the sum of the block's
  // signed activations). gemma/matvec4.S is the same for CHERI RISC-V.
  static void matvec4_totals(const uint64_t* w_base, const uint64_t* activations,
                             uint64_t groups, uint64_t blocks,
                             int64_t* totals_base) {
    constexpr uint64_t PICK = 0xFULL | (0xFULL << 20) | (0xFULL << 40);
    constexpr uint64_t LANE = 0xFFFFF;
#if defined(_OPENMP)
#pragma omp parallel for schedule(static) if (groups >= 32)
#endif
    for (uint64_t g = 0; g < groups; ++g) {
      const uint64_t* w = w_base + g * blocks * Q4_WORDS;
      int64_t* totals = totals_base + g * Q4_ROWS;
      // The rows' totals. Row 5j + i of the group is lane j of sum i.
      int64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0;
      int64_t t5 = 0, t6 = 0, t7 = 0, t8 = 0, t9 = 0;
      int64_t t10 = 0, t11 = 0, t12 = 0, t13 = 0, t14 = 0;
      const uint64_t* acts = activations;
      for (uint64_t b = 0; b < blocks; ++b) {
        uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0, s4 = 0;
        for (uint32_t c = 0; c < Q4_BLOCK; c += 4) {
          uint64_t four = *acts++;
          uint64_t v = w[0];
          uint64_t a = four & 0xFFFF;
          s0 += (v & PICK) * a;
          s1 += ((v >> 4) & PICK) * a;
          s2 += ((v >> 8) & PICK) * a;
          s3 += ((v >> 12) & PICK) * a;
          s4 += ((v >> 16) & PICK) * a;
          v = w[1];
          a = (four >> 16) & 0xFFFF;
          s0 += (v & PICK) * a;
          s1 += ((v >> 4) & PICK) * a;
          s2 += ((v >> 8) & PICK) * a;
          s3 += ((v >> 12) & PICK) * a;
          s4 += ((v >> 16) & PICK) * a;
          v = w[2];
          a = (four >> 32) & 0xFFFF;
          s0 += (v & PICK) * a;
          s1 += ((v >> 4) & PICK) * a;
          s2 += ((v >> 8) & PICK) * a;
          s3 += ((v >> 12) & PICK) * a;
          s4 += ((v >> 16) & PICK) * a;
          v = w[3];
          a = four >> 48;
          s0 += (v & PICK) * a;
          s1 += ((v >> 4) & PICK) * a;
          s2 += ((v >> 8) & PICK) * a;
          s3 += ((v >> 12) & PICK) * a;
          s4 += ((v >> 16) & PICK) * a;
          w += 4;
        }
        // The block's sums, less 8 times the sum of its activations (a
        // weight is u - 8), times the block's scale for each row.
        const int64_t c8 = static_cast<int64_t>(*acts++);
        t0 += block_scale(w, 0) * (static_cast<int64_t>(s0 & LANE) - c8);
        t1 += block_scale(w, 1) * (static_cast<int64_t>(s1 & LANE) - c8);
        t2 += block_scale(w, 2) * (static_cast<int64_t>(s2 & LANE) - c8);
        t3 += block_scale(w, 3) * (static_cast<int64_t>(s3 & LANE) - c8);
        t4 += block_scale(w, 4) * (static_cast<int64_t>(s4 & LANE) - c8);
        t5 += block_scale(w, 5) *
              (static_cast<int64_t>((s0 >> 20) & LANE) - c8);
        t6 += block_scale(w, 6) *
              (static_cast<int64_t>((s1 >> 20) & LANE) - c8);
        t7 += block_scale(w, 7) *
              (static_cast<int64_t>((s2 >> 20) & LANE) - c8);
        t8 += block_scale(w, 8) *
              (static_cast<int64_t>((s3 >> 20) & LANE) - c8);
        t9 += block_scale(w, 9) *
              (static_cast<int64_t>((s4 >> 20) & LANE) - c8);
        t10 += block_scale(w, 10) * (static_cast<int64_t>(s0 >> 40) - c8);
        t11 += block_scale(w, 11) * (static_cast<int64_t>(s1 >> 40) - c8);
        t12 += block_scale(w, 12) * (static_cast<int64_t>(s2 >> 40) - c8);
        t13 += block_scale(w, 13) * (static_cast<int64_t>(s3 >> 40) - c8);
        t14 += block_scale(w, 14) * (static_cast<int64_t>(s4 >> 40) - c8);
        w += 4;
      }
      const int64_t group[Q4_ROWS] = {t0, t1, t2,  t3,  t4,  t5,  t6, t7,
                                      t8, t9, t10, t11, t12, t13, t14};
      for (uint32_t r = 0; r < Q4_ROWS; ++r) {
        totals[r] = group[r];
      }
    }
  }

  // y = the first `rows` rows of a 4-bit matrix m, times x (MATVEC4).
  void matvec4(const Matrix& m, const Activations& x, float* y,
               uint32_t rows) {
    const uint32_t groups = (rows + Q4_ROWS - 1) / Q4_ROWS;
#if defined(GEMMA_MATVEC4_ASM)
    gemma_matvec4(m.stream, x.words, groups, m.cols / Q4_BLOCK, totals_);
#else
    matvec4_totals(m.stream, x.words, groups, m.cols / Q4_BLOCK, totals_);
#endif
    // What is left of the activations' offset: `level` times k, for each
    // row (format.hpp). Then the rows' scales.
    const int64_t level = x.level;
    const float* scale = m.scale;
    const int64_t* k = m.k;
    const float act_scale = x.scale;
    for (uint32_t r = 0; r < rows; ++r) {
      y[r] = static_cast<float>(totals_[r] - level * k[r]) *
             (scale[r] * act_scale);
    }
  }

  // y = the first `rows` rows of an 8-bit matrix m, times x (MATVEC).
  // `rows` is a multiple of 8.
  static void matvec8(const Matrix& m, const Activations& x, float* y,
                      uint32_t rows) {
    constexpr uint64_t LOW = 0xFFFFFFFFULL;
    const uint32_t cols = m.cols;
    const uint32_t groups = rows / 8;
    const uint64_t* weights = m.blocked;
    const float* scale = m.scale;
    const int32_t* row_sum = m.sum;
    const int64_t level = x.level;
    const int64_t bias = 128 * x.sum;
#if defined(GEMMA_MATVEC8_ASM)
    constexpr uint32_t BATCH_GROUPS = 64;
    alignas(16) uint64_t lane_buf[BATCH_GROUPS * 4];
    uint32_t done = 0;
    while (done < groups) {
      const uint32_t batch =
          (groups - done) < BATCH_GROUPS ? (groups - done) : BATCH_GROUPS;
      gemma_matvec8(weights, x.words, batch, cols, lane_buf);
      for (uint32_t g = 0; g < batch; ++g) {
        const uint64_t s0 = lane_buf[4 * g + 0];
        const uint64_t s1 = lane_buf[4 * g + 1];
        const uint64_t s2 = lane_buf[4 * g + 2];
        const uint64_t s3 = lane_buf[4 * g + 3];
        const uint64_t lanes[8] = {s0 & LOW, s1 & LOW, s2 & LOW, s3 & LOW,
                                   s0 >> 32, s1 >> 32, s2 >> 32, s3 >> 32};
        for (uint32_t r = 0; r < 8; ++r) {
          const int64_t products =
              static_cast<int64_t>(lanes[r]) - level * row_sum[r] - bias;
          y[r] = static_cast<float>(products) * (scale[r] * x.scale);
        }
        scale += 8;
        row_sum += 8;
        y += 8;
      }
      weights += uint64_t{batch} * cols;
      done += batch;
    }
#else
    constexpr uint64_t LANES = 0x000000FF000000FFULL;
#if defined(_OPENMP)
#pragma omp parallel for schedule(static) if (groups >= 64)
#endif
    for (uint32_t g = 0; g < groups; ++g) {
      const uint64_t* w_ptr = weights + uint64_t{g} * cols;
      const float* sc = scale + uint64_t{g} * 8;
      const int32_t* rs = row_sum + uint64_t{g} * 8;
      float* yg = y + uint64_t{g} * 8;
      uint64_t s0 = 0;
      uint64_t s1 = 0;
      uint64_t s2 = 0;
      uint64_t s3 = 0;
      const uint64_t* acts = x.words;
      for (uint32_t c = 0; c < cols; c += 4) {
        const uint64_t four = *acts++;
        uint64_t w = w_ptr[0];
        uint64_t a = four & 0xFFFF;
        s0 += (w & LANES) * a;
        s1 += ((w >> 8) & LANES) * a;
        s2 += ((w >> 16) & LANES) * a;
        s3 += ((w >> 24) & LANES) * a;
        w = w_ptr[1];
        a = (four >> 16) & 0xFFFF;
        s0 += (w & LANES) * a;
        s1 += ((w >> 8) & LANES) * a;
        s2 += ((w >> 16) & LANES) * a;
        s3 += ((w >> 24) & LANES) * a;
        w = w_ptr[2];
        a = (four >> 32) & 0xFFFF;
        s0 += (w & LANES) * a;
        s1 += ((w >> 8) & LANES) * a;
        s2 += ((w >> 16) & LANES) * a;
        s3 += ((w >> 24) & LANES) * a;
        w = w_ptr[3];
        a = four >> 48;
        s0 += (w & LANES) * a;
        s1 += ((w >> 8) & LANES) * a;
        s2 += ((w >> 16) & LANES) * a;
        s3 += ((w >> 24) & LANES) * a;
        w_ptr += 4;
      }
      // Rows 0..3 are the low lanes of s0..s3, rows 4..7 the high ones.
      const uint64_t lanes[8] = {s0 & LOW, s1 & LOW, s2 & LOW, s3 & LOW,
                                 s0 >> 32, s1 >> 32, s2 >> 32, s3 >> 32};
      for (uint32_t r = 0; r < 8; ++r) {
        const int64_t products =
            static_cast<int64_t>(lanes[r]) - level * rs[r] - bias;
        yg[r] = static_cast<float>(products) * (sc[r] * x.scale);
      }
    }
#endif
  }
};

}  // namespace gemma
