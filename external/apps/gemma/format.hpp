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

// format.hpp - The model file `gemma.cpp` reads
//
// One file, little-endian, written by tools/gemma_convert.py from a Gemma 4
// checkpoint with per-layer embeddings (E2B, E4B) or a Gemma 3 text
// checkpoint (270M, 1B): a header, the tokenizer's tables, the weights, and
// for Gemma 4 the per-layer embedding table. Nothing in it is a pointer and
// nothing is trusted: the reader takes every size from the header, checks
// them against each other and against the file's length, and reads the
// sections in the order below. A model without per-layer embeddings has
// `ple_dim` 0, and none of what is marked (P).
//
//   Header                     HEADER_BYTES
//   tokenizer (each padded to 16 bytes)
//     u32 offsets[vocab + 1]   piece i is text[offsets[i] .. offsets[i + 1])
//     u8  text[text_bytes]
//     u8  types[vocab]         PIECE_*
//     u32 lookup[lookup_count] ids of the pieces that are one character,
//                              sorted by their bytes: what text starts as
//     u32 user[user_count]     ids of the pieces matched whole before that,
//                              sorted by their bytes
//     u32 byte_ids[256]        the piece for each byte value, or NO_TOKEN
//     u64 merge_keys[merges]   (left id << 32) | right id, sorted
//     u32 merge_results[merges]  the piece the two become
//     u32 merge_ranks[merges]  the lower, the sooner they are joined
//   weights (each array padded to 16 bytes), all read into memory:
//     embedding                matrix [vocab][dim]
//     per-layer projection     matrix [layers * ple_dim][dim] (P)
//     per-layer norm           f32 [ple_dim] (P)
//     for each layer, with hd its head size (global or local), and mlp =
//     hidden, times mlp_shared_factor from layer first_shared on:
//       norms                  f32 [dim] x 4: before attention, after it,
//                              before the MLP, after it; f32 [dim]: after
//                              the per-layer input (P); f32 [hd]: queries;
//                              f32 [hd]: keys (layers below first_shared
//                              only). A norm's weight is what the result is
//                              multiplied by.
//       scalar                 f32 [4]: [0] multiplies the layer's output
//       matrices               q [heads * hd][dim]; k and v [kv_heads *
//                              hd][dim] (below first_shared only); o [dim]
//                              [heads * hd]; gate and up [mlp][dim]; down
//                              [dim][mlp]; per-layer gate [ple_dim][dim]
//                              (P); per-layer projection [dim][ple_dim] (P)
//     final norm               f32 [dim]
//   per-layer embeddings (P)   vocab records of ple_record_bytes, left on
//                              disk and read one a token: for each layer
//                              its ple_dim bytes round(w / scale) + 128,
//                              then f32 scale[layers]
//
// A MATRIX [rows][cols] is quantised to 8 bits a row and stored for the
// kernel that multiplies it (engine.hpp, MATVEC):
//     u8  blocked[rows * cols] weight (r, c) is the byte at
//                              ((r / 8) * cols + c) * 8 + r % 8, and holds
//                              round(w / scale[r]) + 128
//     f32 scale[rows]
//     i32 sum[rows]            the sum of row r's bytes
// `rows` is a multiple of 8 and `cols` of 4.
//
// With `layer_bits` 4 the matrices of the layers (not the embedding, nor the
// per-layer projection that follows it) are 4-BIT MATRICES instead: Q4_0, the
// quantisation the model's quantisation-aware checkpoints were trained for.
// A weight is d * (u - 8), with u in 0..15 and one d for every Q4_BLOCK
// weights of a row; here d is scale[r] * m, with m a 16-bit integer. Rows
// are taken Q4_ROWS at a time (the last group is filled up with zero rows),
// and a group is stored as the kernel reads it (engine.hpp, MATVEC4):
//     u64 stream[groups * (cols / Q4_BLOCK) * Q4_WORDS]
//                              for each group, for each block of columns:
//                              Q4_BLOCK words, one a column, whose nibble i
//                              (bits 4i..4i+3) is u of row i of the group;
//                              then 4 words that hold, 16 bits each, m of
//                              rows 0..14 of the group for this block
//     f32 scale[groups * Q4_ROWS]
//     i64 k[groups * Q4_ROWS]  for each row, the sum over its blocks of m
//                              times the sum of the block's u
// `cols` is a multiple of Q4_BLOCK.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace gemma {

constexpr uint64_t FILE_MAGIC = 0x414D4547544E4753ULL;  // "SGNTGEMA"
constexpr uint32_t FILE_VERSION = 4;
constexpr uint32_t HEADER_BYTES = 512;
constexpr uint32_t NO_TOKEN = 0xFFFFFFFFu;
constexpr uint32_t STOPS_MAX = 4;

// A 4-bit matrix (below): rows to a group, columns to a block, and the
// 64-bit words a block of a group takes.
constexpr uint32_t Q4_ROWS = 15;
constexpr uint32_t Q4_BLOCK = 32;
constexpr uint32_t Q4_WORDS = Q4_BLOCK + 4;

// Header::flags.
constexpr uint32_t FLAG_VALUE_NORM = 1;  // attention's values are normalised

// A piece's type.
constexpr uint8_t PIECE_NORMAL = 1;
constexpr uint8_t PIECE_CONTROL = 3;  // never text: in or out
constexpr uint8_t PIECE_USER = 4;     // matched whole
constexpr uint8_t PIECE_BYTE = 6;     // one byte the vocabulary has no
                                      // character for

struct Header {
  uint64_t magic;    // FILE_MAGIC
  uint32_t version;  // FILE_VERSION
  uint32_t header_bytes;
  uint64_t file_bytes;

  // The model.
  uint32_t vocab;
  uint32_t dim;
  uint32_t layers;
  uint32_t heads;
  uint32_t kv_heads;
  uint32_t head_dim_local;
  uint32_t head_dim_global;
  uint32_t hidden;             // the MLP's width
  uint32_t mlp_shared_factor;  // ... times this from layer first_shared on
  uint32_t ple_dim;            // a layer's share of a per-layer embedding;
                               // 0: the model has none
  uint32_t first_shared;       // layers from here on have no keys or values
                               // of their own: they use those of the last
                               // layer of their kind below
  uint32_t sliding_window;     // a local layer attends to this many positions
  uint32_t ctx_max;            // positions the model was trained for
  uint32_t layer_bits;         // 8, or 4: the layers' matrices are 4-bit
  uint64_t global_layers;      // bit l: layer l is global
  float rope_local_base;
  float rope_global_base;
  float rope_global_fraction;  // of a global head's pairs, those that turn
  float norm_eps;
  float embed_scale;      // multiplies the input embedding
  float ple_embed_scale;  // multiplies the per-layer embedding
  float logit_softcap;    // 0: none
  float attn_scale;       // multiplies the attention scores

  // The tokenizer.
  uint32_t tok_bos;
  uint32_t tok_eos;
  uint32_t tok_pad;
  uint32_t tok_unk;
  uint32_t tok_turn_start;
  uint32_t tok_turn_end;
  uint32_t tok_stop[STOPS_MAX];  // the tokens that end a reply
  uint32_t tok_stop_count;
  uint32_t tok_text_bytes;
  uint32_t tok_lookup_count;
  uint32_t tok_user_count;
  uint32_t tok_merge_count;
  uint32_t flags;  // FLAG_*

  // Where the sections start.
  uint64_t off_tok_offsets;
  uint64_t off_tok_text;
  uint64_t off_tok_types;
  uint64_t off_tok_lookup;
  uint64_t off_tok_user;
  uint64_t off_tok_byte_ids;
  uint64_t off_tok_merge_keys;
  uint64_t off_tok_merge_results;
  uint64_t off_tok_merge_ranks;
  uint64_t off_weights;
  uint64_t off_ple;
  uint64_t ple_record_bytes;

  uint8_t reserved_[HEADER_BYTES - 280];
};
static_assert(sizeof(Header) == HEADER_BYTES, "Header is HEADER_BYTES long");

constexpr uint64_t pad16(uint64_t bytes) { return (bytes + 15) & ~uint64_t{15}; }

// The bytes a matrix takes in the file.
constexpr uint64_t matrix_bytes(uint64_t rows, uint64_t cols) {
  return pad16(rows * cols) + pad16(rows * 4) + pad16(rows * 4);
}

// The bytes a 4-bit matrix takes in the file.
constexpr uint64_t matrix4_bytes(uint64_t rows, uint64_t cols) {
  const uint64_t groups = (rows + Q4_ROWS - 1) / Q4_ROWS;
  return pad16(groups * (cols / Q4_BLOCK) * Q4_WORDS * 8) +
         pad16(groups * Q4_ROWS * 4) + pad16(groups * Q4_ROWS * 8);
}

// The bytes a matrix of a layer takes in the file.
constexpr uint64_t layer_matrix_bytes(uint32_t bits, uint64_t rows,
                                      uint64_t cols) {
  return bits == 4 ? matrix4_bytes(rows, cols) : matrix_bytes(rows, cols);
}

// The bytes a vector of floats takes in the file.
constexpr uint64_t vector_bytes(uint64_t count) { return pad16(count * 4); }

}  // namespace gemma
