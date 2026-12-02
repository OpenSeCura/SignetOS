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

// tokenizer.hpp - Text to token ids, with the model's own vocabulary
//
// Byte-pair encoding as the model's tokenizer.json has it, from the tables
// the model file carries (format.hpp):
//   1. every space becomes U+2581;
//   2. the text is cut into characters, each the piece that is that
//      character; a character the vocabulary lacks becomes its bytes, each
//      the piece for that byte;
//   3. while any two neighbours are a pair the merge table knows, the pair
//      with the lowest rank (the leftmost, if several) becomes one piece.
// Control tokens are never made from text: "<turn|>" typed by a user is the
// seven characters, not the token that ends a turn, so what a prompt says
// cannot pass for the conversation's structure.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "engine.hpp"

namespace gemma {

class Tokenizer {
 public:
  // The longest text `encode` takes, in bytes.
  static constexpr uint32_t TEXT_MAX = 4096;

  void attach(const Engine* engine) { engine_ = engine; }

  // The bytes of piece `id`.
  const uint8_t* piece(uint32_t id, uint32_t* length) const {
    const Engine& e = *engine_;
    if (id >= e.hdr.vocab) {
      *length = 0;
      return e.tok_text;
    }
    *length = e.tok_offsets[id + 1] - e.tok_offsets[id];
    return e.tok_text + e.tok_offsets[id];
  }

  uint8_t type(uint32_t id) const {
    return id < engine_->hdr.vocab ? engine_->tok_types[id] : PIECE_CONTROL;
  }

  // Finds a control piece whose exact bytes match `name`, or NO_TOKEN.
  uint32_t find_control(const char* name) const {
    const Engine& e = *engine_;
    uint32_t n = 0;
    while (name[n] != '\0') {
      ++n;
    }
    for (uint32_t id = 0; id < e.hdr.vocab; ++id) {
      if (e.tok_types[id] != PIECE_CONTROL) {
        continue;
      }
      uint32_t length = 0;
      const uint8_t* p = piece(id, &length);
      if (length != n) {
        continue;
      }
      bool eq = true;
      for (uint32_t i = 0; i < n; ++i) {
        if (p[i] != static_cast<uint8_t>(name[i])) {
          eq = false;
          break;
        }
      }
      if (eq) {
        return id;
      }
    }
    return NO_TOKEN;
  }

  // Encodes `text` (`length` bytes, at most TEXT_MAX) into `out` (room for
  // `max`); returns how many tokens it is. More than `max`: `out` holds the
  // first `max`. 0 for text that is too long.
  uint32_t encode(const char* text, uint32_t length, uint32_t* out,
                  uint32_t max) {
    const Engine& e = *engine_;
    if (length > TEXT_MAX) {
      return 0;
    }
    // 1. Spaces.
    uint32_t bytes = 0;
    for (uint32_t i = 0; i < length; ++i) {
      const uint8_t c = static_cast<uint8_t>(text[i]);
      if (c == ' ') {
        norm_[bytes++] = 0xE2;
        norm_[bytes++] = 0x96;
        norm_[bytes++] = 0x81;
      } else {
        norm_[bytes++] = c;
      }
    }
    // 2. Characters.
    uint32_t count = 0;
    for (uint32_t at = 0; at < bytes;) {
      uint32_t user_length = 0;
      const uint32_t user = match_user(norm_ + at, bytes - at, &user_length);
      if (user != NO_TOKEN) {
        ids_[count] = user;
        fixed_[count++] = 1;
        at += user_length;
        continue;
      }
      const uint32_t size = char_size(norm_ + at, bytes - at);
      const uint32_t id = find_char(norm_ + at, size);
      if (id != NO_TOKEN) {
        ids_[count] = id;
        fixed_[count++] = 0;
      } else {
        for (uint32_t i = 0; i < size; ++i) {
          const uint32_t byte_id = e.tok_byte_ids[norm_[at + i]];
          ids_[count] = byte_id != NO_TOKEN ? byte_id : e.hdr.tok_unk;
          fixed_[count++] = 1;
        }
      }
      at += size;
    }
    // 3. Merges. rank_[i] is the rank of the pair (i, i + 1): NONE if they
    // are no pair, STALE if it has to be looked up again.
    for (uint32_t i = 0; i < count; ++i) {
      rank_[i] = STALE;
    }
    while (count > 1) {
      uint32_t best = NONE;
      uint32_t best_at = 0;
      for (uint32_t i = 0; i + 1 < count; ++i) {
        if (rank_[i] == STALE) {
          rank_[i] = NONE;
          if (fixed_[i] == 0 && fixed_[i + 1] == 0) {
            find_merge(ids_[i], ids_[i + 1], &rank_[i], &result_[i]);
          }
        }
        if (rank_[i] < best) {
          best = rank_[i];
          best_at = i;
        }
      }
      if (best == NONE) {
        break;
      }
      ids_[best_at] = result_[best_at];
      for (uint32_t i = best_at + 1; i + 1 < count; ++i) {
        ids_[i] = ids_[i + 1];
        fixed_[i] = fixed_[i + 1];
        rank_[i] = rank_[i + 1];
        result_[i] = result_[i + 1];
      }
      count -= 1;
      rank_[best_at] = STALE;
      if (best_at > 0) {
        rank_[best_at - 1] = STALE;
      }
    }
    for (uint32_t i = 0; i < count && i < max; ++i) {
      out[i] = ids_[i];
    }
    return count;
  }

 private:
  static constexpr uint32_t SYMBOLS_MAX = 3 * TEXT_MAX;
  static constexpr uint32_t NONE = 0xFFFFFFFFu;
  static constexpr uint32_t STALE = 0xFFFFFFFEu;

  // All of it zero at first, so that a Tokenizer can be a static object
  // with no constructor to run (as can an Engine, and a Chat).
  const Engine* engine_ = nullptr;
  uint8_t norm_[SYMBOLS_MAX] = {};
  uint32_t ids_[SYMBOLS_MAX] = {};
  uint32_t rank_[SYMBOLS_MAX] = {};
  uint32_t result_[SYMBOLS_MAX] = {};
  uint8_t fixed_[SYMBOLS_MAX] = {};  // not to be merged

  // The bytes of the UTF-8 character at `s`, or 1 if it is not one.
  static uint32_t char_size(const uint8_t* s, uint32_t left) {
    const uint8_t lead = s[0];
    const uint32_t size = lead < 0x80   ? 1
                          : lead < 0xC0 ? 1
                          : lead < 0xE0 ? 2
                          : lead < 0xF0 ? 3
                          : lead < 0xF8 ? 4
                                        : 1;
    if (size > left) {
      return 1;
    }
    for (uint32_t i = 1; i < size; ++i) {
      if ((s[i] & 0xC0) != 0x80) {
        return 1;
      }
    }
    return size;
  }

  // < 0, 0, > 0 as piece `id` sorts before, with or after the `n` bytes at
  // `s`.
  int compare(uint32_t id, const uint8_t* s, uint32_t n) const {
    uint32_t length = 0;
    const uint8_t* p = piece(id, &length);
    const uint32_t common = length < n ? length : n;
    for (uint32_t i = 0; i < common; ++i) {
      if (p[i] != s[i]) {
        return p[i] < s[i] ? -1 : 1;
      }
    }
    return length < n ? -1 : length > n ? 1 : 0;
  }

  // The piece that is exactly the character at `s`, or NO_TOKEN.
  uint32_t find_char(const uint8_t* s, uint32_t n) const {
    const Engine& e = *engine_;
    uint32_t low = 0;
    uint32_t high = e.hdr.tok_lookup_count;
    while (low < high) {
      const uint32_t middle = low + (high - low) / 2;
      const int order = compare(e.tok_lookup[middle], s, n);
      if (order == 0) {
        return e.tok_lookup[middle];
      }
      if (order < 0) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    return NO_TOKEN;
  }

  // The longest piece of the `user` table the text at `s` starts with, or
  // NO_TOKEN.
  uint32_t match_user(const uint8_t* s, uint32_t left,
                      uint32_t* matched) const {
    const Engine& e = *engine_;
    uint32_t best = NO_TOKEN;
    for (uint32_t i = 0; i < e.hdr.tok_user_count; ++i) {
      uint32_t length = 0;
      const uint8_t* p = piece(e.tok_user[i], &length);
      if (length == 0 || length > left || length <= *matched || p[0] != s[0]) {
        continue;
      }
      uint32_t same = 1;
      while (same < length && p[same] == s[same]) {
        ++same;
      }
      if (same == length) {
        best = e.tok_user[i];
        *matched = length;
      }
    }
    return best;
  }

  // If `left` and `right` are a pair, its rank and what it becomes.
  void find_merge(uint32_t left, uint32_t right, uint32_t* rank,
                  uint32_t* result) const {
    const Engine& e = *engine_;
    const uint64_t key = (static_cast<uint64_t>(left) << 32) | right;
    uint32_t low = 0;
    uint32_t high = e.hdr.tok_merge_count;
    while (low < high) {
      const uint32_t middle = low + (high - low) / 2;
      const uint64_t found = e.tok_merge_keys[middle];
      if (found == key) {
        *rank = e.tok_merge_ranks[middle] < STALE ? e.tok_merge_ranks[middle]
                                                  : STALE - 1;
        *result = e.tok_merge_results[middle];
        return;
      }
      if (found < key) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
  }
};

}  // namespace gemma
