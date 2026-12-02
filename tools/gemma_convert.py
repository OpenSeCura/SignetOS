#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Converts a Gemma checkpoint to the file `gemma.bin` reads.

    gemma_convert.py MODEL_DIR OUT [--q4_0] [--jobs N]

MODEL_DIR is a Hugging Face snapshot of a Gemma 4 model with per-layer
embeddings (google/gemma-4-E2B-it, google/gemma-4-E4B-it) or of a Gemma 3
text model (google/gemma-3-270m-it, google/gemma-3-1b-it): `config.json`,
`tokenizer.json` and `model.safetensors`, and `generation_config.json` if it
is there. Only the text model is converted; the vision and audio towers are
left out.

OUT is one file (external/apps/gemma/format.hpp describes it): a header, the
tokenizer's tables, the weights quantised to 8 bits a row and laid out for the
program's multiply kernel, and last the per-layer embedding table, which the
program leaves on disk and reads a row of for each token.

--q4_0 is for a quantisation-aware checkpoint
(google/gemma-4-E2B-it-qat-q4_0-unquantized): the matrices of the layers are
quantised to 4 bits as that checkpoint was trained for, Q4_0, exactly as
llama.cpp does it and as Google's own GGUF of the model has them. The
embeddings stay at 8 bits (that GGUF keeps them at 6). The file is smaller
and the program's 4-bit kernel faster. A checkpoint that was not trained for
it loses quality this way.

Standard library only. The arithmetic is plain Python spread over --jobs
processes (all cores by default): E2B takes a few CPU-minutes.
"""

import argparse
import array
import json
import multiprocessing
import os
import re
import struct
import sys
import time

MAGIC = 0x414D4547544E4753  # "SGNTGEMA"
VERSION = 4
HEADER_BYTES = 512
NO_TOKEN = 0xFFFFFFFF

PIECE_NORMAL = 1
PIECE_CONTROL = 3
PIECE_USER = 4
PIECE_BYTE = 6

# A 4-bit matrix (format.hpp): rows to a group, columns to a block.
Q4_ROWS = 15
Q4_BLOCK = 32

# Where a checkpoint keeps the text model's tensors: under this in a model
# with other inputs too, or this in one with text alone.
PREFIXES = ("model.language_model.", "model.", "")

FLAG_VALUE_NORM = 1
# Elements a worker converts in one task.
TASK_ELEMENTS = 4 << 20


def pad16(n):
    return (n + 15) & ~15


def padded(data):
    return bytes(data) + bytes(pad16(len(data)) - len(data))


# --- The checkpoint ----------------------------------------------------------


class Checkpoint:
    """A .safetensors file: a JSON header, then every tensor's bytes."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            (length,) = struct.unpack("<Q", f.read(8))
            self.tensors = json.loads(f.read(length))
        self.tensors.pop("__metadata__", None)
        self.data_start = 8 + length

    def find(self, name, shape=None):
        entry = None
        for prefix in PREFIXES:
            entry = entry or self.tensors.get(prefix + name)
        if entry is None:
            raise ValueError("checkpoint has no tensor %s" % name)
        if shape is not None and list(entry["shape"]) != list(shape):
            raise ValueError("%s is %s, expected %s" %
                             (name, entry["shape"], list(shape)))
        return entry["dtype"], self.data_start + entry["data_offsets"][0]


def read_floats(fd, dtype, offset, count):
    """`count` values of `dtype` at `offset`, as an array of float32."""
    values = array.array("f")
    if dtype == "F32":
        values.frombytes(os.pread(fd, 4 * count, offset))
    elif dtype == "BF16":
        # A bfloat16 is the top half of a float32.
        raw = os.pread(fd, 2 * count, offset)
        wide = bytearray(4 * count)
        wide[2::4] = raw[0::2]
        wide[3::4] = raw[1::2]
        values.frombytes(wide)
    elif dtype == "F16":
        values.extend(struct.unpack("<%de" % count,
                                    os.pread(fd, 2 * count, offset)))
    else:
        raise ValueError("unsupported tensor type %s" % dtype)
    if sys.byteorder != "little":
        values.byteswap()
    return values


def quantise(row):
    """A row of floats as bytes round(w / scale) + 128, and the scale."""
    peak = max(max(row), -min(row))
    if not peak > 0.0:
        return bytes([128]) * len(row), 1.0
    inv = 127.0 / peak
    return bytes([int(v * inv + 128.5) for v in row]), peak / 127.0


def convert_matrix(task):
    """Rows [first, first + rows) of a [*, cols] matrix: (blocked, scales,
    sums), with the rows eight to a word as format.hpp has it."""
    path, dtype, offset, first, rows, cols = task
    width = 2 if dtype in ("BF16", "F16") else 4
    fd = os.open(path, os.O_RDONLY)
    try:
        values = read_floats(fd, dtype, offset + first * cols * width,
                             rows * cols)
    finally:
        os.close(fd)
    blocked = bytearray(rows * cols)
    scales = array.array("f")
    sums = array.array("i")
    for group in range(rows // 8):
        block = bytearray(8 * cols)
        for k in range(8):
            start = (group * 8 + k) * cols
            row, scale = quantise(values[start:start + cols])
            block[k::8] = row
            scales.append(scale)
            sums.append(sum(row))
        blocked[group * 8 * cols:(group + 1) * 8 * cols] = block
    if sys.byteorder != "little":
        scales.byteswap()
        sums.byteswap()
    return bytes(blocked), scales.tobytes(), sums.tobytes()


def round_f32(value):
    return struct.unpack("<f", struct.pack("<f", value))[0]


def round_f16(value):
    return struct.unpack("<e", struct.pack("<e", value))[0]


def q4_0_block(seg):
    """Q4_0 of 32 weights, as llama.cpp's quantize_row_q4_0 has it: the
    scale d (as the half-precision number it is stored as) and the 32 values
    u, with each weight d * (u - 8). The arithmetic is single precision
    there, so it is here: `array('f')` does the rounding."""
    high = max(seg)
    low = min(seg)
    if high > -low:
        extreme = high
    elif high < -low:
        extreme = low
    elif high == 0.0:
        return 0.0, bytes([8]) * len(seg)
    else:  # the same magnitude both ways: whichever comes first
        extreme = high if seg.index(high) < seg.index(low) else low
    d = extreme / -8.0
    inverse = round_f32(1.0 / d)
    scaled = array.array("f", [v * inverse for v in seg])
    scaled = array.array("f", [v + 8.5 for v in scaled])
    return round_f16(d), bytes([15 if v >= 16.0 else int(v) for v in scaled])


def convert_matrix4(task):
    """Groups of Q4_ROWS rows, from row `first`, of a [total_rows, cols]
    matrix as a 4-bit matrix: (stream, scales, ks). Rows past the end are
    zero."""
    path, dtype, offset, first, groups, cols, total_rows = task
    width = 2 if dtype in ("BF16", "F16") else 4
    rows = min(groups * Q4_ROWS, total_rows - first)
    fd = os.open(path, os.O_RDONLY)
    try:
        values = read_floats(fd, dtype, offset + first * cols * width,
                             rows * cols)
    finally:
        os.close(fd)
    blocks = cols // Q4_BLOCK
    stream = bytearray()
    scales = array.array("f")
    ks = array.array("q")
    no_row = bytes(cols)
    for group in range(groups):
        nibbles = []
        block_scales = []
        for i in range(Q4_ROWS):
            r = group * Q4_ROWS + i
            if r >= rows:
                nibbles.append(no_row)
                block_scales.append([0] * blocks)
                scales.append(0.0)
                ks.append(0)
                continue
            row = values[r * cols:(r + 1) * cols]
            us = bytearray(cols)
            ds = []
            sums = []
            for b in range(blocks):
                d, u = q4_0_block(row[b * Q4_BLOCK:(b + 1) * Q4_BLOCK])
                us[b * Q4_BLOCK:(b + 1) * Q4_BLOCK] = u
                ds.append(d)
                sums.append(sum(u))
            # d is scale * m, m a 16-bit integer: the largest is 32767.
            scale = round_f32(max(max(ds), -min(ds)) / 32767.0)
            ms = [int(round(d / scale)) for d in ds] if scale > 0.0 else \
                [0] * blocks
            nibbles.append(us)
            block_scales.append(ms)
            scales.append(scale)
            ks.append(sum(m * s for m, s in zip(ms, sums)))
        # A word a column: nibble i is row i, so byte k is rows 2k and 2k+1.
        words = bytearray(cols * 8)
        for k in range(7):
            words[k::8] = bytes([a | (b << 4) for a, b in
                                 zip(nibbles[2 * k], nibbles[2 * k + 1])])
        words[7::8] = nibbles[14]
        for b in range(blocks):
            stream += words[b * Q4_BLOCK * 8:(b + 1) * Q4_BLOCK * 8]
            stream += struct.pack("<16h", *[block_scales[i][b]
                                            for i in range(Q4_ROWS)], 0)
    if sys.byteorder != "little":
        scales.byteswap()
        ks.byteswap()
    return bytes(stream), scales.tobytes(), ks.tobytes()


def convert_ple(task):
    """Rows [first, first + rows) of the per-layer embedding table, a record
    each: for every layer its `dim` bytes, then every layer's scale."""
    path, dtype, offset, first, rows, layers, dim, record_bytes = task
    cols = layers * dim
    width = 2 if dtype in ("BF16", "F16") else 4
    fd = os.open(path, os.O_RDONLY)
    try:
        values = read_floats(fd, dtype, offset + first * cols * width,
                             rows * cols)
    finally:
        os.close(fd)
    out = bytearray(rows * record_bytes)
    for r in range(rows):
        scales = array.array("f")
        at = r * record_bytes
        for layer in range(layers):
            start = r * cols + layer * dim
            row, scale = quantise(values[start:start + dim])
            out[at + layer * dim:at + (layer + 1) * dim] = row
            scales.append(scale)
        if sys.byteorder != "little":
            scales.byteswap()
        out[at + cols:at + cols + 4 * layers] = scales.tobytes()
    return (bytes(out),)


# --- The tokenizer -----------------------------------------------------------


def tokenizer_tables(model_dir, stop_ids, turn_names, limit):
    """The tokenizer's tables. `turn_names` are the pieces that start and end
    a turn; pieces numbered `limit` or more, which the model has no row for,
    are left out."""
    with open(os.path.join(model_dir, "tokenizer.json"), encoding="utf-8") as f:
        tok = json.load(f)
    model = tok["model"]
    if model.get("type") != "BPE":
        raise ValueError("tokenizer.json is not a BPE tokenizer")
    normalizer = tok.get("normalizer") or {}
    if (normalizer.get("type") != "Replace" or
            normalizer.get("pattern") != {"String": " "} or
            normalizer.get("content") != "\u2581"):
        raise ValueError("tokenizer.json normalises text in a way this "
                         "converter does not know")
    vocab = {text: index for text, index in model["vocab"].items()
             if index < limit}
    size = max(vocab.values()) + 1
    pieces = [b""] * size
    types = bytearray([PIECE_NORMAL]) * size
    for text, index in vocab.items():
        pieces[index] = text.encode("utf-8")
    added = {t["id"]: t for t in tok.get("added_tokens", []) if t["id"] < limit}
    for index, token in added.items():
        types[index] = PIECE_CONTROL if token.get("special") else PIECE_USER
        pieces[index] = token["content"].encode("utf-8")

    # A byte the vocabulary has no character for is the piece "<0xNN>": it
    # is kept as that byte.
    byte_ids = [NO_TOKEN] * 256
    byte_piece = re.compile(r"^<0x([0-9A-Fa-f]{2})>$")
    for text, index in vocab.items():
        m = byte_piece.match(text)
        if m and index not in added:
            value = int(m.group(1), 16)
            byte_ids[value] = index
            types[index] = PIECE_BYTE
            pieces[index] = bytes([value])

    # Text starts as single characters: the pieces that are one.
    lookup = sorted(
        (index for text, index in vocab.items()
         if len(text) == 1 and types[index] == PIECE_NORMAL),
        key=lambda index: pieces[index])
    # Added pieces that are not control tokens are matched whole.
    user = sorted((index for index in added if types[index] == PIECE_USER),
                  key=lambda index: pieces[index])

    # A merge joins two adjacent pieces into the piece that is both; the
    # earlier in the list, the sooner.
    merges = {}
    for rank, merge in enumerate(model.get("merges", [])):
        left, right = merge if isinstance(merge, list) else merge.split(" ", 1)
        a, b, joined = vocab.get(left), vocab.get(right), vocab.get(left + right)
        if a is None or b is None or joined is None:
            continue
        merges.setdefault((a << 32) | b, (joined, rank))
    keys = sorted(merges)

    def special(name):
        index = vocab.get(name)
        if index is None:
            raise ValueError("tokenizer has no %s" % name)
        return index

    offsets = array.array("I", [0])
    for piece in pieces:
        offsets.append(offsets[-1] + len(piece))
    tables = {
        "offsets": offsets,
        "text": b"".join(pieces),
        "types": bytes(types),
        "lookup": array.array("I", lookup),
        "user": array.array("I", user),
        "byte_ids": array.array("I", byte_ids),
        "merge_keys": array.array("Q", keys),
        "merge_results": array.array("I", [merges[k][0] for k in keys]),
        "merge_ranks": array.array("I", [merges[k][1] for k in keys]),
    }
    for table in tables.values():
        if isinstance(table, array.array) and sys.byteorder != "little":
            table.byteswap()
    ids = {
        "bos": special("<bos>"),
        "eos": special("<eos>"),
        "pad": special("<pad>"),
        "unk": special("<unk>"),
        "turn_start": special(turn_names[0]),
        "turn_end": special(turn_names[1]),
    }
    stops = [s for s in stop_ids if 0 <= s < size][:4]
    if not stops:
        stops = [ids["eos"], ids["turn_end"]]
    return size, tables, ids, stops


# --- The file ----------------------------------------------------------------


def bfloat16(value):
    """`value` rounded to the nearest bfloat16, as the model computes with."""
    (bits,) = struct.unpack("<I", struct.pack("<f", value))
    bits = (bits + 0x7FFF + ((bits >> 16) & 1)) & 0xFFFF0000
    return struct.unpack("<f", struct.pack("<I", bits))[0]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("model_dir")
    ap.add_argument("out")
    ap.add_argument("--q4_0", action="store_true",
                    help="4-bit layers, for a quantisation-aware checkpoint")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = ap.parse_args(argv)
    layer_kind = "matrix4" if args.q4_0 else "matrix"

    with open(os.path.join(args.model_dir, "config.json")) as f:
        config = json.load(f)
    cfg = config.get("text_config", config)
    family = cfg.get("model_type")
    if family not in ("gemma4_text", "gemma3_text"):
        raise ValueError("config.json is not a Gemma 3 or Gemma 4 text model")
    gemma4 = family == "gemma4_text"
    for key, value in (("enable_moe_block", False), ("attention_k_eq_v", False),
                       ("attention_bias", False),
                       ("hidden_activation", "gelu_pytorch_tanh")):
        if cfg.get(key, value) != value:
            raise ValueError("unsupported config: %s = %r" % (key, cfg.get(key)))
    stop_ids = []
    generation = os.path.join(args.model_dir, "generation_config.json")
    if os.path.exists(generation):
        with open(generation) as f:
            eos = json.load(f).get("eos_token_id", [])
        stop_ids = eos if isinstance(eos, list) else [eos]

    vocab = cfg["vocab_size"]
    dim = cfg["hidden_size"]
    layers = cfg["num_hidden_layers"]
    heads = cfg["num_attention_heads"]
    kv_heads = cfg["num_key_value_heads"]
    hd_local = cfg["head_dim"]
    hd_global = cfg.get("global_head_dim", hd_local) if gemma4 else hd_local
    hidden = cfg["intermediate_size"]
    ple_dim = cfg.get("hidden_size_per_layer_input", 0) if gemma4 else 0
    first_shared = layers - (cfg.get("num_kv_shared_layers", 0) if gemma4 else 0)
    factor = 2 if gemma4 and cfg.get("use_double_wide_mlp") else 1
    layer_types = cfg.get("layer_types")
    if not layer_types:  # every so-many-th layer is global
        pattern = cfg.get("sliding_window_pattern", 6)
        layer_types = ["sliding_attention" if (l + 1) % pattern
                       else "full_attention" for l in range(layers)]
    if layers > 64 or len(layer_types) != layers:
        raise ValueError("unsupported config: %d layers" % layers)
    if gemma4 and (not ple_dim or
                   cfg.get("vocab_size_per_layer_input") != vocab):
        raise ValueError("unsupported config: this converter needs a Gemma 4 "
                         "with per-layer embeddings over the whole vocabulary")
    is_global = [t == "full_attention" for t in layer_types]
    if not (any(is_global[:first_shared]) and
            not all(is_global[:first_shared])) and first_shared < layers:
        raise ValueError("unsupported config: a shared layer has no layer of "
                         "its kind to take keys and values from")
    rope = cfg.get("rope_parameters") or {}
    local = rope.get("sliding_attention") or \
        {"rope_theta": cfg.get("rope_local_base_freq", 10000.0)}
    glob = rope.get("full_attention") or \
        {"rope_theta": cfg.get("rope_theta", 1000000.0)}
    if local.get("rope_type", "default") != "default":
        raise ValueError("unsupported rope_type for sliding attention")
    softcap = cfg.get("final_logit_softcapping") or 0.0
    if gemma4:
        # Queries and keys are normalised, and so are the values; the scores
        # are used as they are.
        attn_scale = 1.0
        flags = FLAG_VALUE_NORM
        turn_names = ("<|turn>", "<turn|>")
    else:
        attn_scale = float(cfg.get("query_pre_attn_scalar", hd_local)) ** -0.5
        flags = 0
        turn_names = ("<start_of_turn>", "<end_of_turn>")

    tok_size, tables, ids, stops = tokenizer_tables(args.model_dir, stop_ids,
                                                   turn_names, vocab)
    # The model may have rows the tokenizer never names: empty pieces.
    extra = vocab - tok_size
    if extra:
        offsets = tables["offsets"]
        offsets.extend([offsets[-1]] * extra)
        tables["types"] += bytes([PIECE_CONTROL]) * extra

    ckpt = Checkpoint(os.path.join(args.model_dir, "model.safetensors"))
    ple_cols = layers * ple_dim
    ple_record = pad16(ple_cols + 4 * layers) if ple_dim else 0
    # The embedding's scale is computed in the checkpoint's own precision.
    exact = ckpt.find("embed_tokens.weight")[0] != "BF16"
    embed_scale = dim ** 0.5 if exact else bfloat16(dim ** 0.5)

    # What follows the tokenizer, in order: ("matrix" or "matrix4", name,
    # rows, cols), ("vector", name, count), ("scalar", name) or ("one",).
    # A norm's weight is what its result is multiplied by; Gemma 3 keeps
    # that less 1, so `norm_add` is 1 for it.
    norm_add = 0.0 if gemma4 else 1.0
    plan = [("matrix", "embed_tokens.weight", vocab, dim)]
    if ple_dim:
        plan += [("matrix", "per_layer_model_projection.weight", ple_cols, dim),
                 ("vector", "per_layer_projection_norm.weight", ple_dim)]
    for l in range(layers):
        p = "layers.%d." % l
        hd = hd_global if is_global[l] else hd_local
        shared = l >= first_shared
        mlp = hidden * (factor if shared else 1)
        plan += [("vector", p + "input_layernorm.weight", dim),
                 ("vector", p + "post_attention_layernorm.weight", dim),
                 ("vector", p + "pre_feedforward_layernorm.weight", dim),
                 ("vector", p + "post_feedforward_layernorm.weight", dim)]
        if ple_dim:
            plan += [("vector", p + "post_per_layer_input_norm.weight", dim)]
        plan += [("vector", p + "self_attn.q_norm.weight", hd)]
        if not shared:
            plan += [("vector", p + "self_attn.k_norm.weight", hd)]
        plan += [("scalar", p + "layer_scalar") if gemma4 else ("one",),
                 (layer_kind, p + "self_attn.q_proj.weight", heads * hd, dim)]
        if not shared:
            plan += [(layer_kind, p + "self_attn.k_proj.weight", kv_heads * hd, dim),
                     (layer_kind, p + "self_attn.v_proj.weight", kv_heads * hd, dim)]
        plan += [(layer_kind, p + "self_attn.o_proj.weight", dim, heads * hd),
                 (layer_kind, p + "mlp.gate_proj.weight", mlp, dim),
                 (layer_kind, p + "mlp.up_proj.weight", mlp, dim),
                 (layer_kind, p + "mlp.down_proj.weight", dim, mlp)]
        if ple_dim:
            plan += [(layer_kind, p + "per_layer_input_gate.weight", ple_dim, dim),
                     (layer_kind, p + "per_layer_projection.weight", dim, ple_dim)]
    plan += [("vector", "norm.weight", dim)]

    weight_bytes = 0
    for item in plan:
        if item[0] == "matrix":
            _, name, rows, cols = item
            if rows % 8 or cols % 4:
                raise ValueError("%s: %d x %d does not fit the kernel" %
                                 (name, rows, cols))
            weight_bytes += pad16(rows * cols) + 2 * pad16(rows * 4)
        elif item[0] == "matrix4":
            _, name, rows, cols = item
            if cols % Q4_BLOCK:
                raise ValueError("%s: %d columns do not fit the 4-bit kernel" %
                                 (name, cols))
            groups = -(-rows // Q4_ROWS)
            weight_bytes += (pad16(groups * (cols // Q4_BLOCK) *
                                   (Q4_BLOCK + 4) * 8) +
                             pad16(groups * Q4_ROWS * 4) +
                             pad16(groups * Q4_ROWS * 8))
        elif item[0] == "vector":
            weight_bytes += pad16(item[2] * 4)
        else:
            weight_bytes += 16

    sections = ["offsets", "text", "types", "lookup", "user", "byte_ids",
                "merge_keys", "merge_results", "merge_ranks"]
    blobs = {name: padded(tables[name].tobytes()
                          if isinstance(tables[name], array.array)
                          else tables[name]) for name in sections}
    at = HEADER_BYTES
    offsets = {}
    for name in sections:
        offsets[name] = at
        at += len(blobs[name])
    off_weights = at
    off_ple = off_weights + weight_bytes
    file_bytes = off_ple + vocab * ple_record

    global_mask = sum(1 << l for l in range(layers) if is_global[l])
    stop_count = len(stops)
    stops = stops + [0] * (4 - len(stops))
    header = struct.pack(
        "<QIIQ" "14I" "Q" "8f" "16I" "12Q",
        MAGIC, VERSION, HEADER_BYTES, file_bytes,
        vocab, dim, layers, heads, kv_heads, hd_local, hd_global, hidden,
        factor, ple_dim, first_shared, cfg.get("sliding_window", 512),
        cfg.get("max_position_embeddings", 8192), 4 if args.q4_0 else 8,
        global_mask,
        local["rope_theta"], glob["rope_theta"],
        glob.get("partial_rotary_factor", 1.0)
        if glob.get("rope_type") == "proportional" else 1.0,
        cfg.get("rms_norm_eps", 1e-6), embed_scale,
        bfloat16(ple_dim ** 0.5), softcap, attn_scale,
        ids["bos"], ids["eos"], ids["pad"], ids["unk"], ids["turn_start"],
        ids["turn_end"], stops[0], stops[1], stops[2], stops[3], stop_count,
        len(tables["text"]), len(tables["lookup"]), len(tables["user"]),
        len(tables["merge_keys"]), flags,
        offsets["offsets"], offsets["text"], offsets["types"],
        offsets["lookup"], offsets["user"], offsets["byte_ids"],
        offsets["merge_keys"], offsets["merge_results"], offsets["merge_ranks"],
        off_weights, off_ple, ple_record)
    header += bytes(HEADER_BYTES - len(header))

    # The tasks, in file order, and where each matrix's parts go.
    tasks = []
    path = ckpt.path
    def steps(kind, rows, cols):
        """The rows each task of a matrix starts at, and how many it takes
        (for a 4-bit matrix, how many groups)."""
        if kind == "matrix4":
            groups = max(1, TASK_ELEMENTS // (cols * Q4_ROWS))
            total = -(-rows // Q4_ROWS)
            return [(g * Q4_ROWS, min(groups, total - g))
                    for g in range(0, total, groups)]
        step = max(8, (TASK_ELEMENTS // cols) & ~7)
        return [(first, min(step, rows - first))
                for first in range(0, rows, step)]

    for item in plan:
        if item[0] not in ("matrix", "matrix4"):
            continue
        kind, name, rows, cols = item
        dtype, offset = ckpt.find(name, [rows, cols])
        for first, count in steps(kind, rows, cols):
            if kind == "matrix4":
                tasks.append((convert_matrix4, (path, dtype, offset, first,
                                                count, cols, rows)))
            else:
                tasks.append((convert_matrix,
                              (path, dtype, offset, first, count, cols)))
    if ple_dim:
        ple_dtype, ple_offset = ckpt.find("embed_tokens_per_layer.weight",
                                          [vocab, ple_cols])
        step = max(1, TASK_ELEMENTS // ple_cols)
        for first in range(0, vocab, step):
            tasks.append((convert_ple,
                          (path, ple_dtype, ple_offset, first,
                           min(step, vocab - first), layers, ple_dim,
                           ple_record)))

    print("%s: %s, %d layers, %d wide, %d pieces, %d-bit layers, %.2f GiB to "
          "write" % (args.out, "Gemma 4" if gemma4 else "Gemma 3", layers, dim,
                     vocab, 4 if args.q4_0 else 8, file_bytes / 2.0 ** 30))
    started = time.time()
    fd = os.open(path, os.O_RDONLY)
    with open(args.out, "wb") as out, multiprocessing.Pool(args.jobs) as pool:
        out.write(header)
        for name in sections:
            out.write(blobs[name])
        results = pool.imap(run_task, tasks, chunksize=1)
        done = 0
        for item in plan:
            if item[0] == "vector":
                dtype, offset = ckpt.find(item[1], [item[2]])
                values = array.array("f", [v + norm_add for v in read_floats(
                    fd, dtype, offset, item[2])])
                if sys.byteorder != "little":
                    values.byteswap()
                out.write(padded(values.tobytes()))
                continue
            if item[0] == "one":
                out.write(padded(struct.pack("<f", 1.0)))
                continue
            if item[0] == "scalar":
                dtype, offset = ckpt.find(item[1], [1])
                out.write(padded(read_floats(fd, dtype, offset, 1).tobytes()))
                continue
            kind, name, rows, cols = item
            scales = []
            sums = []
            written = 0
            for _ in steps(kind, rows, cols):
                blocked, scale, total = next(results)
                out.write(blocked)
                written += len(blocked)
                scales.append(scale)
                sums.append(total)
                done += 1
            out.write(bytes(pad16(written) - written))
            out.write(padded(b"".join(scales)))
            out.write(padded(b"".join(sums)))
            progress(done, len(tasks), started)
        if out.tell() != off_ple:
            raise AssertionError("weights end at %d, expected %d" %
                                 (out.tell(), off_ple))
        for (records,) in results:
            out.write(records)
            done += 1
            if done % 64 == 0:
                progress(done, len(tasks), started)
        if out.tell() != file_bytes:
            raise AssertionError("file ends at %d, expected %d" %
                                 (out.tell(), file_bytes))
    os.close(fd)
    progress(len(tasks), len(tasks), started)
    sys.stderr.write("\n")
    return 0


def run_task(task):
    function, arguments = task
    return function(arguments)


def progress(done, total, started):
    sys.stderr.write("\r  %d of %d parts, %d s" %
                     (done, total, time.time() - started))
    sys.stderr.flush()


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, OSError, KeyError) as e:
        print("gemma_convert: %s" % e, file=sys.stderr)
        sys.exit(1)
