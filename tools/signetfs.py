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

"""signetfs.py - host-side tool for SignetOS disk images.

On-disk format (version 3, matching boot/fs.cpp):
  block 0      header: magic "SIGCAPFS", version 3, total_blocks,
               entry_tree, entry_blocks, quota_tree, quota_blocks
  block 1..    data blocks: file data, long names, and two grow-on-demand
               block trees for entries (128B each, 32/block) and quotas
               (64B each, 64/block).

Usage:
  signetfs.py put <image> [--size BYTES] [--dir DIR] [--keep] <file>...
  signetfs.py ls <image>
  signetfs.py format <image> [--size BYTES]
  signetfs.py swap <image> --size BYTES
"""

import argparse
import os
import struct
import sys

BLOCK = 4096
ENTRY_COST = 1024
QUOTA_COST = 1024
MAGIC = 0x5349474341504653  # "SIGCAPFS"
VERSION = 3
DATA_START = 1
DIRECT_BLOCKS = 16
NAME_HEAD = 20
FANOUT = BLOCK // 4
IN_USE, DIR = 1, 2
NO_ENTRY = 0xFFFFFFFF
ROOT_DIR = 0
ROOT_QUOTA = 0

DISK_HEADER = struct.Struct("<QQQQQQQ")
ENTRY = struct.Struct("<IIIIQIIIII%ds16I" % NAME_HEAD)
assert ENTRY.size == 128
ENTRIES_PER_BLOCK = BLOCK // ENTRY.size
QUOTA_RECORD = struct.Struct("<IIQIII%dsQ2I" % NAME_HEAD)
assert QUOTA_RECORD.size == 64
QUOTAS_PER_BLOCK = BLOCK // QUOTA_RECORD.size
LIST = struct.Struct("<%dI" % FANOUT)

SECTOR = 512
SWAP_MAGIC = 0x5349474E53574150  # "SIGNSWAP"
SWAP_VERSION = 1
SWAP_TRAILER = struct.Struct("<QIIQQ")


def name_ok(name):
    return (len(name) > 0 and b"/" not in name and
            all(0x20 < c <= 0x7E for c in name) and name not in (b".", b".."))


def name_hash(name):
    h = 2166136261
    for c in name:
        h = ((h ^ c) * 16777619) & 0xFFFFFFFF
    return h


def name_blocks(length):
    return 0 if length <= NAME_HEAD else -(-length // BLOCK)


def levels(count):
    depth, span = 0, 1
    while span < count:
        depth, span = depth + 1, span * FANOUT
    return depth


class Entry:
    def __init__(self, raw=None):
        fields = ENTRY.unpack(raw or bytes(ENTRY.size))
        (self.flags, self.parent, self.payer, self.generation, self.size,
         self.block_count, self.tree, self.name_length, _hash,
         self.name_tree, head) = fields[:11]
        self.blocks = list(fields[11:])
        self.name = head[:min(self.name_length, NAME_HEAD)]

    in_use = property(lambda self: self.flags & IN_USE != 0)
    is_dir = property(lambda self: self.flags & DIR != 0)

    def pack(self):
        return ENTRY.pack(self.flags, self.parent, self.payer,
                          self.generation, self.size, self.block_count,
                          self.tree, len(self.name), name_hash(self.name),
                          self.name_tree,
                          self.name[:NAME_HEAD].ljust(NAME_HEAD, b"\0"),
                          *self.blocks)


class Quota:
    def __init__(self, raw=None):
        fields = QUOTA_RECORD.unpack(raw or bytes(QUOTA_RECORD.size))
        (self.flags, self.parent, self.limit, self.name_length, _hash,
         self.name_tree, head, self.used, self.generation) = fields[:9]
        self.name = head[:min(self.name_length, NAME_HEAD)]

    in_use = property(lambda self: self.flags & IN_USE != 0)

    def pack(self):
        return QUOTA_RECORD.pack(self.flags, self.parent, self.limit,
                                 len(self.name), name_hash(self.name),
                                 self.name_tree,
                                 self.name[:NAME_HEAD].ljust(NAME_HEAD, b"\0"),
                                 self.used, self.generation, 0)


class Disk:
    def __init__(self, f):
        self.f = f
        f.seek(0)
        header = f.read(BLOCK)
        if len(header) < DISK_HEADER.size:
            raise ValueError("no header")
        (magic, version, total_blocks, entry_tree, entry_blocks,
         quota_tree, quota_blocks) = DISK_HEADER.unpack_from(header)
        f.seek(0, os.SEEK_END)
        capacity_blocks = f.tell() // BLOCK
        if (magic != MAGIC or version != VERSION or
                not 4 <= total_blocks <= capacity_blocks or
                entry_blocks < 1 or quota_blocks < 1 or
                not DATA_START <= entry_tree < total_blocks or
                not DATA_START <= quota_tree < total_blocks):
            raise ValueError("not a SignetFS image")
        self.total_blocks = total_blocks
        self.entry_tree, self.quota_tree = entry_tree, quota_tree
        self.entry_blocks, self.entry_lists = self.tree_blocks(entry_tree,
                                                               entry_blocks)
        self.quota_blocks, self.quota_lists = self.tree_blocks(quota_tree,
                                                               quota_blocks)
        self.entry_tree_dirty = False
        etable = b"".join(self.read_block(b) for b in self.entry_blocks)
        self.entries = [Entry(etable[i * ENTRY.size:(i + 1) * ENTRY.size])
                        for i in range(len(self.entry_blocks) * ENTRIES_PER_BLOCK)]
        qtable = b"".join(self.read_block(b) for b in self.quota_blocks)
        self.quotas = [
            Quota(qtable[i * QUOTA_RECORD.size:(i + 1) * QUOTA_RECORD.size])
            for i in range(len(self.quota_blocks) * QUOTAS_PER_BLOCK)]
        self.blocks_in_use = (
            {0} | set(self.entry_blocks) | set(self.entry_lists) |
            set(self.quota_blocks) | set(self.quota_lists))
        for item in self.quotas + self.entries:
            if item.in_use and item.name_length > NAME_HEAD:
                data, _ = self.tree_blocks(item.name_tree,
                                           name_blocks(item.name_length))
                item.name = b"".join(self.read_block(b) for b in data)[
                    :item.name_length]
        for quota in self.quotas:
            if quota.in_use:
                self.blocks_in_use.update(self.name_blocks_of(quota))
        for entry in self.entries:
            if entry.in_use:
                self.blocks_in_use.update(self.blocks_of(entry))

    def read_block(self, b):
        self.f.seek(b * BLOCK)
        return self.f.read(BLOCK).ljust(BLOCK, b"\0")

    def write_block(self, b, data):
        assert len(data) <= BLOCK
        self.f.seek(b * BLOCK)
        self.f.write(data.ljust(BLOCK, b"\0"))

    def tree_blocks(self, root, count):
        if count == 0:
            return [], []
        nodes, lists = [root], []
        for level in reversed(range(levels(count))):
            lists += nodes
            children = []
            for node in nodes:
                children += LIST.unpack(self.read_block(node))
            nodes = children[:-(-count // FANOUT ** level)]
        return nodes, lists

    def make_tree(self, blocks):
        nodes = list(blocks)
        while len(nodes) > 1:
            lists = self.alloc_blocks(-(-len(nodes) // FANOUT))
            for k, block in enumerate(lists):
                chunk = nodes[k * FANOUT:(k + 1) * FANOUT]
                self.write_block(block, LIST.pack(
                    *(chunk + [0] * (FANOUT - len(chunk)))))
            nodes = lists
        return nodes[0] if nodes else 0

    def name_blocks_of(self, item):
        if item.name_length <= NAME_HEAD:
            return []
        data, lists = self.tree_blocks(item.name_tree,
                                       name_blocks(item.name_length))
        return data + lists

    def blocks_of(self, entry):
        held = entry.blocks[:min(entry.block_count, DIRECT_BLOCKS)]
        if entry.block_count > DIRECT_BLOCKS:
            data, lists = self.tree_blocks(entry.tree,
                                           entry.block_count - DIRECT_BLOCKS)
            held = held + data + lists
        return held + self.name_blocks_of(entry)

    def find(self, parent, name):
        for i, entry in enumerate(self.entries):
            if entry.in_use and entry.parent == parent and entry.name == name:
                return i
        return -1

    def children(self, parent):
        return [i for i, entry in enumerate(self.entries)
                if entry.in_use and entry.parent == parent and i > ROOT_DIR]

    def unused_entry(self):
        for i, entry in enumerate(self.entries):
            if i > ROOT_DIR and not entry.in_use:
                return i
        # Grow entry table by one block.
        slot = len(self.entries)
        block = self.alloc_blocks(1)[0]
        self.write_block(block, bytes(BLOCK))
        self.entry_blocks.append(block)
        self.entries.extend(Entry() for _ in range(ENTRIES_PER_BLOCK))
        self.entry_tree_dirty = True
        return slot

    def new_entry(self, flags, parent, name, payer=ROOT_QUOTA, size=0):
        entry = Entry()
        entry.flags, entry.parent, entry.name = IN_USE | flags, parent, name
        entry.payer, entry.size = payer, size
        entry.name_length = len(name)
        if len(name) > NAME_HEAD:
            blocks = self.alloc_blocks(name_blocks(len(name)))
            for k, block in enumerate(blocks):
                self.write_block(block, name[k * BLOCK:(k + 1) * BLOCK])
            entry.name_tree = self.make_tree(blocks)
        return entry

    def mkdir_p(self, path):
        parent = ROOT_DIR
        for comp in path.strip(b"/").split(b"/") if path.strip(b"/") else []:
            if not name_ok(comp):
                raise ValueError("bad directory name %r" % comp)
            i = self.find(parent, comp)
            if i < 0:
                i = self.unused_entry()
                self.entries[i] = self.new_entry(DIR, parent, comp)
            elif not self.entries[i].is_dir:
                raise ValueError("%s: not a directory" % comp.decode())
            parent = i
        return parent

    def unlink(self, i):
        self.blocks_in_use.difference_update(self.blocks_of(self.entries[i]))
        self.entries[i] = Entry()

    def alloc_blocks(self, count):
        blocks = []
        for block in range(DATA_START, self.total_blocks):
            if len(blocks) == count:
                break
            if block not in self.blocks_in_use:
                blocks.append(block)
        if len(blocks) < count:
            raise ValueError("disk full")
        self.blocks_in_use.update(blocks)
        return blocks

    def put(self, parent, name, data):
        if not name_ok(name):
            raise ValueError("bad file name %r" % name)
        old = self.find(parent, name)
        if old >= 0:
            if self.entries[old].is_dir:
                raise ValueError("%s: is a directory" % name.decode())
            self.unlink(old)
        slot = self.unused_entry()
        count = -(-len(data) // BLOCK)
        blocks = self.alloc_blocks(count)
        for k, block in enumerate(blocks):
            self.write_block(block, data[k * BLOCK:(k + 1) * BLOCK])
        entry = self.new_entry(0, parent, name, size=len(data))
        entry.block_count = count
        entry.blocks[:min(count, DIRECT_BLOCKS)] = blocks[:DIRECT_BLOCKS]
        if count > DIRECT_BLOCKS:
            entry.tree = self.make_tree(blocks[DIRECT_BLOCKS:])
        self.entries[slot] = entry

    def save(self):
        if self.entry_tree_dirty:
            self.blocks_in_use.difference_update(self.entry_lists)
            self.entry_tree = self.make_tree(self.entry_blocks)
            _, self.entry_lists = self.tree_blocks(self.entry_tree,
                                                   len(self.entry_blocks))
            self.write_block(0, DISK_HEADER.pack(
                MAGIC, VERSION, self.total_blocks, self.entry_tree,
                len(self.entry_blocks), self.quota_tree,
                len(self.quota_blocks)))
            self.entry_tree_dirty = False
        table_blocks = (len(self.entry_blocks) + len(self.entry_lists) +
                        len(self.quota_blocks) + len(self.quota_lists))
        self.quotas[ROOT_QUOTA].limit = (
            self.total_blocks - DATA_START - table_blocks) * BLOCK
        for qid, quota in enumerate(self.quotas):
            if not quota.in_use:
                continue
            used = 0
            for idx, entry in enumerate(self.entries):
                if idx > ROOT_DIR and entry.in_use and entry.payer == qid:
                    used += ENTRY_COST + BLOCK * len(self.blocks_of(entry))
            for cid, child in enumerate(self.quotas):
                if cid > ROOT_QUOTA and child.in_use and child.parent == qid:
                    used += (child.limit + QUOTA_COST +
                             BLOCK * len(self.name_blocks_of(child)))
            quota.used = used
        for k, block in enumerate(self.quota_blocks):
            chunk = self.quotas[k * QUOTAS_PER_BLOCK:(k + 1) * QUOTAS_PER_BLOCK]
            self.write_block(block, b"".join(q.pack() for q in chunk))
        for k, block in enumerate(self.entry_blocks):
            chunk = self.entries[k * ENTRIES_PER_BLOCK:(k + 1) * ENTRIES_PER_BLOCK]
            self.write_block(block, b"".join(e.pack() for e in chunk))
        self.f.flush()


def format_image(path, size):
    total_blocks = size // BLOCK
    if total_blocks < 4:
        raise ValueError("image too small")
    entries = [Entry() for _ in range(ENTRIES_PER_BLOCK)]
    entries[ROOT_DIR].flags = IN_USE | DIR
    entries[ROOT_DIR].parent = NO_ENTRY
    entries[ROOT_DIR].payer = ROOT_QUOTA
    quotas = [Quota() for _ in range(QUOTAS_PER_BLOCK)]
    quotas[ROOT_QUOTA].flags = IN_USE
    quotas[ROOT_QUOTA].parent = NO_ENTRY
    quotas[ROOT_QUOTA].limit = (total_blocks - DATA_START - 2) * BLOCK
    quotas[ROOT_QUOTA].used = 0
    with open(path, "wb") as f:
        f.truncate(size)
        f.write(DISK_HEADER.pack(MAGIC, VERSION, total_blocks, 1, 1, 2, 1))
        f.seek(1 * BLOCK)
        f.write(b"".join(e.pack() for e in entries))
        f.seek(2 * BLOCK)
        f.write(b"".join(q.pack() for q in quotas))


def set_swap(path, size):
    with open(path, "r+b") as f:
        fs_bytes = Disk(f).total_blocks * BLOCK
        size -= size % BLOCK
        f.truncate(fs_bytes)
        if size > 0:
            f.truncate(fs_bytes + size + SECTOR)
            f.seek(fs_bytes + size)
            f.write(SWAP_TRAILER.pack(SWAP_MAGIC, SWAP_VERSION, SECTOR,
                                      fs_bytes // SECTOR, size // SECTOR))


def parse_size(text):
    units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
    if text and text[-1].upper() in units:
        return int(text[:-1]) * units[text[-1].upper()]
    return int(text)


def open_or_format(path, size):
    if os.path.exists(path):
        try:
            f = open(path, "r+b")
            return Disk(f)
        except ValueError:
            f.close()
            print("%s: no file system; formatting" % path, file=sys.stderr)
    format_image(path, size)
    return Disk(open(path, "r+b"))


def print_quotas(disk, parent=ROOT_QUOTA, prefix=b"", seen=None):
    seen = set() if seen is None else seen
    for i, quota in enumerate(disk.quotas):
        if (i == ROOT_QUOTA or not quota.in_use or quota.parent != parent
                or i in seen):
            continue
        seen.add(i)
        path = prefix + (quota.name or b"(temporary)")
        print("%-31s %7d bytes" % ((b"quota:" + path).decode(), quota.limit))
        print_quotas(disk, i, path + b"/", seen)


def print_tree(disk, parent=ROOT_DIR, prefix=b"", seen=None):
    seen = set() if seen is None else seen
    items = sorted(disk.children(parent),
                   key=lambda i: (not disk.entries[i].is_dir, disk.entries[i].name))
    for i in items:
        if i in seen:
            continue
        seen.add(i)
        entry = disk.entries[i]
        path = prefix + entry.name
        if entry.is_dir:
            print("%-31s %7s" % ((path + b"/").decode(), "dir"))
            print_tree(disk, i, path + b"/", seen)
        else:
            print("%-31s %7d bytes %4d block(s)" %
                  (path.decode(), entry.size, entry.block_count))
    if parent == ROOT_DIR:
        print_quotas(disk)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("put", help="add or replace files")
    p.add_argument("image")
    p.add_argument("--size", default="32M")
    p.add_argument("--dir", default="")
    p.add_argument("--keep", action="store_true")
    p.add_argument("files", nargs="+")
    p = sub.add_parser("ls", help="list files and quotas")
    p.add_argument("image")
    p = sub.add_parser("format", help="write a blank file system")
    p.add_argument("image")
    p.add_argument("--size", default="32M")
    p = sub.add_parser("swap", help="give the image a swap region")
    p.add_argument("image")
    p.add_argument("--size", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "swap":
        size = parse_size(args.size)
        set_swap(args.image, size)
        print("%s: %s" % (args.image, "%d KiB of swap" % (size // 1024)
                          if size >= BLOCK else "no swap"))
        return 0
    if args.cmd == "format":
        format_image(args.image, parse_size(args.size))
        return 0
    if args.cmd == "ls":
        with open(args.image, "rb") as f:
            print_tree(Disk(f))
        return 0
    disk = open_or_format(args.image, parse_size(args.size))
    directory = args.dir.strip("/")
    parent = disk.mkdir_p(directory.encode())
    for path in args.files:
        name = os.path.basename(path).encode()
        if args.keep and disk.find(parent, name) >= 0:
            continue
        with open(path, "rb") as f:
            data = f.read()
        disk.put(parent, name, data)
        print("%s: /%s%s, %d bytes" % (args.image,
                                       directory + "/" if directory else "",
                                       name.decode(), len(data)))
    disk.save()
    disk.f.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, OSError) as e:
        print("signetfs: %s" % e, file=sys.stderr)
        sys.exit(1)
