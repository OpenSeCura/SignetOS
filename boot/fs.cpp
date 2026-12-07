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
 * fs.cpp - Proof of concept SignetOS file system
 *
 * Access to files, directories and disk quotas goes only through sealed
 * handles (user/abi.hpp). Each handle is allocated from the caller's memory
 * quota, carries rights that only shrink, and closes everything opened
 * through it.
 *
 * On disk: block 0 is the header; all other blocks hold file data, long
 * names, and two grow-on-demand tables: entries (files, dirs, links) and
 * quotas. Neither table has a fixed size or lives in fs's own memory.
 *
 * Quotas persist `limit`, `used` and a `generation` counter on disk. Saved
 * quotas persist across reboots and drain when removed; temporary (unnamed)
 * quotas end on close and hand their files up to their parent quota.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

// blk.* are optional: without a disk, fs stays unmounted.
#define FS_MANIFEST(X)                               \
  M_QUOTA_VM(X, VM_QUOTA)                            \
  M_OTYPE(X, SEAL_FILE, ::signetos::OType::FsFile)   \
  M_OTYPE(X, SEAL_DIR, ::signetos::OType::FsDir)     \
  M_OTYPE(X, SEAL_QUOTA, ::signetos::OType::FsQuota) \
  M_SYSCALL(X, SYS_VM_ALLOC, vm_allocate)            \
  M_SYSCALL(X, SYS_VM_DEALLOC, vm_deallocate)        \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)  \
  M_SYSCALL(X, SYS_SENTRY, sentry)                   \
  M_SERVICE(X, UART_SENTRY, "uart")                  \
  M_SERVICE_OPT(X, BLK_READ, "blk.read")             \
  M_SERVICE_OPT(X, BLK_WRITE, "blk.write")
// init adds space for the free-block bitmap (init.cpp, step 4). With paging
// the image has a buffer for a run of blocks (`s_run_buf`).
#if defined(SIGNETOS_PAGING)
SIGNETOS_MANIFEST(FS_MANIFEST, 128 * 1024 + ::signetos::init::BLK_RUN_BYTES)
#else
SIGNETOS_MANIFEST(FS_MANIFEST, 128 * 1024)
#endif

// --- On-disk structures -----------------------------------------------------

constexpr uint64_t MAGIC = 0x5349474341504653ULL;  // "SIGCAPFS"
constexpr uint64_t VERSION = 3;
constexpr uint64_t BLOCK = init::FS_BLOCK_BYTES;
constexpr uint64_t SECTORS_PER_BLOCK = BLOCK / init::BLK_SECTOR_BYTES;
constexpr uint32_t DIRECT_BLOCKS = 16;
constexpr uint32_t NAME_HEAD = init::FS_NAME_INLINE;
constexpr uint32_t FANOUT_BITS = 10;
constexpr uint32_t FANOUT = 1u << FANOUT_BITS;
static_assert(FANOUT * sizeof(uint32_t) == BLOCK);
constexpr uint32_t MAX_LEVELS = (32 + FANOUT_BITS - 1) / FANOUT_BITS;
constexpr uint32_t MAX_COUNT = 0xFFFFFFFFu;
constexpr uint64_t DATA_START = 1;  // block 0 is DiskHeader

struct DiskHeader {
  uint64_t magic;
  uint64_t version;
  uint64_t total_blocks;
  uint64_t entry_tree;
  uint64_t entry_blocks;
  uint64_t quota_tree;
  uint64_t quota_blocks;
};

constexpr uint32_t IN_USE = 1;
constexpr uint32_t QUOTA_CLOSED = 2;  // Quota::flags only: closed, draining
constexpr uint32_t DIR = init::FS_ENTRY_DIR;
constexpr uint32_t FROZEN = init::FS_ENTRY_FROZEN;
constexpr uint32_t LINK = init::FS_ENTRY_LINK;

constexpr uint32_t NO_ENTRY = 0xFFFFFFFFu;
constexpr uint32_t ROOT_DIR = 0;

// Short names fit in `head`; longer names also live in block tree `tree`.
struct Name {
  uint32_t length;  // 0 for `/`, root quota, temporaries, or closed quotas
  uint32_t hash;    // FNV-1a of the full name
  uint32_t tree;    // 0 if length <= NAME_HEAD
  char head[NAME_HEAD];
};

enum class QuotaId : uint32_t {};
constexpr QuotaId ROOT_QUOTA{0};
constexpr QuotaId NO_QUOTA{0xFFFFFFFFu};

struct Quota {
  uint32_t flags;       // IN_USE | QUOTA_CLOSED
  QuotaId parent;       // NO_QUOTA for ROOT_QUOTA
  uint64_t limit;       // fixed while live; shrinks as a closed quota drains
  Name name;            // empty for root, temporary, or closed quota
  uint64_t used;        // persisted direct charges (entries + child quotas)
  uint32_t generation;  // bumped on clear so stale handles stay dead
  uint32_t pad;
};
static_assert(sizeof(Quota) == 64);

struct Entry {
  uint32_t flags;     // IN_USE | (DIR | LINK) | FROZEN
  uint32_t parent;    // containing directory; NO_ENTRY for root or temporary
  QuotaId payer;      // quota paying for this entry
  uint32_t generation;
  uint64_t size;      // file byte length
  uint32_t block_count;
  uint32_t tree;      // file blocks past DIRECT_BLOCKS, or 0
  Name name;
  union {
    uint32_t blocks[DIRECT_BLOCKS];
    struct {
      uint32_t entry;
      uint32_t generation;
      uint32_t rights;
    } target;         // link target
  };
};
static_assert(sizeof(Entry) == 128);

// --- Handles ----------------------------------------------------------------

constexpr uint32_t KIND_FILE = 1;
constexpr uint32_t KIND_DIR = 2;
constexpr uint32_t KIND_QUOTA = 4;
constexpr uint32_t KIND_ANY = KIND_FILE | KIND_DIR | KIND_QUOTA;

// One page allocated from `memory_quota` per open handle.
struct Handle {
  Capability self;
  Capability memory_quota;
  Handle* parent;
  Handle* first_child;
  Handle* next_sibling;
  uint32_t index;     // Entry index, or QuotaId for KIND_QUOTA
  uint32_t generation;
  uint32_t rights;
  uint32_t is_open;
  uint32_t temporary;  // handle that created a temporary file or quota
  uint32_t kind;       // KIND_*
};
static_assert(sizeof(Handle) <= vm::PAGE_SIZE);

// --- State ------------------------------------------------------------------

Capability s_self_comp = nullptr;
Capability s_vm_quota = nullptr;
Capability s_seal_file = nullptr;
Capability s_seal_dir = nullptr;
Capability s_seal_quota = nullptr;
Capability s_gate_alloc = nullptr;
Capability s_gate_dealloc = nullptr;
Capability s_gate_invoke = nullptr;
Capability s_uart = nullptr;
Capability s_blk_read = nullptr;
Capability s_blk_write = nullptr;

uint8_t* s_block_map = nullptr;  // 1 bit per disk block
uint64_t s_total_blocks = 0;
uint64_t s_free_blocks = 0;
uint64_t s_next_block = 0;

alignas(16) uint8_t s_block_buf[BLOCK];
alignas(16) uint8_t s_name_buf[BLOCK];
alignas(16) uint32_t s_list[MAX_LEVELS][FANOUT];
uint32_t s_list_block[MAX_LEVELS];
bool s_list_changed[MAX_LEVELS];

bool s_mounted = false;
bool s_first_call_done = false;
bool s_second_call_done = false;

uint64_t s_lock = 0;
Capability s_lock_wait = nullptr;
Capability s_lock_wake = nullptr;

// --- Small helpers ----------------------------------------------------------

#define TRY(expr)                        \
  do {                                   \
    const int64_t st_ = (expr);          \
    if (st_ != init::FS_OK) return st_;  \
  } while (false)

void out(const char* msg) { print(s_gate_invoke, s_uart, msg); }
void out_dec(const char* prefix, uint64_t value, const char* suffix) {
  print_dec(s_gate_invoke, s_uart, prefix, value, suffix);
}

// Plain data, eight bytes at a time where the memory is aligned for that:
// a block a byte at a time is most of the cost of reading it.
using Word = uint64_t __attribute__((may_alias));

void zero_bytes(void* dst, size_t count) {
  auto* p = static_cast<uint8_t*>(dst);
  size_t done = 0;
  if ((__builtin_cheri_address_get(dst) & (sizeof(Word) - 1)) == 0) {
    auto* words = static_cast<Word*>(dst);
    for (size_t i = 0; i < count / sizeof(Word); ++i) words[i] = 0;
    done = count - count % sizeof(Word);
  }
  for (; done < count; ++done) p[done] = 0;
}

void copy_bytes(void* dst, const void* src, size_t count) {
  auto* to = static_cast<uint8_t*>(dst);
  const auto* from = static_cast<const uint8_t*>(src);
  size_t done = 0;
  if (((__builtin_cheri_address_get(dst) | __builtin_cheri_address_get(src)) &
       (sizeof(Word) - 1)) == 0) {
    auto* to_words = static_cast<Word*>(dst);
    const auto* from_words = static_cast<const Word*>(src);
    for (size_t i = 0; i < count / sizeof(Word); ++i) to_words[i] = from_words[i];
    done = count - count % sizeof(Word);
  }
  for (; done < count; ++done) to[done] = from[done];
}

uint64_t bytes_left(Capability cap) { return cap_room(cap); }

bool buffer_ok(Capability buf, uint64_t perms_needed, uint64_t bytes) {
  return cap_buffer_ok(buf, perms_needed, static_cast<size_t>(bytes));
}

uint32_t id_of(uint32_t x) { return x; }
uint32_t id_of(QuotaId x) { return static_cast<uint32_t>(x); }

bool s_lock_poisoned = false;

struct LockScope {
  bool taken;
  LockScope() {
    if (__atomic_load_n(&s_lock_poisoned, __ATOMIC_ACQUIRE)) {
      taken = false;
      return;
    }
    const int64_t status = lock(s_gate_invoke, s_lock_wait, &s_lock);
    if (status == init::SCHED_OWNER_DEAD) {
      __atomic_store_n(&s_lock_poisoned, true, __ATOMIC_RELEASE);
      unlock(s_gate_invoke, s_lock_wake, &s_lock);
      out("[fs]       ERROR: previous lock holder died; refusing further calls\n");
      taken = false;
      return;
    }
    taken = status == init::SCHED_OK;
  }
  ~LockScope() {
    if (taken) unlock(s_gate_invoke, s_lock_wake, &s_lock);
  }
};

struct CallGuard {
  LockScope lock;
  int64_t status() const {
    return !lock.taken ? init::FS_BUSY
           : !s_mounted ? init::FS_NOT_MOUNTED
                        : init::FS_OK;
  }
};

// --- Disk I/O and block bitmap ----------------------------------------------

int64_t blk_io(Capability blk_entry, uint64_t block, void* buf, bool write) {
  if (!capability_is_valid(blk_entry)) return init::FS_IO_ERROR;
  Capability bounded =
      capability_set_bounds(reinterpret_cast<Capability>(buf), BLOCK);
  Capability cap = write ? capability_and_perms(bounded, perms::Load) : bounded;
  const int64_t status = invoke<int64_t>(s_gate_invoke, blk_entry, cap,
                                         block * SECTORS_PER_BLOCK,
                                         SECTORS_PER_BLOCK);
  return status == init::BLK_OK ? init::FS_OK : init::FS_IO_ERROR;
}

int64_t read_block(uint64_t block, void* buf) {
  return blk_io(s_blk_read, block, buf, false);
}

// RUN_BLOCKS blocks that follow one another on the disk, from `block`, in
// one request (blk.cpp, RUNS), into `buf`, which must be memory that is
// never paged: `blk` copies into it holding the lock the pager needs.
constexpr uint64_t RUN_BLOCKS = init::BLK_RUN_BYTES / BLOCK;

int64_t read_run(uint64_t block, void* buf) {
  if (!capability_is_valid(s_blk_read)) return init::FS_IO_ERROR;
  const Capability bounded = capability_set_bounds(
      reinterpret_cast<Capability>(buf), init::BLK_RUN_BYTES);
  const int64_t status =
      invoke<int64_t>(s_gate_invoke, s_blk_read, bounded,
                      block * SECTORS_PER_BLOCK, RUN_BLOCKS * SECTORS_PER_BLOCK);
  return status == init::BLK_OK ? init::FS_OK : init::FS_IO_ERROR;
}

// The same into a caller's buffer. With paging that memory may be pageable
// (a program's own is, vm.hpp, PAGING), so the run goes through a buffer of
// `fs`'s, which is not, and is copied on from there, as a single block is.
// Without paging no memory is pageable, and `blk` copies straight into it.
#if defined(SIGNETOS_PAGING)
alignas(16) uint8_t s_run_buf[init::BLK_RUN_BYTES];

int64_t read_run_for_caller(uint64_t block, uint8_t* buf) {
  TRY(read_run(block, s_run_buf));
  copy_bytes(buf, s_run_buf, init::BLK_RUN_BYTES);
  return init::FS_OK;
}
#else
int64_t read_run_for_caller(uint64_t block, uint8_t* buf) {
  return read_run(block, buf);
}
#endif

int64_t write_block(uint64_t block, const void* buf) {
  return blk_io(s_blk_write, block, const_cast<void*>(buf), true);
}

bool block_in_use(uint64_t block) {
  return ((s_block_map[block / 8] >> (block % 8)) & 1) != 0;
}

void set_block_used(uint64_t block, bool used) {
  const auto bit = static_cast<uint8_t>(1u << (block % 8));
  s_block_map[block / 8] = static_cast<uint8_t>(
      used ? s_block_map[block / 8] | bit : s_block_map[block / 8] & ~bit);
}

uint32_t alloc_block() {
  if (s_free_blocks == 0 || s_total_blocks <= DATA_START) return 0;
  const uint64_t span = s_total_blocks - DATA_START;
  for (uint64_t tried = 0; tried < span; ++tried) {
    if (!block_in_use(s_next_block)) {
      const uint32_t chosen = static_cast<uint32_t>(s_next_block);
      set_block_used(chosen, true);
      s_free_blocks -= 1;
      s_next_block = s_next_block + 1 < s_total_blocks ? s_next_block + 1 : DATA_START;
      return chosen;
    }
    s_next_block = s_next_block + 1 < s_total_blocks ? s_next_block + 1 : DATA_START;
  }
  return 0;
}

void free_block(uint32_t block) {
  if (block >= DATA_START && block < s_total_blocks && block_in_use(block)) {
    set_block_used(block, false);
    s_free_blocks += 1;
  }
}

bool claim_block(uint32_t block) {
  if (block < DATA_START || block >= s_total_blocks || block_in_use(block)) {
    return false;
  }
  set_block_used(block, true);
  s_free_blocks -= 1;
  return true;
}

// --- Block trees ------------------------------------------------------------
// A tree of 1 block is that block; larger trees hang from FANOUT-wide index
// blocks, growing upward as blocks are appended.

uint32_t levels(uint32_t count) {
  uint32_t depth = 0;
  for (uint64_t span = 1; span < count; span <<= FANOUT_BITS) ++depth;
  return depth;
}

uint64_t list_count(uint32_t count) {
  uint64_t lists = 0;
  const uint32_t depth = levels(count);
  for (uint32_t level = 1; level <= depth; ++level) {
    const uint64_t span = uint64_t{1} << (FANOUT_BITS * level);
    lists += (count + span - 1) / span;
  }
  return lists;
}

uint32_t slot_at(uint32_t index, uint32_t level) {
  return (index >> (FANOUT_BITS * level)) & (FANOUT - 1);
}

bool starts_list(uint32_t index, uint32_t level) {
  const uint64_t span = uint64_t{1} << (FANOUT_BITS * (level + 1));
  return (index & (span - 1)) == 0;
}

int64_t flush_list(uint32_t level) {
  if (s_list_changed[level]) {
    TRY(write_block(s_list_block[level], s_list[level]));
    s_list_changed[level] = false;
  }
  return init::FS_OK;
}

int64_t flush_lists() {
  for (uint32_t level = 0; level < MAX_LEVELS; ++level) TRY(flush_list(level));
  return init::FS_OK;
}

void drop_lists() {
  for (uint32_t level = 0; level < MAX_LEVELS; ++level) {
    s_list_block[level] = 0;
    s_list_changed[level] = false;
  }
}

int64_t load_list(uint32_t level, uint32_t block) {
  if (block == 0) return init::FS_IO_ERROR;
  if (block != s_list_block[level]) {
    TRY(flush_list(level));
    s_list_block[level] = 0;
    TRY(read_block(block, s_list[level]));
    s_list_block[level] = block;
  }
  return init::FS_OK;
}

int64_t peek_list(uint32_t level, uint32_t block) {
  if (block == 0) return init::FS_IO_ERROR;
  if (block != s_list_block[level]) {
    s_list_changed[level] = false;
    s_list_block[level] = 0;
    TRY(read_block(block, s_list[level]));
    s_list_block[level] = block;
  }
  return init::FS_OK;
}

int64_t start_list(uint32_t level, uint32_t block) {
  TRY(flush_list(level));
  zero_bytes(s_list[level], BLOCK);
  s_list_block[level] = block;
  s_list_changed[level] = true;
  return init::FS_OK;
}

uint32_t tree_block(uint32_t root, uint32_t count, uint32_t index) {
  uint32_t block = root;
  for (uint32_t level = levels(count); level-- > 0;) {
    if (load_list(level, block) != init::FS_OK) return 0;
    block = s_list[level][slot_at(index, level)];
  }
  return block;
}

int64_t tree_append(uint32_t* root, uint32_t* count, uint32_t block) {
  const uint32_t index = *count;
  if (index == 0) {
    *root = block;
    *count = 1;
    return init::FS_OK;
  }
  uint32_t depth = levels(index);
  if (levels(index + 1) > depth) {
    TRY(flush_list(depth));
    const uint32_t old_root = *root;
    const uint32_t fresh = alloc_block();
    if (fresh == 0) return init::FS_DISK_FULL;
    *root = fresh;
    TRY(start_list(depth, *root));
    s_list[depth][0] = old_root;
    depth += 1;
  }
  uint32_t list = *root;
  for (uint32_t level = depth - 1; level > 0; --level) {
    TRY(load_list(level, list));
    uint32_t& slot = s_list[level][slot_at(index, level)];
    if (starts_list(index, level - 1)) {
      TRY(flush_list(level - 1));
      const uint32_t fresh = alloc_block();
      if (fresh == 0) return init::FS_DISK_FULL;
      slot = fresh;
      s_list_changed[level] = true;
      TRY(start_list(level - 1, slot));
    }
    list = slot;
  }
  TRY(load_list(0, list));
  s_list[0][slot_at(index, 0)] = block;
  s_list_changed[0] = true;
  *count = index + 1;
  return init::FS_OK;
}

void tree_free(uint32_t root, uint32_t count) {
  const uint32_t depth = levels(count);
  for (uint32_t index = 0; index < count; ++index) {
    uint32_t block = root;
    for (uint32_t level = depth; block != 0 && level-- > 0;) {
      if (starts_list(index, level)) free_block(block);
      block = load_list(level, block) == init::FS_OK
                  ? s_list[level][slot_at(index, level)]
                  : 0;
    }
    free_block(block);
  }
  drop_lists();
}

// Frees leaf and index blocks appended as a tree grew from `old_count` to
// `count`, without writing dirty index buffers back to disk.
void tree_rollback(uint32_t root, uint32_t count, uint32_t old_count) {
  if (count <= old_count) return;
  const uint32_t depth = levels(count);
  const uint32_t old_depth = old_count != 0 ? levels(old_count) : 0;
  for (uint32_t index = count; index-- > old_count;) {
    uint32_t block = root;
    for (uint32_t level = depth; block != 0 && level-- > 0;) {
      if (starts_list(index, level)) free_block(block);
      block = peek_list(level, block) == init::FS_OK
                  ? s_list[level][slot_at(index, level)]
                  : 0;
    }
    free_block(block);
  }
  if (old_count != 0) {
    uint32_t block = root;
    for (uint32_t level = depth; block != 0 && level-- > old_depth;) {
      free_block(block);
      block = peek_list(level, block) == init::FS_OK ? s_list[level][0] : 0;
    }
  }
  drop_lists();
}

bool tree_claim(uint32_t root, uint32_t count) {
  const uint32_t depth = levels(count);
  for (uint32_t index = 0; index < count; ++index) {
    uint32_t block = root;
    for (uint32_t level = depth; level-- > 0;) {
      if ((starts_list(index, level) && !claim_block(block)) ||
          load_list(level, block) != init::FS_OK) {
        return false;
      }
      block = s_list[level][slot_at(index, level)];
    }
    if (!claim_block(block)) return false;
  }
  return true;
}

// --- Growable record tables (entries and quotas) ----------------------------
// Each table is a block tree on disk with a one-block cache in RAM, so fs's
// own memory stays constant and neither table has a fixed capacity.

int64_t write_header();

template <typename Record>
struct RecordTable {
  static constexpr uint32_t PER_BLOCK = static_cast<uint32_t>(BLOCK / sizeof(Record));
  static_assert(PER_BLOCK * sizeof(Record) == BLOCK);

  uint32_t tree = 0;
  uint32_t blocks = 0;
  uint32_t hint = 1;       // lowest index that might be free
  uint32_t buf_block = NO_ENTRY;
  bool dirty = false;
  alignas(16) uint8_t buf[BLOCK]{};

  void reset(uint32_t root, uint32_t block_count) {
    tree = root;
    blocks = block_count;
    hint = 1;
    buf_block = NO_ENTRY;
    dirty = false;
  }

  uint32_t count() const { return blocks * PER_BLOCK; }

  int64_t flush() {
    if (!dirty) return init::FS_OK;
    const uint32_t block = tree_block(tree, blocks, buf_block);
    if (block == 0) return init::FS_IO_ERROR;
    TRY(write_block(block, buf));
    dirty = false;
    return init::FS_OK;
  }

  int64_t load(uint32_t block_index) {
    if (block_index == buf_block) return init::FS_OK;
    TRY(flush());
    buf_block = NO_ENTRY;
    const uint32_t block = tree_block(tree, blocks, block_index);
    if (block == 0) return init::FS_IO_ERROR;
    TRY(read_block(block, buf));
    buf_block = block_index;
    return init::FS_OK;
  }

  int64_t get(uint32_t index, Record* out) {
    if (index / PER_BLOCK >= blocks) return init::FS_INVALID;
    TRY(load(index / PER_BLOCK));
    copy_bytes(out, buf + (index % PER_BLOCK) * sizeof(Record), sizeof(Record));
    return init::FS_OK;
  }

  int64_t set(uint32_t index, const Record& value) {
    if (index / PER_BLOCK >= blocks) return init::FS_INVALID;
    TRY(load(index / PER_BLOCK));
    copy_bytes(buf + (index % PER_BLOCK) * sizeof(Record), &value, sizeof(Record));
    dirty = true;
    return init::FS_OK;
  }

  int64_t put(uint32_t index, const Record& value) {
    TRY(set(index, value));
    return flush();
  }

  int64_t grow() {
    if (blocks >= MAX_COUNT / PER_BLOCK) return init::FS_DISK_FULL;
    const uint64_t needed = 1 + list_count(blocks + 1) - list_count(blocks);
    if (needed > s_free_blocks) return init::FS_DISK_FULL;
    TRY(flush());
    buf_block = NO_ENTRY;
    zero_bytes(buf, BLOCK);
    const uint32_t block = alloc_block();
    if (block == 0) return init::FS_DISK_FULL;
    if (const int64_t st = write_block(block, buf); st != init::FS_OK) {
      free_block(block);
      return st;
    }
    const uint32_t old_tree = tree;
    const uint32_t old_blocks = blocks;
    int64_t st = tree_append(&tree, &blocks, block);
    if (st == init::FS_OK) st = flush_lists();
    if (st == init::FS_OK) st = write_header();
    if (st != init::FS_OK) {
      if (blocks > old_blocks) {
        tree_rollback(tree, blocks, old_blocks);
      } else {
        free_block(block);
        drop_lists();
      }
      tree = old_tree;
      blocks = old_blocks;
      return st;
    }
    buf_block = blocks - 1;
    return init::FS_OK;
  }

  // Allocates a free slot (growing the table if needed), returning its index
  // and its existing zeroed/prior record in `*rec`.
  int64_t alloc_slot(uint32_t* out_index, Record* rec) {
    uint32_t i = hint;
    for (; i < count(); ++i) {
      TRY(get(i, rec));
      if ((rec->flags & IN_USE) == 0) break;
    }
    if (i == count()) {
      TRY(grow());
      TRY(get(i, rec));
    }
    hint = i + 1;
    *out_index = i;
    return init::FS_OK;
  }

  void note_freed(uint32_t index) {
    if (index < hint) hint = index;
  }
};

RecordTable<Entry> s_entries;
RecordTable<Quota> s_quotas;

int64_t write_header() {
  zero_bytes(s_block_buf, BLOCK);
  *reinterpret_cast<DiskHeader*>(s_block_buf) = DiskHeader{
      MAGIC, VERSION, s_total_blocks, s_entries.tree, s_entries.blocks,
      s_quotas.tree, s_quotas.blocks};
  return write_block(0, s_block_buf);
}

int64_t flush_tables() {
  const int64_t q = s_quotas.flush();
  const int64_t e = s_entries.flush();
  return q != init::FS_OK ? q : e;
}

// --- Names and paths --------------------------------------------------------

constexpr uint32_t HASH_SEED = 2166136261u;
constexpr int64_t DIFFERENT = 1;

bool name_char(char c) { return c > ' ' && c <= '~' && c != '/'; }

bool is_dot_or_dotdot(const char* name, uint64_t length) {
  return name[0] == '.' && (length == 1 || (length == 2 && name[1] == '.'));
}

uint32_t hash_step(uint32_t hash, char c) {
  return (hash ^ static_cast<uint8_t>(c)) * 16777619u;
}

struct Text {
  const char* chars = nullptr;
  uint64_t length = 0;
  uint32_t hash = HASH_SEED;
};

struct Path {
  const char* chars = nullptr;
  uint64_t length = 0;
};

int64_t read_path(Capability path_cap, Path* path) {
  if (!buffer_ok(path_cap, perms::Load, 1)) return init::FS_BAD_REQUEST;
  const uint64_t max = bytes_left(path_cap);
  const auto* chars = static_cast<const char*>(path_cap);
  for (uint64_t i = 0; i < max; ++i) {
    if (chars[i] == '\0') {
      *path = Path{chars, i};
      return init::FS_OK;
    }
  }
  return init::FS_BAD_REQUEST;
}

int64_t next_name(const Path& path, uint64_t* at, Text* name) {
  Text found{path.chars + *at, 0, HASH_SEED};
  uint64_t end = *at;
  for (; end < path.length; ++end) {
    const char c = path.chars[end];
    if (c == '/') break;
    if (!name_char(c)) return init::FS_BAD_REQUEST;
    found.hash = hash_step(found.hash, c);
  }
  found.length = end - *at;
  if (found.length == 0 || is_dot_or_dotdot(found.chars, found.length)) {
    return init::FS_BAD_REQUEST;
  }
  if (found.length > MAX_COUNT) return init::FS_TOO_LARGE;
  if (end < path.length && ++end == path.length) return init::FS_BAD_REQUEST;
  *at = end;
  *name = found;
  return init::FS_OK;
}

uint32_t name_blocks(uint32_t length) {
  return length <= NAME_HEAD
             ? 0
             : static_cast<uint32_t>((uint64_t{length} + BLOCK - 1) / BLOCK);
}

uint64_t name_cost(uint32_t length) {
  const uint32_t blocks = name_blocks(length);
  return blocks + list_count(blocks);
}

uint32_t head_bytes(uint32_t length) {
  return length < NAME_HEAD ? length : NAME_HEAD;
}

template <typename Use>
int64_t each_name_block(const Name& name, uint8_t* buf, Use use) {
  const uint32_t count = name_blocks(name.length);
  for (uint32_t k = 0; k < count; ++k) {
    const uint32_t block = tree_block(name.tree, count, k);
    if (block == 0) return init::FS_IO_ERROR;
    TRY(read_block(block, buf));
    const uint64_t start = uint64_t{k} * BLOCK;
    const uint64_t n = name.length - start < BLOCK ? name.length - start : BLOCK;
    TRY(use(reinterpret_cast<const char*>(buf), start, n));
  }
  return init::FS_OK;
}

int64_t compare_text(const Name& name, const Text& text) {
  if (name.length != text.length || name.hash != text.hash) return DIFFERENT;
  for (uint32_t i = 0; i < head_bytes(name.length); ++i) {
    if (name.head[i] != text.chars[i]) return DIFFERENT;
  }
  return each_name_block(
      name, s_name_buf, [&](const char* chunk, uint64_t start, uint64_t n) {
        for (uint64_t i = 0; i < n; ++i) {
          if (chunk[i] != text.chars[start + i]) return DIFFERENT;
        }
        return init::FS_OK;
      });
}

int64_t compare_names(const Name& a, const Name& b) {
  if (a.length != b.length || a.hash != b.hash) return DIFFERENT;
  for (uint32_t i = 0; i < head_bytes(a.length); ++i) {
    if (a.head[i] != b.head[i]) return DIFFERENT;
  }
  const uint32_t count = name_blocks(a.length);
  for (uint32_t k = 0; k < count; ++k) {
    const uint32_t block_a = tree_block(a.tree, count, k);
    if (block_a == 0) return init::FS_IO_ERROR;
    TRY(read_block(block_a, s_block_buf));
    const uint32_t block_b = tree_block(b.tree, count, k);
    if (block_b == 0) return init::FS_IO_ERROR;
    TRY(read_block(block_b, s_name_buf));
    const uint64_t start = uint64_t{k} * BLOCK;
    const uint64_t n = a.length - start < BLOCK ? a.length - start : BLOCK;
    for (uint64_t i = 0; i < n; ++i) {
      if (s_block_buf[i] != s_name_buf[i]) return DIFFERENT;
    }
  }
  return init::FS_OK;
}

int64_t copy_name(const Name& name, char* out) {
  copy_bytes(out, name.head, head_bytes(name.length));
  TRY(each_name_block(
      name, s_name_buf, [&](const char* chunk, uint64_t start, uint64_t n) {
        copy_bytes(out + start, chunk, n);
        return init::FS_OK;
      }));
  out[name.length] = '\0';
  return init::FS_OK;
}

int64_t store_name(Name* name, const Text& text) {
  zero_bytes(name, sizeof(Name));
  if (text.length == 0 || text.length > MAX_COUNT) return init::FS_BAD_REQUEST;
  const bool is_long = text.length > NAME_HEAD;
  uint32_t hash = HASH_SEED;
  uint32_t tree = 0;
  uint32_t count = 0;
  int64_t status = init::FS_OK;
  for (uint64_t start = 0; status == init::FS_OK && start < text.length;
       start += BLOCK) {
    const uint64_t n = text.length - start < BLOCK ? text.length - start : BLOCK;
    for (uint64_t i = 0; i < n; ++i) {
      const char c = text.chars[start + i];
      if (!name_char(c)) status = init::FS_BAD_REQUEST;
      hash = hash_step(hash, c);
      s_name_buf[i] = static_cast<uint8_t>(c);
    }
    if (start == 0) {
      copy_bytes(name->head, s_name_buf, head_bytes(static_cast<uint32_t>(n)));
    }
    if (status == init::FS_OK && is_long) {
      zero_bytes(s_name_buf + n, BLOCK - n);
      const uint32_t block = alloc_block();
      if (block == 0) {
        status = init::FS_DISK_FULL;
      } else {
        status = write_block(block, s_name_buf);
        if (status == init::FS_OK) {
          const uint32_t prev = count;
          status = tree_append(&tree, &count, block);
          if (status != init::FS_OK && count == prev) free_block(block);
        } else {
          free_block(block);
        }
      }
    }
  }
  if (status == init::FS_OK && is_long) status = flush_lists();
  if (status == init::FS_OK && is_dot_or_dotdot(name->head, text.length)) {
    status = init::FS_BAD_REQUEST;
  }
  if (status != init::FS_OK) {
    if (count != 0) tree_rollback(tree, count, 0);
    drop_lists();
    zero_bytes(name, sizeof(Name));
    return status;
  }
  name->length = static_cast<uint32_t>(text.length);
  name->hash = hash;
  name->tree = tree;
  return init::FS_OK;
}

void free_name(const Name& name) {
  if (name.length > NAME_HEAD) tree_free(name.tree, name_blocks(name.length));
}

// Generic child/namesake/place helpers shared by both Entry and Quota tables.
template <typename Record, typename ParentId, typename OutId>
int64_t find_child(RecordTable<Record>& table, ParentId parent,
                   const Text& name, OutId none, OutId* found) {
  *found = none;
  for (uint32_t i = 1; i < table.count(); ++i) {
    Record rec;
    TRY(table.get(i, &rec));
    if ((rec.flags & IN_USE) != 0 && rec.parent == parent) {
      const int64_t st = compare_text(rec.name, name);
      if (st != DIFFERENT) {
        *found = st == init::FS_OK ? OutId{i} : none;
        return st;
      }
    }
  }
  return init::FS_OK;
}

template <typename Record, typename ParentId, typename OutId>
int64_t find_namesake(RecordTable<Record>& table, ParentId parent,
                      const Name& name, OutId self, OutId none, OutId* found) {
  *found = none;
  for (uint32_t i = 1; i < table.count(); ++i) {
    if (OutId{i} == self) continue;
    Record rec;
    TRY(table.get(i, &rec));
    if ((rec.flags & IN_USE) != 0 && rec.parent == parent) {
      const int64_t st = compare_names(rec.name, name);
      if (st != DIFFERENT) {
        *found = st == init::FS_OK ? OutId{i} : none;
        return st;
      }
    }
  }
  return init::FS_OK;
}

// Stores `text` as the name of `id` and links it under `parent`.
template <typename Record, typename ParentId, typename Id>
int64_t place_record(RecordTable<Record>& table, Id id, ParentId parent,
                     const Text& text, Id none) {
  Record rec;
  TRY(table.get(id_of(id), &rec));
  TRY(store_name(&rec.name, text));
  if (const int64_t st = table.put(id_of(id), rec); st != init::FS_OK) {
    free_name(rec.name);
    return st;
  }
  Id namesake = none;
  TRY(find_namesake(table, parent, rec.name, id, none, &namesake));
  if (namesake != none) return init::FS_EXISTS;
  rec.parent = parent;
  return table.put(id_of(id), rec);
}

// --- Quotas and accounting --------------------------------------------------

uint64_t file_cost(uint32_t blocks) {
  return blocks + (blocks > DIRECT_BLOCKS ? list_count(blocks - DIRECT_BLOCKS) : 0);
}

uint64_t cost_of(const Entry& entry) {
  return init::FS_ENTRY_COST +
         BLOCK * (name_cost(entry.name.length) + file_cost(entry.block_count));
}

uint64_t cost_of(const Quota& quota) {
  return quota.limit + init::FS_QUOTA_COST +
         BLOCK * name_cost(quota.name.length);
}

bool quota_is_live(const Quota& q) {
  return (q.flags & (IN_USE | QUOTA_CLOSED)) == IN_USE;
}

bool quota_is_closed(const Quota& q) {
  return (q.flags & (IN_USE | QUOTA_CLOSED)) == (IN_USE | QUOTA_CLOSED);
}

bool quota_in_use(QuotaId id) {
  Quota q;
  return s_quotas.get(id_of(id), &q) == init::FS_OK && (q.flags & IN_USE) != 0;
}

bool is_temporary_quota(QuotaId id) {
  Quota q;
  return id != ROOT_QUOTA && s_quotas.get(id_of(id), &q) == init::FS_OK &&
         quota_is_live(q) && q.name.length == 0;
}

int64_t clear_quota(QuotaId id);

int64_t charge(QuotaId id, uint64_t bytes) {
  if (bytes == 0) return init::FS_OK;
  Quota q;
  TRY(s_quotas.get(id_of(id), &q));
  if (!quota_is_live(q)) return init::FS_INVALID;
  q.used += bytes;
  return s_quotas.put(id_of(id), q);
}

// Shrinks closed quota `q` down to `q->used`, clearing it if empty, and adds
// what was freed (including `FS_QUOTA_COST` when cleared) to `*give`.
int64_t shrink_closed(QuotaId id, Quota* q, uint64_t* give) {
  const uint64_t unused = q->limit > q->used ? q->limit - q->used : 0;
  q->limit -= unused;
  *give += unused;
  if (q->limit == 0) {
    TRY(clear_quota(id));
    *give += init::FS_QUOTA_COST;
    return init::FS_OK;
  }
  return s_quotas.put(id_of(id), *q);
}

// Refunds `bytes` into `id`. A closed quota never holds unused allowance:
// it shrinks its limit to `used` and passes the freed bytes (plus its own
// record charge once empty) straight up to the first live ancestor.
int64_t refund(QuotaId id, uint64_t bytes) {
  while (id != NO_QUOTA && bytes != 0) {
    Quota q;
    TRY(s_quotas.get(id_of(id), &q));
    if ((q.flags & IN_USE) == 0) return init::FS_OK;
    q.used = q.used > bytes ? q.used - bytes : 0;
    if ((q.flags & QUOTA_CLOSED) == 0) {
      return s_quotas.put(id_of(id), q);
    }
    const QuotaId parent = q.parent;
    uint64_t give = 0;
    TRY(shrink_closed(id, &q, &give));
    id = parent;
    bytes = give;
  }
  return init::FS_OK;
}

int64_t count_used(QuotaId id, uint64_t* used) {
  *used = 0;
  for (uint32_t i = 1; i < s_entries.count(); ++i) {
    Entry e;
    TRY(s_entries.get(i, &e));
    if ((e.flags & IN_USE) != 0 && e.payer == id) *used += cost_of(e);
  }
  for (uint32_t i = 1; i < s_quotas.count(); ++i) {
    Quota q;
    TRY(s_quotas.get(i, &q));
    if ((q.flags & IN_USE) != 0 && q.parent == id) *used += cost_of(q);
  }
  return init::FS_OK;
}

int64_t check_room(QuotaId id, uint64_t bytes) {
  Quota q;
  TRY(s_quotas.get(id_of(id), &q));
  if (!quota_is_live(q)) return init::FS_INVALID;
  return bytes <= q.limit && q.used <= q.limit - bytes ? init::FS_OK
                                                       : init::FS_QUOTA;
}

// True if `anc` is a strict ancestor of `desc`.
int64_t is_ancestor(QuotaId anc, QuotaId desc, bool* out) {
  *out = false;
  for (QuotaId q = desc; q != ROOT_QUOTA;) {
    Quota cur;
    TRY(s_quotas.get(id_of(q), &cur));
    if ((cur.flags & IN_USE) == 0) return init::FS_INVALID;
    q = cur.parent;
    if (q == anc) {
      *out = true;
      return init::FS_OK;
    }
  }
  return init::FS_OK;
}

// How many bytes `stop` would receive if `from` (a strict descendant of
// `stop`) is refunded `amount`. Non-zero only when every quota from `from`
// up to (not including) `stop` is closed.
int64_t drain_credit(QuotaId from, QuotaId stop, uint64_t amount,
                     uint64_t* credit) {
  *credit = 0;
  uint64_t give = amount;
  for (QuotaId q = from; q != stop;) {
    Quota cur;
    TRY(s_quotas.get(id_of(q), &cur));
    if (!quota_is_closed(cur)) return init::FS_OK;
    const uint64_t new_used = cur.used > give ? cur.used - give : 0;
    const uint64_t unused = cur.limit > new_used ? cur.limit - new_used : 0;
    give = unused + (cur.limit == unused ? init::FS_QUOTA_COST : 0);
    q = cur.parent;
  }
  *credit = give;
  return init::FS_OK;
}

// Checks whether `caller` (which must be `entry.payer` or an ancestor of it)
// can pay for `extra` bytes added to `entry`. Charges `entry.payer` when it
// is live and has room; otherwise transfers `entry` up to `caller` (using
// `drain_credit` so closed quotas along the path don't double-charge).
int64_t prepare_growth(const Entry& entry, QuotaId caller, uint64_t extra,
                       QuotaId* target_payer, bool* transfer) {
  *target_payer = entry.payer;
  *transfer = false;
  if (caller != entry.payer) {
    bool above = false;
    TRY(is_ancestor(caller, entry.payer, &above));
    if (!above) return init::FS_PERMISSION;
  }
  Quota pq;
  TRY(s_quotas.get(id_of(entry.payer), &pq));
  if (quota_is_live(pq) && extra <= pq.limit && pq.used <= pq.limit - extra) {
    return init::FS_OK;
  }
  if (caller == entry.payer) return init::FS_QUOTA;
  const uint64_t old_cost = cost_of(entry);
  if (extra > ~uint64_t{0} - old_cost) return init::FS_QUOTA;
  const uint64_t total = old_cost + extra;
  uint64_t credit = 0;
  TRY(drain_credit(entry.payer, caller, old_cost, &credit));
  const uint64_t need = total > credit ? total - credit : 0;
  TRY(check_room(caller, need));
  *target_payer = caller;
  *transfer = true;
  return init::FS_OK;
}

// Moves `entry` (at `index`) onto ancestor `new_payer`, refunding its old
// payer first so closed quotas along the path drain into `new_payer`.
int64_t take_over_entry(uint32_t index, Entry* entry, QuotaId new_payer) {
  const QuotaId old_payer = entry->payer;
  if (old_payer == new_payer) return init::FS_OK;
  const uint64_t cost = cost_of(*entry);
  entry->payer = new_payer;
  TRY(s_entries.put(index, *entry));
  TRY(refund(old_payer, cost));
  return charge(new_payer, cost);
}

int64_t new_quota(QuotaId parent, uint64_t limit, QuotaId* out) {
  uint32_t index = 0;
  Quota q{};
  TRY(s_quotas.alloc_slot(&index, &q));
  const uint32_t gen = q.generation;
  zero_bytes(&q, sizeof(Quota));
  q.flags = IN_USE;
  q.parent = parent;
  q.limit = limit;
  q.used = 0;
  q.generation = gen;
  TRY(s_quotas.put(index, q));
  *out = QuotaId{index};
  return init::FS_OK;
}

int64_t clear_quota(QuotaId id) {
  Quota q;
  TRY(s_quotas.get(id_of(id), &q));
  const uint32_t gen = q.generation + 1;
  zero_bytes(&q, sizeof(Quota));
  q.generation = gen;
  s_quotas.note_freed(id_of(id));
  return s_quotas.put(id_of(id), q);
}

int64_t free_quota(QuotaId id) {
  Quota q;
  TRY(s_quotas.get(id_of(id), &q));
  free_name(q.name);
  return clear_quota(id);
}

// Closes `top` and every live quota beneath it (post-order, no recursion).
// Frees names and invalidates handles immediately; returns all unused
// headroom (and record charges of empty quotas) to `top`'s parent. Non-empty
// closed quotas remain as unnamed draining records until emptied.
int64_t close_quota_subtree(QuotaId top) {
  QuotaId cur = top;
  for (;;) {
    QuotaId child = NO_QUOTA;
    for (uint32_t i = 1; i < s_quotas.count(); ++i) {
      Quota q;
      TRY(s_quotas.get(i, &q));
      if (quota_is_live(q) && q.parent == cur) {
        child = QuotaId{i};
        break;
      }
    }
    if (child != NO_QUOTA) {
      cur = child;
      continue;
    }
    Quota q;
    TRY(s_quotas.get(id_of(cur), &q));
    const QuotaId parent = q.parent;
    uint64_t give = BLOCK * name_cost(q.name.length);
    free_name(q.name);
    zero_bytes(&q.name, sizeof(Name));
    q.flags |= QUOTA_CLOSED;
    TRY(shrink_closed(cur, &q, &give));
    if (cur == top) {
      return refund(parent, give);
    }
    Quota pq;
    TRY(s_quotas.get(id_of(parent), &pq));
    pq.used = pq.used > give ? pq.used - give : 0;
    TRY(s_quotas.put(id_of(parent), pq));
    cur = parent;
  }
}

// Reassigns everything paid for by `id` (and child quotas) to `id`'s parent.
int64_t hand_over(QuotaId id) {
  Quota ended;
  TRY(s_quotas.get(id_of(id), &ended));
  for (uint32_t i = 1; i < s_quotas.count(); ++i) {
    Quota other;
    TRY(s_quotas.get(i, &other));
    if (QuotaId{i} != id && (other.flags & IN_USE) != 0 && other.parent == id) {
      other.parent = ended.parent;
      TRY(s_quotas.set(i, other));
    }
  }
  for (uint32_t i = 1; i < s_entries.count(); ++i) {
    Entry e;
    TRY(s_entries.get(i, &e));
    if ((e.flags & IN_USE) != 0 && e.payer == id) {
      e.payer = ended.parent;
      TRY(s_entries.set(i, e));
    }
  }
  return flush_tables();
}

// Ends a temporary quota: hands its entries up to its parent and refunds unused
// budget to the parent.
int64_t end_quota(QuotaId id) {
  Quota ended;
  TRY(s_quotas.get(id_of(id), &ended));
  const uint64_t cost = cost_of(ended);
  TRY(hand_over(id));
  TRY(free_quota(id));
  return refund(ended.parent, ended.used < cost ? cost - ended.used : 0);
}

// --- Entries ----------------------------------------------------------------

bool is_temporary_entry(uint32_t index) {
  Entry e;
  return index != ROOT_DIR && s_entries.get(index, &e) == init::FS_OK &&
         (e.flags & IN_USE) != 0 && e.parent == NO_ENTRY;
}

int64_t new_entry(uint32_t flags, uint32_t parent, QuotaId payer,
                  uint32_t* out) {
  uint32_t index = 0;
  Entry e{};
  TRY(s_entries.alloc_slot(&index, &e));
  const uint32_t gen = e.generation;
  zero_bytes(&e, sizeof(Entry));
  e.flags = IN_USE | flags;
  e.parent = parent;
  e.payer = payer;
  e.generation = gen;
  TRY(s_entries.put(index, e));
  *out = index;
  return init::FS_OK;
}

int64_t clear_entry(uint32_t index) {
  Entry e;
  TRY(s_entries.get(index, &e));
  const uint32_t gen = e.generation + 1;
  zero_bytes(&e, sizeof(Entry));
  e.generation = gen;
  s_entries.note_freed(index);
  return s_entries.put(index, e);
}

int64_t free_entry(uint32_t index) {
  Entry e;
  TRY(s_entries.get(index, &e));
  const uint32_t direct =
      e.block_count < DIRECT_BLOCKS ? e.block_count : DIRECT_BLOCKS;
  for (uint32_t i = 0; i < direct; ++i) free_block(e.blocks[i]);
  if (e.block_count > DIRECT_BLOCKS) {
    tree_free(e.tree, e.block_count - DIRECT_BLOCKS);
  }
  free_name(e.name);
  return clear_entry(index);
}

// Removes `removed` and everything under it, leaves first so the tree stays
// valid on disk at every step.
int64_t remove_tree(uint32_t removed) {
  uint32_t cur = removed;
  for (;;) {
    uint32_t child = NO_ENTRY;
    Entry cur_entry;
    TRY(s_entries.get(cur, &cur_entry));
    if ((cur_entry.flags & DIR) != 0) {
      for (uint32_t i = 1; i < s_entries.count(); ++i) {
        Entry e;
        TRY(s_entries.get(i, &e));
        if ((e.flags & IN_USE) != 0 && e.parent == cur) {
          child = i;
          break;
        }
      }
    }
    if (child != NO_ENTRY) {
      cur = child;
      continue;
    }
    const uint32_t parent = cur_entry.parent;
    const QuotaId payer = cur_entry.payer;
    const uint64_t cost = cost_of(cur_entry);
    TRY(free_entry(cur));
    TRY(refund(payer, cost));
    if (cur == removed) return init::FS_OK;
    cur = parent;
  }
}

uint32_t file_block(const Entry& file, uint32_t index) {
  return index < DIRECT_BLOCKS
             ? file.blocks[index]
             : tree_block(file.tree, file.block_count - DIRECT_BLOCKS,
                          index - DIRECT_BLOCKS);
}

// Caller (`fs_write_entry`) has verified quota room and `s_free_blocks`.
int64_t grow_file(uint32_t index, Entry* file, uint32_t blocks,
                  uint64_t new_blocks) {
  if (blocks <= file->block_count) return init::FS_OK;
  Entry before;
  copy_bytes(&before, file, sizeof(Entry));
  zero_bytes(s_block_buf, BLOCK);
  int64_t status = init::FS_OK;
  while (status == init::FS_OK && file->block_count < blocks) {
    const uint32_t block = alloc_block();
    if (block == 0) {
      status = init::FS_DISK_FULL;
      break;
    }
    status = write_block(block, s_block_buf);
    if (status != init::FS_OK) {
      free_block(block);
    } else if (file->block_count < DIRECT_BLOCKS) {
      file->blocks[file->block_count++] = block;
    } else {
      uint32_t count = file->block_count - DIRECT_BLOCKS;
      status = tree_append(&file->tree, &count, block);
      if (status != init::FS_OK && count == file->block_count - DIRECT_BLOCKS) {
        free_block(block);
      }
      file->block_count = DIRECT_BLOCKS + count;
    }
  }
  if (status == init::FS_OK) status = flush_lists();
  if (status == init::FS_OK) status = s_entries.put(index, *file);
  if (status != init::FS_OK) {
    const uint32_t old_direct =
        before.block_count < DIRECT_BLOCKS ? before.block_count : DIRECT_BLOCKS;
    const uint32_t new_direct =
        file->block_count < DIRECT_BLOCKS ? file->block_count : DIRECT_BLOCKS;
    for (uint32_t i = old_direct; i < new_direct; ++i) {
      free_block(file->blocks[i]);
    }
    if (file->block_count > DIRECT_BLOCKS) {
      const uint32_t old_tree_cnt =
          before.block_count > DIRECT_BLOCKS ? before.block_count - DIRECT_BLOCKS : 0;
      tree_rollback(file->tree, file->block_count - DIRECT_BLOCKS, old_tree_cnt);
    }
    drop_lists();
    copy_bytes(file, &before, sizeof(Entry));
    return status;
  }
  return charge(file->payer, new_blocks * BLOCK);
}

int64_t copy_data(const Entry& file, uint8_t* buf, uint64_t offset,
                  uint64_t length, bool writing) {
  for (uint64_t done = 0; done < length;) {
    const uint64_t in_block = (offset + done) % BLOCK;
    const uint64_t count = BLOCK - in_block < length - done ? BLOCK - in_block
                                                            : length - done;
    const uint32_t index = static_cast<uint32_t>((offset + done) / BLOCK);
    const uint32_t block = file_block(file, index);
    if (block == 0) return init::FS_IO_ERROR;
    // A run of whole blocks that follow one another on the disk is read in
    // one request.
    if (!writing && in_block == 0 && length - done >= init::BLK_RUN_BYTES) {
      bool run = true;
      for (uint32_t k = 1; run && k < RUN_BLOCKS; ++k) {
        run = file_block(file, index + k) == block + k;
      }
      if (run && read_run_for_caller(block, buf + done) == init::FS_OK) {
        done += init::BLK_RUN_BYTES;
        continue;
      }
    }
    if (!writing || count < BLOCK) TRY(read_block(block, s_block_buf));
    if (writing) {
      copy_bytes(s_block_buf + in_block, buf + done, count);
      TRY(write_block(block, s_block_buf));
    } else {
      copy_bytes(buf + done, s_block_buf + in_block, count);
    }
    done += count;
  }
  return init::FS_OK;
}

uint32_t link_target(const Entry& link) {
  Entry target;
  if (s_entries.get(link.target.entry, &target) != init::FS_OK) return NO_ENTRY;
  return (target.flags & IN_USE) != 0 && (target.flags & LINK) == 0 &&
                 target.generation == link.target.generation
             ? link.target.entry
             : NO_ENTRY;
}

struct Lookup {
  int64_t status;
  uint32_t parent = NO_ENTRY;
  uint32_t entry = NO_ENTRY;
  uint32_t name_count = 0;
  Text last{};
  uint32_t parent_rights = ~0u;
  uint32_t rights = ~0u;
};

Lookup look_up(uint32_t start, uint32_t rights, const Path& path,
               bool follow_last_link) {
  Lookup found{init::FS_OK, NO_ENTRY, start, 0, Text{}, rights, rights};
  for (uint64_t at = 0; at < path.length;) {
    Text name;
    if (const int64_t st = next_name(path, &at, &name); st != init::FS_OK) {
      return Lookup{st};
    }
    const bool last = at == path.length;
    if (found.entry == NO_ENTRY) return Lookup{init::FS_NOT_FOUND};
    Entry dir;
    if (const int64_t st = s_entries.get(found.entry, &dir); st != init::FS_OK) {
      return Lookup{st};
    }
    if ((dir.flags & DIR) == 0) return Lookup{init::FS_NOT_DIR};
    if (!last && (found.rights & init::FS_READ) == 0) {
      return Lookup{init::FS_PERMISSION};
    }
    uint32_t child = NO_ENTRY;
    if (const int64_t st =
            find_child(s_entries, found.entry, name, NO_ENTRY, &child);
        st != init::FS_OK) {
      return Lookup{st};
    }
    found = Lookup{init::FS_OK, found.entry, child, found.name_count + 1,
                   name, found.rights, found.rights};
    if (child != NO_ENTRY && (!last || follow_last_link)) {
      Entry ce;
      if (const int64_t st = s_entries.get(child, &ce); st != init::FS_OK) {
        return Lookup{st};
      }
      if ((ce.flags & LINK) != 0) {
        found.rights &= ce.target.rights;
        found.entry = link_target(ce);
        if (found.entry == NO_ENTRY) return Lookup{init::FS_NOT_FOUND};
      }
    }
  }
  return found;
}

struct QuotaLookup {
  int64_t status;
  QuotaId quota = NO_QUOTA;
};

QuotaLookup look_up_quota(QuotaId start, uint32_t rights, const Path& path) {
  QuotaLookup found{init::FS_OK, start};
  for (uint64_t at = 0; at < path.length;) {
    Text name;
    if (const int64_t st = next_name(path, &at, &name); st != init::FS_OK) {
      return QuotaLookup{st};
    }
    if (found.quota == NO_QUOTA) return QuotaLookup{init::FS_NOT_FOUND};
    if ((rights & init::FS_READ) == 0) return QuotaLookup{init::FS_PERMISSION};
    if (const int64_t st =
            find_child(s_quotas, found.quota, name, NO_QUOTA, &found.quota);
        st != init::FS_OK) {
      return QuotaLookup{st};
    }
  }
  return found;
}

// --- Handles ----------------------------------------------------------------

QuotaId quota_of(const Handle* h) { return QuotaId{h->index}; }

uint32_t kind_of(const Entry& e) {
  return (e.flags & DIR) != 0 ? KIND_DIR : KIND_FILE;
}

bool handle_live(const Handle& h) {
  if (h.kind == KIND_QUOTA) {
    Quota q;
    return s_quotas.get(h.index, &q) == init::FS_OK && quota_is_live(q) &&
           q.generation == h.generation;
  }
  Entry e;
  return s_entries.get(h.index, &e) == init::FS_OK && (e.flags & IN_USE) != 0 &&
         e.generation == h.generation;
}

Handle* open_record(Capability cap, uint32_t* kind) {
  Capability seal = nullptr;
  if (is_global_sealed(OType::FsFile, cap)) {
    *kind = KIND_FILE;
    seal = s_seal_file;
  } else if (is_global_sealed(OType::FsDir, cap)) {
    *kind = KIND_DIR;
    seal = s_seal_dir;
  } else if (is_global_sealed(OType::FsQuota, cap)) {
    *kind = KIND_QUOTA;
    seal = s_seal_quota;
  } else {
    return nullptr;
  }
  auto* rec = static_cast<Handle*>(sealing::unseal_with(seal, cap));
  return rec != nullptr && rec->is_open != 0 ? rec : nullptr;
}

int64_t check_handle(Capability cap, uint32_t kinds, uint32_t needed,
                     Handle** out) {
  uint32_t kind = 0;
  Handle* rec = open_record(cap, &kind);
  if (rec == nullptr || rec->kind != kind || !handle_live(*rec)) {
    return init::FS_INVALID;
  }
  if ((kinds & kind) == 0) {
    return kinds == KIND_FILE  ? init::FS_IS_DIR
           : kind == KIND_FILE ? init::FS_NOT_DIR
                               : init::FS_BAD_REQUEST;
  }
  *out = rec;
  return (rec->rights & needed) == needed ? init::FS_OK : init::FS_PERMISSION;
}

Capability make_handle(Handle* parent, uint32_t kind, uint32_t index,
                       uint32_t rights, Capability memory_quota,
                       bool temporary = false) {
  if (!is_global_sealed(OType::QuotaVm, memory_quota, perms::Load)) {
    return init::status_cap(init::FS_BAD_REQUEST);
  }
  uint32_t generation = 0;
  if (kind == KIND_QUOTA) {
    Quota q;
    if (const int64_t st = s_quotas.get(index, &q); st != init::FS_OK) {
      return init::status_cap(st);
    }
    if (!quota_is_live(q)) return init::status_cap(init::FS_INVALID);
    generation = q.generation;
  } else {
    Entry e;
    if (const int64_t st = s_entries.get(index, &e); st != init::FS_OK) {
      return init::status_cap(st);
    }
    generation = e.generation;
  }
  using FnAlloc = decltype(&sys_vm_allocate);
  Capability self =
      syscall::call<FnAlloc>(s_gate_invoke, s_gate_alloc, s_self_comp,
                             memory_quota, vm::PAGE_SIZE, 0);
  if (!capability_is_valid(self)) return init::status_cap(init::FS_NO_MEMORY);
  auto* h = static_cast<Handle*>(self);
  *h = Handle{self, memory_quota, parent, nullptr,
              parent != nullptr ? parent->first_child : nullptr,
              index, generation, rights, 1,
              temporary ? 1u : 0u, kind};
  if (parent != nullptr) parent->first_child = h;
  const Capability seal = kind == KIND_QUOTA ? s_seal_quota
                          : kind == KIND_DIR ? s_seal_dir
                                             : s_seal_file;
  return sealing::seal_with(seal, capability_set_bounds(self, sizeof(Handle)));
}

void detach(Handle* h) {
  if (h->parent == nullptr) return;
  Handle** next = &h->parent->first_child;
  while (*next != h) next = &(*next)->next_sibling;
  *next = h->next_sibling;
}

int64_t close_with_children(Handle* top) {
  using FnDealloc = decltype(&sys_vm_deallocate);
  int64_t status = init::FS_OK;
  for (Handle* h = top;;) {
    if (h->first_child != nullptr) {
      h = h->first_child;
      continue;
    }
    Handle* const parent = h->parent;
    const bool is_top = h == top;
    const uint32_t index = h->index;
    const bool is_quota = h->kind == KIND_QUOTA;
    const bool temporary =
        h->temporary != 0 && handle_live(*h) &&
        (is_quota ? is_temporary_quota(QuotaId{index})
                  : is_temporary_entry(index));
    detach(h);
    const Capability self = h->self;
    const Capability memory_quota = h->memory_quota;
    zero_bytes(self, sizeof(Handle));
    syscall::call<FnDealloc>(s_gate_invoke, s_gate_dealloc, s_self_comp,
                             memory_quota, self);
    if (temporary) {
      const int64_t removed = is_quota ? end_quota(QuotaId{index})
                                       : remove_tree(index);
      if (status == init::FS_OK) status = removed;
    }
    if (is_top) return status;
    h = parent;
  }
}

Capability handle_or_status(int64_t status, const Capability* handle) {
  return status == init::FS_OK ? *handle : init::status_cap(status);
}

// --- Mount ------------------------------------------------------------------

void* alloc_vm(uint64_t bytes) {
  using FnAlloc = decltype(&sys_vm_allocate);
  const size_t size = (bytes + vm::PAGE_SIZE - 1) & ~(vm::PAGE_SIZE - 1);
  Capability mem = syscall::call<FnAlloc>(s_gate_invoke, s_gate_alloc,
                                          s_self_comp, s_vm_quota, size, 0);
  return capability_is_valid(mem) ? mem : nullptr;
}

bool name_is_valid(const Name& name) {
  if (name.length == 0 || (name.length <= NAME_HEAD) != (name.tree == 0)) {
    return false;
  }
  uint32_t hash = HASH_SEED;
  bool ok = true;
  auto check = [&](const char* chunk, uint64_t start, uint64_t n) {
    for (uint64_t i = 0; i < n; ++i) {
      ok = ok && name_char(chunk[i]) &&
           (start + i >= NAME_HEAD || chunk[i] == name.head[start + i]);
      hash = hash_step(hash, chunk[i]);
    }
    return init::FS_OK;
  };
  if (name.length <= NAME_HEAD) {
    check(name.head, 0, name.length);
  } else if (!tree_claim(name.tree, name_blocks(name.length)) ||
             each_name_block(name, s_name_buf, check) != init::FS_OK) {
    return false;
  }
  return ok && hash == name.hash && !is_dot_or_dotdot(name.head, name.length);
}

bool quota_parent_chain_ok(QuotaId parent, bool closed) {
  uint32_t steps = 0;
  for (; parent != ROOT_QUOTA;) {
    Quota above;
    if (s_quotas.get(id_of(parent), &above) != init::FS_OK ||
        (above.flags & IN_USE) == 0 || ++steps > s_quotas.count()) {
      return false;
    }
    if (!closed && (above.flags & QUOTA_CLOSED) != 0) return false;
    parent = above.parent;
  }
  return true;
}

bool quota_is_valid(QuotaId id, const Quota& q) {
  if ((q.flags & ~(IN_USE | QUOTA_CLOSED)) != 0 || (q.flags & IN_USE) == 0) {
    return false;
  }
  const bool closed = (q.flags & QUOTA_CLOSED) != 0;
  if (closed) {
    if (q.name.length != 0 || q.name.tree != 0) return false;
  } else if (!name_is_valid(q.name)) {
    return false;
  }
  if (!quota_parent_chain_ok(q.parent, closed)) return false;
  if (!closed) {
    for (uint32_t i = 1; i < id_of(id); ++i) {
      Quota other;
      if (s_quotas.get(i, &other) != init::FS_OK ||
          (quota_is_live(other) && other.parent == q.parent &&
           compare_names(other.name, q.name) != DIFFERENT)) {
        return false;
      }
    }
  }
  return true;
}

bool entry_is_valid(uint32_t index, const Entry& e) {
  const uint32_t kind = e.flags & (DIR | LINK);
  if ((e.flags & ~(IN_USE | DIR | FROZEN | LINK)) != 0 ||
      (kind & (kind - 1)) != 0 || !name_is_valid(e.name)) {
    return false;
  }
  uint32_t steps = 0;
  for (uint32_t parent = e.parent; parent != ROOT_DIR;) {
    Entry above;
    if (s_entries.get(parent, &above) != init::FS_OK ||
        (above.flags & (IN_USE | DIR)) != (IN_USE | DIR) ||
        ++steps > s_entries.count()) {
      return false;
    }
    parent = above.parent;
  }
  for (uint32_t i = 1; i < index; ++i) {
    Entry other;
    if (s_entries.get(i, &other) != init::FS_OK ||
        ((other.flags & IN_USE) != 0 && other.parent == e.parent &&
         compare_names(other.name, e.name) != DIFFERENT)) {
      return false;
    }
  }
  if (!quota_in_use(e.payer)) return false;
  if (kind == DIR) return e.block_count == 0 && e.tree == 0 && e.size == 0;
  if (kind == LINK) {
    return e.block_count == 0 && e.tree == 0 && e.size == 0 &&
           (e.flags & FROZEN) == 0 && (e.target.rights & ~init::FS_ALL) == 0 &&
           link_target(e) != NO_ENTRY;
  }
  if (e.size > uint64_t{e.block_count} * BLOCK ||
      (e.block_count > DIRECT_BLOCKS) != (e.tree != 0)) {
    return false;
  }
  const uint32_t direct =
      e.block_count < DIRECT_BLOCKS ? e.block_count : DIRECT_BLOCKS;
  for (uint32_t n = 0; n < direct; ++n) {
    if (!claim_block(e.blocks[n])) return false;
  }
  return e.block_count <= DIRECT_BLOCKS ||
         tree_claim(e.tree, e.block_count - DIRECT_BLOCKS);
}

int64_t mount(uint64_t sectors, uint32_t* formatted) {
  const uint64_t blocks = sectors / SECTORS_PER_BLOCK;
  if (blocks < 4) return init::FS_NOT_MOUNTED;
  TRY(read_block(0, s_block_buf));
  DiskHeader header = *reinterpret_cast<const DiskHeader*>(s_block_buf);
  const bool valid_header =
      header.magic == MAGIC && header.version == VERSION &&
      header.total_blocks >= 4 && header.total_blocks <= blocks &&
      header.entry_blocks >= 1 && header.quota_blocks >= 1 &&
      header.entry_blocks <= MAX_COUNT / RecordTable<Entry>::PER_BLOCK &&
      header.quota_blocks <= MAX_COUNT / RecordTable<Quota>::PER_BLOCK &&
      header.entry_tree >= DATA_START && header.entry_tree < header.total_blocks &&
      header.quota_tree >= DATA_START && header.quota_tree < header.total_blocks;
  if (!valid_header) {
    header = DiskHeader{MAGIC, VERSION, blocks, 1, 1, 2, 1};
    zero_bytes(s_block_buf, BLOCK);
    TRY(write_block(1, s_block_buf));
    TRY(write_block(2, s_block_buf));
    *reinterpret_cast<DiskHeader*>(s_block_buf) = header;
    TRY(write_block(0, s_block_buf));
    *formatted = 1;
  }
  if (header.total_blocks > MAX_COUNT || header.entry_tree > MAX_COUNT ||
      header.entry_blocks > MAX_COUNT || header.quota_tree > MAX_COUNT ||
      header.quota_blocks > MAX_COUNT) {
    return init::FS_IO_ERROR;
  }
  s_total_blocks = header.total_blocks;
  s_block_map = static_cast<uint8_t*>(alloc_vm((s_total_blocks + 7) / 8));
  if (s_block_map == nullptr) return init::FS_NO_MEMORY;
  s_entries.reset(static_cast<uint32_t>(header.entry_tree),
                  static_cast<uint32_t>(header.entry_blocks));
  s_quotas.reset(static_cast<uint32_t>(header.quota_tree),
                 static_cast<uint32_t>(header.quota_blocks));

  // Verify entry and quota block trees are valid and non-overlapping BEFORE
  // mutating ROOT_DIR / ROOT_QUOTA or handing over temporary quotas.
  zero_bytes(s_block_map, (s_total_blocks + 7) / 8);
  set_block_used(0, true);
  s_free_blocks = s_total_blocks - DATA_START;
  if (!tree_claim(s_entries.tree, s_entries.blocks) ||
      !tree_claim(s_quotas.tree, s_quotas.blocks)) {
    return init::FS_IO_ERROR;
  }

  // Ensure `/` and root quota are initialized.
  Entry root_dir{};
  TRY(s_entries.get(ROOT_DIR, &root_dir));
  const uint32_t dir_gen = root_dir.generation;
  zero_bytes(&root_dir, sizeof(Entry));
  root_dir.flags = IN_USE | DIR;
  root_dir.parent = NO_ENTRY;
  root_dir.payer = ROOT_QUOTA;
  root_dir.generation = dir_gen;
  TRY(s_entries.set(ROOT_DIR, root_dir));

  Quota root_quota{};
  TRY(s_quotas.get(id_of(ROOT_QUOTA), &root_quota));
  const uint32_t quota_gen = root_quota.generation;
  zero_bytes(&root_quota, sizeof(Quota));
  root_quota.flags = IN_USE;
  root_quota.parent = NO_QUOTA;
  root_quota.generation = quota_gen;
  TRY(s_quotas.set(id_of(ROOT_QUOTA), root_quota));
  TRY(flush_tables());

  // End any valid temporary quotas left by a crash (handing their entries up).
  for (uint32_t i = 1; i < s_quotas.count(); ++i) {
    Quota q;
    TRY(s_quotas.get(i, &q));
    if (quota_is_live(q) && q.name.length == 0) {
      if (quota_parent_chain_ok(q.parent, false)) {
        TRY(hand_over(QuotaId{i}));
      }
      TRY(clear_quota(QuotaId{i}));
    }
  }

  // Rebuild free-block map and drop damaged or temporary entries/quotas.
  uint32_t dropped = 0;
  for (bool again = true; again;) {
    again = false;
    zero_bytes(s_block_map, (s_total_blocks + 7) / 8);
    set_block_used(0, true);
    s_free_blocks = s_total_blocks - DATA_START;
    if (!tree_claim(s_entries.tree, s_entries.blocks) ||
        !tree_claim(s_quotas.tree, s_quotas.blocks)) {
      return init::FS_IO_ERROR;
    }
    for (uint32_t i = 1; i < s_quotas.count(); ++i) {
      Quota q;
      TRY(s_quotas.get(i, &q));
      if ((q.flags & IN_USE) != 0 && !quota_is_valid(QuotaId{i}, q)) {
        TRY(clear_quota(QuotaId{i}));
        dropped += 1;
        again = true;
      }
    }
    for (uint32_t i = 1; i < s_entries.count(); ++i) {
      Entry e;
      TRY(s_entries.get(i, &e));
      if ((e.flags & IN_USE) != 0 && !entry_is_valid(i, e)) {
        TRY(clear_entry(i));
        dropped += 1;
        again = true;
      }
    }
  }
  if (dropped != 0) {
    out_dec("[fs]       dropped ", dropped,
            " temporary or damaged entries and quotas\n");
  }

  // Deduct the entry and quota tables (and their index blocks) from the root
  // quota's limit so quotas never promise more space than the disk holds.
  const uint64_t table_blocks =
      s_entries.blocks + list_count(s_entries.blocks) +
      s_quotas.blocks + list_count(s_quotas.blocks);
  root_quota.limit = (s_total_blocks - DATA_START - table_blocks) * BLOCK;
  TRY(s_quotas.set(id_of(ROOT_QUOTA), root_quota));

  // Reconcile persisted `used`, reclaim empty closed quotas, and check limits.
  for (bool changed = true; changed;) {
    changed = false;
    for (uint32_t i = 0; i < s_quotas.count(); ++i) {
      Quota q;
      TRY(s_quotas.get(i, &q));
      if ((q.flags & IN_USE) == 0) continue;
      uint64_t actual = 0;
      TRY(count_used(QuotaId{i}, &actual));
      if (quota_is_closed(q)) {
        if (actual == 0) {
          TRY(clear_quota(QuotaId{i}));
          changed = true;
        } else if (q.limit != actual || q.used != actual) {
          q.limit = actual;
          q.used = actual;
          TRY(s_quotas.set(i, q));
          changed = true;
        }
      } else if (q.used != actual) {
        q.used = actual;
        TRY(s_quotas.set(i, q));
        changed = true;
      }
    }
  }
  uint32_t over_limit = 0;
  for (uint32_t i = 0; i < s_quotas.count(); ++i) {
    Quota q;
    TRY(s_quotas.get(i, &q));
    if (quota_is_live(q) && q.used > q.limit) over_limit += 1;
  }
  if (over_limit != 0) {
    out_dec("[fs]       WARNING: ", over_limit, " quota(s) exceed their limit\n");
  }
  s_next_block = DATA_START;
  return flush_tables();
}

// --- Handle-returning operations --------------------------------------------

int64_t open_handle(Capability from_cap, Capability path_cap, uint32_t rights,
                    Capability memory_quota, Capability* out) {
  CallGuard guard;
  TRY(guard.status());
  Path path;
  TRY(read_path(path_cap, &path));
  Handle* from = nullptr;
  TRY(check_handle(from_cap, KIND_ANY, path.length != 0 ? init::FS_READ : 0,
                   &from));
  if (from->kind == KIND_QUOTA) {
    const QuotaLookup found = look_up_quota(quota_of(from), from->rights, path);
    TRY(found.status);
    if (found.quota == NO_QUOTA) return init::FS_NOT_FOUND;
    *out = make_handle(from, KIND_QUOTA, id_of(found.quota),
                       rights & from->rights, memory_quota);
    return init::FS_OK;
  }
  const Lookup found = look_up(from->index, from->rights, path, true);
  TRY(found.status);
  if (found.entry == NO_ENTRY) return init::FS_NOT_FOUND;
  if (found.name_count != 0 && (found.parent_rights & init::FS_READ) == 0) {
    return init::FS_PERMISSION;
  }
  Entry target;
  TRY(s_entries.get(found.entry, &target));
  *out = make_handle(from, kind_of(target), found.entry,
                     rights & from->rights & found.rights, memory_quota);
  return init::FS_OK;
}

int64_t create_handle(Capability dir_cap, Capability path_cap,
                      Capability payer_cap, uint32_t flags,
                      Capability memory_quota, Capability* out) {
  CallGuard guard;
  TRY(guard.status());
  Path path;
  TRY(read_path(path_cap, &path));
  if ((flags & ~init::FS_CREATE_DIR) != 0) return init::FS_BAD_REQUEST;
  Handle* payer = nullptr;
  TRY(check_handle(payer_cap, KIND_QUOTA, init::FS_ADD, &payer));
  Handle* opened_through = payer;
  Lookup found{init::FS_OK};
  if (dir_cap != nullptr) {
    TRY(check_handle(dir_cap, KIND_DIR, init::FS_ADD, &opened_through));
    found = look_up(opened_through->index, opened_through->rights, path, false);
    TRY(found.status);
    if (found.name_count == 0) return init::FS_BAD_REQUEST;
    if (found.entry != NO_ENTRY) return init::FS_EXISTS;
    Entry parent_dir;
    TRY(s_entries.get(found.parent, &parent_dir));
    if ((parent_dir.flags & DIR) == 0) return init::FS_NOT_DIR;
    if ((found.parent_rights & init::FS_ADD) == 0) return init::FS_PERMISSION;
  }
  const uint64_t name_blks = name_cost(static_cast<uint32_t>(found.last.length));
  const uint64_t cost = init::FS_ENTRY_COST + BLOCK * name_blks;
  TRY(check_room(quota_of(payer), cost));
  if (name_blks > s_free_blocks) return init::FS_DISK_FULL;

  uint32_t created = NO_ENTRY;
  TRY(new_entry((flags & init::FS_CREATE_DIR) != 0 ? DIR : 0, NO_ENTRY,
                quota_of(payer), &created));
  if (name_blks > s_free_blocks) {
    free_entry(created);
    return init::FS_DISK_FULL;
  }
  TRY(charge(quota_of(payer), cost));
  if (dir_cap != nullptr) {
    if (const int64_t st =
            place_record(s_entries, created, found.parent, found.last, NO_ENTRY);
        st != init::FS_OK) {
      free_entry(created);
      refund(quota_of(payer), cost);
      return st;
    }
  }
  const uint32_t kind = (flags & init::FS_CREATE_DIR) != 0 ? KIND_DIR : KIND_FILE;
  // Temporary files (`dir_cap == nullptr`) do not inherit FS_LINK from their
  // payer quota, preventing escalation via `fs.move` into a directory without
  // FS_LINK.
  const uint32_t linkable =
      dir_cap == nullptr
          ? 0u
          : (opened_through->rights & found.parent_rights & init::FS_LINK);
  *out = make_handle(opened_through, kind, created, init::FS_ALL | linkable,
                     memory_quota, dir_cap == nullptr);
  if (!capability_is_valid(*out)) {
    free_entry(created);
    refund(quota_of(payer), cost);
  }
  return init::FS_OK;
}

int64_t make_quota(Capability parent_cap, Capability name_cap, uint64_t limit,
                   Capability memory_quota, Capability* out) {
  CallGuard guard;
  TRY(guard.status());
  const bool temporary = name_cap == nullptr;
  Handle* parent = nullptr;
  TRY(check_handle(parent_cap, KIND_QUOTA, init::FS_CHANGE | init::FS_ADD,
                   &parent));
  const QuotaId from = quota_of(parent);
  Text name;
  if (!temporary) {
    if (is_temporary_quota(from)) return init::FS_BAD_REQUEST;
    Path path;
    TRY(read_path(name_cap, &path));
    uint64_t at = 0;
    TRY(next_name(path, &at, &name));
    if (at != path.length) return init::FS_BAD_REQUEST;
    QuotaId there = NO_QUOTA;
    TRY(find_child(s_quotas, from, name, NO_QUOTA, &there));
    if (there != NO_QUOTA) return init::FS_EXISTS;
  }
  Quota pq;
  TRY(s_quotas.get(id_of(from), &pq));
  if (limit > pq.limit) return init::FS_QUOTA;  // prevents `cost` overflow
  const uint64_t name_blks = name_cost(static_cast<uint32_t>(name.length));
  const uint64_t cost = limit + init::FS_QUOTA_COST + BLOCK * name_blks;
  TRY(check_room(from, cost));
  if (name_blks > s_free_blocks) return init::FS_DISK_FULL;

  QuotaId quota = NO_QUOTA;
  TRY(new_quota(temporary ? from : NO_QUOTA, limit, &quota));
  if (name_blks > s_free_blocks) {
    free_quota(quota);
    return init::FS_DISK_FULL;
  }
  TRY(charge(from, cost));
  if (!temporary) {
    if (const int64_t st =
            place_record(s_quotas, quota, from, name, NO_QUOTA);
        st != init::FS_OK) {
      free_quota(quota);
      refund(from, cost);
      return st;
    }
  }
  *out = make_handle(parent, KIND_QUOTA, id_of(quota), parent->rights,
                     memory_quota, temporary);
  if (!capability_is_valid(*out)) {
    free_quota(quota);
    refund(from, cost);
  }
  return init::FS_OK;
}

}  // namespace

// Release s_lock before unwinding on a fault (usually a bad caller buffer).
SIGNETOS_FAULT_HANDLER compartment_error_handler(
    ::signetos::fault::ErrorState* state) {
  const Capability* table = rw_table();
  const bool held = (__atomic_load_n(&s_lock, __ATOMIC_SEQ_CST) &
                     ~init::LOCK_WAITERS) == self_tid();
  if (held) unlock(table[SLOT_SYS_COMP_INVOKE], s_lock_wake, &s_lock);
  const uint64_t action = report_fault_and_unwind(
      "fs", *state, table[SLOT_SYS_COMP_INVOKE], table[SLOT_UART_SENTRY]);
  if (held) {
    print(table[SLOT_SYS_COMP_INVOKE], table[SLOT_UART_SENTRY],
          "[fs]       released the fs lock the faulting call held\n");
  }
  return action;
}

// --- Service entry points (user/abi.hpp) ------------------------------------

extern "C" int64_t fs_close_entry(Capability handle_cap) {
  CallGuard guard;
  TRY(guard.status());
  uint32_t kind = 0;
  Handle* h = open_record(handle_cap, &kind);
  return h == nullptr ? init::FS_INVALID : close_with_children(h);
}

extern "C" Capability fs_open_entry(Capability from, Capability path,
                                    uint32_t rights, Capability memory_quota) {
  Capability handle = nullptr;
  return handle_or_status(open_handle(from, path, rights, memory_quota, &handle),
                          &handle);
}

extern "C" Capability fs_create_entry(Capability dir, Capability path,
                                      Capability payer, uint32_t flags,
                                      Capability memory_quota) {
  Capability handle = nullptr;
  return handle_or_status(
      create_handle(dir, path, payer, flags, memory_quota, &handle), &handle);
}

extern "C" Capability fs_quota_entry(Capability parent, Capability name,
                                     uint64_t limit, Capability memory_quota) {
  Capability handle = nullptr;
  return handle_or_status(
      make_quota(parent, name, limit, memory_quota, &handle), &handle);
}

extern "C" int64_t fs_read_entry(Capability file_cap, Capability buf,
                                 uint64_t offset, uint64_t length) {
  CallGuard guard;
  TRY(guard.status());
  Handle* h = nullptr;
  TRY(check_handle(file_cap, KIND_FILE, init::FS_READ, &h));
  Entry file;
  TRY(s_entries.get(h->index, &file));
  if (offset >= file.size) return 0;
  if (length > file.size - offset) length = file.size - offset;
  if (!buffer_ok(buf, perms::Store, length)) return init::FS_BAD_REQUEST;
  TRY(copy_data(file, static_cast<uint8_t*>(buf), offset, length, false));
  return static_cast<int64_t>(length);
}

extern "C" int64_t fs_write_entry(Capability file_cap, Capability buf,
                                  uint64_t offset, uint64_t length,
                                  Capability payer_cap) {
  CallGuard guard;
  TRY(guard.status());
  Handle* h = nullptr;
  TRY(check_handle(file_cap, KIND_FILE, 0, &h));
  Entry file;
  TRY(s_entries.get(h->index, &file));
  if ((file.flags & FROZEN) != 0) return init::FS_FROZEN;
  if (offset == init::FS_APPEND) offset = file.size;
  if (length > ~uint64_t{0} - offset) return init::FS_TOO_LARGE;
  const uint64_t end = offset + length;
  const uint64_t blocks = end / BLOCK + (end % BLOCK != 0 ? 1 : 0);
  if (blocks > MAX_COUNT) return init::FS_TOO_LARGE;
  const bool overwrites = offset < file.size;
  const bool extends = end > file.size;
  const uint32_t needed =
      (overwrites ? init::FS_CHANGE : 0) | (extends ? init::FS_ADD : 0);
  if ((h->rights & needed) != needed) return init::FS_PERMISSION;
  QuotaId new_payer = file.payer;
  bool transfer = false;
  const uint64_t new_blocks =
      blocks > file.block_count
          ? file_cost(static_cast<uint32_t>(blocks)) - file_cost(file.block_count)
          : 0;
  if (extends) {
    Handle* payer = nullptr;
    TRY(check_handle(payer_cap, KIND_QUOTA, init::FS_ADD, &payer));
    TRY(prepare_growth(file, quota_of(payer), new_blocks * BLOCK, &new_payer,
                       &transfer));
  }
  if (!buffer_ok(buf, perms::Load, length)) return init::FS_BAD_REQUEST;
  if (new_blocks > s_free_blocks) return init::FS_DISK_FULL;
  if (transfer) TRY(take_over_entry(h->index, &file, new_payer));
  TRY(grow_file(h->index, &file, static_cast<uint32_t>(blocks), new_blocks));
  TRY(copy_data(file, static_cast<uint8_t*>(buf), offset, length, true));
  if (extends) {
    file.size = end;
    TRY(s_entries.put(h->index, file));
  }
  return static_cast<int64_t>(length);
}

extern "C" int64_t fs_list_entry(Capability from_cap, Capability path_cap,
                                 Capability buf_cap, uint64_t bytes,
                                 uint64_t start) {
  CallGuard guard;
  TRY(guard.status());
  Path path;
  TRY(read_path(path_cap, &path));
  Handle* from = nullptr;
  TRY(check_handle(from_cap, KIND_DIR | KIND_QUOTA, init::FS_READ, &from));

  uint32_t dir = NO_ENTRY;
  QuotaId quota = NO_QUOTA;
  if (from->kind == KIND_QUOTA) {
    const QuotaLookup found = look_up_quota(quota_of(from), from->rights, path);
    TRY(found.status);
    if (found.quota == NO_QUOTA) return init::FS_NOT_FOUND;
    quota = found.quota;
  } else {
    const Lookup found = look_up(from->index, from->rights, path, true);
    TRY(found.status);
    if (found.entry == NO_ENTRY) return init::FS_NOT_FOUND;
    Entry target;
    TRY(s_entries.get(found.entry, &target));
    if ((target.flags & DIR) == 0) return init::FS_NOT_DIR;
    if ((found.rights & init::FS_READ) == 0) return init::FS_PERMISSION;
    dir = found.entry;
  }
  if (bytes != 0 && !buffer_ok(buf_cap, perms::Store, bytes)) {
    return init::FS_BAD_REQUEST;
  }

  auto* out = static_cast<char*>(buf_cap);
  uint64_t used = 0;
  uint64_t pos = 0;
  int64_t written = 0;
  auto emit = [&](const init::FsDirEntry& item, const Name& name,
                  int64_t* result) {
    if (pos++ < start) return false;
    const uint64_t need = init::fs_dir_entry_bytes(name.length);
    if (need > bytes - used) {
      if (written == 0 && bytes >= sizeof(item)) {
        copy_bytes(out, &item, sizeof(item));
      }
      *result = written == 0 ? init::FS_TOO_LARGE : written;
      return true;
    }
    char* const rec = out + used;
    copy_bytes(rec, &item, sizeof(item));
    if (const int64_t st = copy_name(name, rec + sizeof(item));
        st != init::FS_OK) {
      *result = st;
      return true;
    }
    const uint64_t name_end = sizeof(item) + name.length + 1;
    zero_bytes(rec + name_end, need - name_end);
    used += need;
    written += 1;
    return false;
  };

  int64_t result = 0;
  if (quota != NO_QUOTA) {
    for (uint32_t i = 1; i < s_quotas.count(); ++i) {
      Quota q;
      TRY(s_quotas.get(i, &q));
      if ((q.flags & IN_USE) == 0 || q.parent != quota || q.name.length == 0) {
        continue;
      }
      if (emit(init::FsDirEntry{q.limit, init::FS_ENTRY_QUOTA, q.name.length},
               q.name, &result)) {
        return result;
      }
    }
    return written;
  }
  for (uint32_t i = 1; i < s_entries.count(); ++i) {
    Entry e;
    TRY(s_entries.get(i, &e));
    if ((e.flags & IN_USE) == 0 || e.parent != dir) continue;
    if (emit(init::FsDirEntry{e.size, e.flags & (DIR | FROZEN | LINK),
                              e.name.length},
             e.name, &result)) {
      return result;
    }
  }
  return written;
}

extern "C" int64_t fs_remove_entry(Capability from_cap, Capability path_cap) {
  CallGuard guard;
  TRY(guard.status());
  Path path;
  TRY(read_path(path_cap, &path));
  Handle* from = nullptr;
  TRY(check_handle(from_cap, KIND_ANY, init::FS_CHANGE, &from));
  if (from->kind == KIND_QUOTA) {
    const QuotaLookup found = look_up_quota(quota_of(from), from->rights, path);
    TRY(found.status);
    if (found.quota == NO_QUOTA) return init::FS_NOT_FOUND;
    if (found.quota == ROOT_QUOTA) return init::FS_PERMISSION;
    return close_quota_subtree(found.quota);
  }
  const Lookup found = look_up(from->index, from->rights, path, false);
  TRY(found.status);
  if (found.entry == NO_ENTRY) return init::FS_NOT_FOUND;
  if ((found.parent_rights & init::FS_CHANGE) == 0) return init::FS_PERMISSION;
  if (found.entry == ROOT_DIR) return init::FS_PERMISSION;
  return remove_tree(found.entry);
}

extern "C" int64_t fs_move_entry(Capability from_cap, Capability from_path_cap,
                                 Capability dir_cap, Capability path_cap,
                                 Capability payer_cap) {
  CallGuard guard;
  TRY(guard.status());
  Path from_path, path;
  TRY(read_path(from_path_cap, &from_path));
  TRY(read_path(path_cap, &path));
  Handle* from = nullptr;
  TRY(check_handle(from_cap, KIND_FILE | KIND_DIR, init::FS_ALL, &from));
  const Lookup source = look_up(from->index, from->rights, from_path, false);
  TRY(source.status);
  if (source.entry == NO_ENTRY) return init::FS_NOT_FOUND;
  const uint32_t moved = source.entry;
  Entry moved_entry;
  TRY(s_entries.get(moved, &moved_entry));
  if (source.name_count == 0 ? moved_entry.parent != NO_ENTRY || moved == ROOT_DIR
                             : (moved_entry.flags & LINK) != 0) {
    return init::FS_BAD_REQUEST;
  }
  if ((source.parent_rights & init::FS_ALL) != init::FS_ALL) {
    return init::FS_PERMISSION;
  }
  Handle* dir = nullptr;
  TRY(check_handle(dir_cap, KIND_DIR, init::FS_ADD, &dir));
  const Lookup found = look_up(dir->index, dir->rights, path, false);
  TRY(found.status);
  if (found.name_count == 0) return init::FS_BAD_REQUEST;
  Entry dest_dir;
  TRY(s_entries.get(found.parent, &dest_dir));
  if ((dest_dir.flags & DIR) == 0) return init::FS_NOT_DIR;
  if ((found.parent_rights & init::FS_ADD) == 0) return init::FS_PERMISSION;

  // Refuse moving a directory into itself.
  for (uint32_t anc = found.parent; anc != NO_ENTRY;) {
    if (anc == moved) return init::FS_BAD_REQUEST;
    Entry a;
    TRY(s_entries.get(anc, &a));
    anc = a.parent;
  }

  const uint64_t name_blks = name_cost(static_cast<uint32_t>(found.last.length));
  const uint64_t old_name_cost = BLOCK * name_cost(moved_entry.name.length);
  const uint64_t new_name_cost = BLOCK * name_blks;
  const uint64_t extra_name_cost =
      new_name_cost > old_name_cost ? new_name_cost - old_name_cost : 0;
  QuotaId target_payer = moved_entry.payer;
  bool transfer = false;
  if (name_blks != 0) {
    Handle* paying = nullptr;
    TRY(check_handle(payer_cap, KIND_QUOTA, init::FS_ADD, &paying));
    TRY(prepare_growth(moved_entry, quota_of(paying), extra_name_cost,
                       &target_payer, &transfer));
    if (name_blks > s_free_blocks) return init::FS_DISK_FULL;
  }

  Name fresh;
  int64_t status = store_name(&fresh, found.last);
  uint32_t there = NO_ENTRY;
  if (status == init::FS_OK) {
    status = find_namesake(s_entries, found.parent, fresh, NO_ENTRY, NO_ENTRY,
                           &there);
  }
  Entry replaced{};
  if (status == init::FS_OK && there != NO_ENTRY && there != moved) {
    status = s_entries.get(there, &replaced);
    if (status == init::FS_OK) {
      if ((replaced.flags & DIR) != 0 || (moved_entry.flags & DIR) != 0) {
        status = init::FS_EXISTS;
      } else if ((dir->rights & found.parent_rights & init::FS_CHANGE) == 0) {
        status = init::FS_PERMISSION;
      }
    }
  }
  if (status != init::FS_OK || there == moved) {
    free_name(fresh);
    return status;
  }

  if (there != NO_ENTRY) {
    TRY(free_entry(there));
    TRY(refund(replaced.payer, cost_of(replaced)));
  }
  if (transfer) TRY(take_over_entry(moved, &moved_entry, target_payer));
  free_name(moved_entry.name);
  moved_entry.parent = found.parent;
  copy_bytes(&moved_entry.name, &fresh, sizeof(Name));
  TRY(s_entries.put(moved, moved_entry));
  if (new_name_cost > old_name_cost) {
    TRY(charge(moved_entry.payer, new_name_cost - old_name_cost));
  } else if (old_name_cost > new_name_cost) {
    TRY(refund(moved_entry.payer, old_name_cost - new_name_cost));
  }
  return init::FS_OK;
}

extern "C" int64_t fs_freeze_entry(Capability file_cap) {
  CallGuard guard;
  TRY(guard.status());
  Handle* h = nullptr;
  TRY(check_handle(file_cap, KIND_FILE, init::FS_CHANGE, &h));
  Entry file;
  TRY(s_entries.get(h->index, &file));
  file.flags |= FROZEN;
  return s_entries.put(h->index, file);
}

extern "C" int64_t fs_stat_entry(Capability handle_cap, Capability stat_cap) {
  CallGuard guard;
  TRY(guard.status());
  Handle* h = nullptr;
  TRY(check_handle(handle_cap, KIND_ANY, 0, &h));
  auto* stat = open_struct<init::FsStat>(stat_cap, perms::Store);
  if (stat == nullptr) {
    return init::FS_BAD_REQUEST;
  }
  if (h->kind == KIND_QUOTA) {
    Quota q;
    TRY(s_quotas.get(h->index, &q));
    stat->size = q.limit;
    stat->used = q.used;
    stat->flags = init::FS_ENTRY_QUOTA;
  } else {
    Entry e;
    TRY(s_entries.get(h->index, &e));
    stat->size = e.size;
    stat->used = cost_of(e);
    stat->flags = e.flags & (DIR | FROZEN);
  }
  stat->rights = h->rights;
  return init::FS_OK;
}

extern "C" int64_t fs_link_entry(Capability dir_cap, Capability path_cap,
                                 Capability target_cap, uint32_t rights,
                                 Capability payer_cap) {
  CallGuard guard;
  TRY(guard.status());
  Path path;
  TRY(read_path(path_cap, &path));
  Handle* payer = nullptr;
  TRY(check_handle(payer_cap, KIND_QUOTA, init::FS_ADD, &payer));
  Handle* target = nullptr;
  TRY(check_handle(target_cap, KIND_FILE | KIND_DIR, init::FS_LINK, &target));
  if (is_temporary_entry(target->index)) return init::FS_BAD_REQUEST;
  Handle* dir = nullptr;
  TRY(check_handle(dir_cap, KIND_DIR, init::FS_ADD, &dir));
  const Lookup found = look_up(dir->index, dir->rights, path, false);
  TRY(found.status);
  if (found.name_count == 0) return init::FS_BAD_REQUEST;
  if (found.entry != NO_ENTRY) return init::FS_EXISTS;
  Entry parent_dir;
  TRY(s_entries.get(found.parent, &parent_dir));
  if ((parent_dir.flags & DIR) == 0) return init::FS_NOT_DIR;
  if ((found.parent_rights & init::FS_ADD) == 0) return init::FS_PERMISSION;

  const uint64_t name_blks = name_cost(static_cast<uint32_t>(found.last.length));
  const uint64_t cost = init::FS_ENTRY_COST + BLOCK * name_blks;
  TRY(check_room(quota_of(payer), cost));
  if (name_blks > s_free_blocks) return init::FS_DISK_FULL;

  uint32_t link = NO_ENTRY;
  TRY(new_entry(LINK, NO_ENTRY, quota_of(payer), &link));
  if (name_blks > s_free_blocks) {
    free_entry(link);
    return init::FS_DISK_FULL;
  }
  Entry e;
  TRY(s_entries.get(link, &e));
  e.target.entry = target->index;
  e.target.generation = target->generation;
  e.target.rights = rights & target->rights & init::FS_ALL;
  TRY(s_entries.put(link, e));
  TRY(charge(quota_of(payer), cost));
  if (const int64_t st =
          place_record(s_entries, link, found.parent, found.last, NO_ENTRY);
      st != init::FS_OK) {
    free_entry(link);
    refund(quota_of(payer), cost);
    return st;
  }
  return init::FS_OK;
}

// Only an ancestor of the current payer may take over paying for an entry.
extern "C" int64_t fs_pay_entry(Capability handle_cap, Capability payer_cap) {
  CallGuard guard;
  TRY(guard.status());
  Handle* h = nullptr;
  TRY(check_handle(handle_cap, KIND_FILE | KIND_DIR, init::FS_CHANGE, &h));
  Handle* payer = nullptr;
  TRY(check_handle(payer_cap, KIND_QUOTA, init::FS_ADD, &payer));
  if (h->index == ROOT_DIR) return init::FS_PERMISSION;
  Entry e;
  TRY(s_entries.get(h->index, &e));
  const QuotaId old_payer = e.payer;
  const QuotaId new_payer = quota_of(payer);
  if (old_payer == new_payer) return init::FS_OK;
  bool above = false;
  TRY(is_ancestor(new_payer, old_payer, &above));
  if (!above) return init::FS_PERMISSION;
  const uint64_t cost = cost_of(e);
  uint64_t credit = 0;
  TRY(drain_credit(old_payer, new_payer, cost, &credit));
  const uint64_t need = cost > credit ? cost - credit : 0;
  TRY(check_room(new_payer, need));
  return take_over_entry(h->index, &e, new_payer);
}

extern "C" int64_t compartment_main(Capability arg, Capability arg1) {
  Capability* rw = rw_table();
  s_gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  s_uart = rw[SLOT_UART_SENTRY];

  if (s_first_call_done && !s_second_call_done) {
    s_second_call_done = true;
    if (!is_global_sealed(OType::EntryPoint, arg) ||
        !is_global_sealed(OType::EntryPoint, arg1)) {
      return init::FS_BAD_REQUEST;
    }
    s_lock_wait = arg;
    s_lock_wake = arg1;
    return init::FS_OK;
  }
  if (s_first_call_done) {
    if (!s_mounted) {
      out("[fs]       not mounted\n");
      return init::FS_NOT_MOUNTED;
    }
    LockScope locked;
    if (!locked.taken) return init::FS_BUSY;
    Quota root{};
    s_quotas.get(id_of(ROOT_QUOTA), &root);
    out_dec("[fs]       mounted: ", root.used / 1024, " KiB used of ");
    out_dec("", root.limit / 1024, " KiB\n");
    return init::FS_OK;
  }
  s_first_call_done = true;

  s_self_comp = rw[compartment::SLOT_SELF];
  s_vm_quota = rw[SLOT_VM_QUOTA];
  s_seal_file = rw[SLOT_SEAL_FILE];
  s_seal_dir = rw[SLOT_SEAL_DIR];
  s_seal_quota = rw[SLOT_SEAL_QUOTA];
  Capability gate_sentry = rw[SLOT_SYS_SENTRY];
  s_gate_alloc = rw[SLOT_SYS_VM_ALLOC];
  s_gate_dealloc = rw[SLOT_SYS_VM_DEALLOC];
  s_blk_read = rw[SLOT_BLK_READ];
  s_blk_write = rw[SLOT_BLK_WRITE];

  if (!sealing::is_sealed_as(OType::Compartment, s_self_comp) ||
      !is_global_sealed(OType::QuotaVm, s_vm_quota, perms::Load) ||
      !authority_ok(s_seal_file, OType::FsFile) ||
      !authority_ok(s_seal_dir, OType::FsDir) ||
      !authority_ok(s_seal_quota, OType::FsQuota)) {
    out("[fs]       missing seeds; file system disabled\n");
    return init::FS_BAD_REQUEST;
  }
  auto* iface = open_struct<init::FsInterface>(
      arg, perms::Load | perms::Store | perms::LoadCapability |
               perms::StoreCapability);
  if (iface == nullptr ||
      capability_get_address(arg) != capability_get_base(arg) ||
      capability_get_length(arg) != sizeof(init::FsInterface)) {
    out("[fs]       no FsInterface handshake; file system disabled\n");
    return init::FS_BAD_REQUEST;
  }
  iface->root_dir = nullptr;
  iface->root_quota = nullptr;
  iface->total_bytes = 0;
  iface->used_bytes = 0;
  iface->formatted = 0;
  iface->status = init::FS_NOT_MOUNTED;

  auto addr = [](auto* fn) { return reinterpret_cast<const void*>(fn); };
  const void* const entry_points[init::FS_CALLS] = {
      addr(&fs_close_entry),  addr(&fs_open_entry),
      addr(&fs_create_entry), addr(&fs_quota_entry),
      addr(&fs_read_entry),   addr(&fs_write_entry),
      addr(&fs_list_entry),   addr(&fs_remove_entry),
      addr(&fs_move_entry),   addr(&fs_freeze_entry),
      addr(&fs_stat_entry),   addr(&fs_link_entry),
      addr(&fs_pay_entry)};
  for (uint32_t i = 0; i < init::FS_CALLS; ++i) {
    iface->call[i] =
        mint_entry(s_gate_invoke, gate_sentry, s_self_comp, entry_points[i]);
  }

  if (iface->capacity_sectors == 0 || !capability_is_valid(s_blk_read) ||
      !capability_is_valid(s_blk_write)) {
    out("[fs]       no block device; file system not mounted\n");
    return iface->status;
  }
  uint32_t formatted = 0;
  const int64_t status = mount(iface->capacity_sectors, &formatted);
  if (status != init::FS_OK) {
    out_dec("[fs]       mount failed, status -", static_cast<uint64_t>(-status),
            "; file system not mounted\n");
    iface->status = status;
    return iface->status;
  }

  iface->root_dir = make_handle(nullptr, KIND_DIR, ROOT_DIR,
                                init::FS_ALL | init::FS_LINK,
                                iface->memory_quota);
  iface->root_quota = make_handle(nullptr, KIND_QUOTA, id_of(ROOT_QUOTA),
                                  init::FS_ALL | init::FS_LINK,
                                  iface->memory_quota);
  if (!capability_is_valid(iface->root_dir) ||
      !capability_is_valid(iface->root_quota)) {
    uint32_t kind = 0;
    if (Handle* h = open_record(iface->root_dir, &kind); h != nullptr) {
      close_with_children(h);
    }
    if (Handle* h = open_record(iface->root_quota, &kind); h != nullptr) {
      close_with_children(h);
    }
    iface->root_dir = nullptr;
    iface->root_quota = nullptr;
    out("[fs]       no memory for init's handles; file system not mounted\n");
    iface->status = init::FS_NO_MEMORY;
    return iface->status;
  }
  rw[SLOT_SYS_SENTRY] = nullptr;
  s_mounted = true;
  Quota root{};
  s_quotas.get(id_of(ROOT_QUOTA), &root);
  iface->total_bytes = root.limit;
  iface->used_bytes = root.used;
  iface->formatted = formatted;
  iface->status = init::FS_OK;

  out_dec(formatted ? "[fs]       Formatted and mounted: "
                    : "[fs]       Mounted: ",
          iface->total_bytes / 1024, " KiB, ");
  out_dec("", iface->used_bytes / 1024, " KiB used\n");
  return iface->status;
}

}  // namespace signetos::user
