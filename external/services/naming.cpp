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
 * naming.cpp - SignetOS User-Space Naming & Service Registry Compartment
 *
 * A registry where compartments publish and query service sentries.
 *
 * Two operations, each its own `OType::EntryPoint` so a client only ever
 * holds the ones it was given (`abi.hpp`):
 *
 *   publish(name, sentry)  records `name -> sentry`; refuses anything that
 *                          is not an `OType::EntryPoint`, duplicates, and a
 *                          full table.
 *   lookup(name)           returns the published entry point, or a negative
 *                          `NAMING_*` status encoded in `ca0`.
 *
 * On its first invocation (`arg` = init-owned `NamingInterface`) the
 * compartment mints both entry points over its own code and hands them back;
 * `init` then seeds `lookup` to every service and `publish` to those that
 * export entry points. The table is fixed-size `.bss`: no allocation, so the
 * compartment needs no memory authority at all beyond its own image.
 */

#include "runtime.hpp"

namespace signetos::user {
namespace {

// --- What `naming` asks `init` for (user/manifest.hpp) ------------------------
// `sentry` to mint `publish` and `lookup`; it hands both back to `init` in the
// `NamingInterface` handshake, and `init` decides who gets which.
#define NAMING_MANIFEST(X)                               \
  M_SYSCALL(X, SYS_SENTRY, sentry)                       \
  M_SYSCALL(X, SYS_COMP_INVOKE, compartment_invoke)      \
  M_SERVICE(X, UART_SENTRY, "uart")
SIGNETOS_MANIFEST(NAMING_MANIFEST, 128 * 1024)

constexpr size_t MAX_ENTRIES = 128;

struct alignas(16) Entry {
  char name[init::NAME_MAX];
  Capability sentry;
};

Entry s_table[MAX_ENTRIES];
size_t s_count = 0;
uint32_t s_pub_lock = 0;
bool s_online = false;

// Reads a NUL-terminated name from a Load capability into `out` (1..NAME_MAX-1
// bytes). Returns false if `name_cap` is invalid, sealed, lacks Load, or is not
// NUL-terminated within `NAME_MAX`.
bool read_name(Capability name_cap, char (&out)[init::NAME_MAX]) {
  if (!capability_is_valid(name_cap) || sealing::is_sealed(name_cap) ||
      !capability_has_perms(name_cap, perms::Load)) {
    return false;
  }
  const uint64_t avail = cap_room(name_cap);
  if (avail == 0) {
    return false;
  }
  const size_t limit =
      avail < init::NAME_MAX ? static_cast<size_t>(avail) : init::NAME_MAX;
  const auto* src = reinterpret_cast<const char*>(name_cap);
  for (size_t i = 0; i < limit; ++i) {
    out[i] = src[i];
    if (out[i] == '\0') {
      for (size_t j = i + 1; j < init::NAME_MAX; ++j) {
        out[j] = '\0';
      }
      return i > 0;
    }
  }
  return false;
}

bool same_name(const char* a, const char* b) {
  for (size_t i = 0; i < init::NAME_MAX; ++i) {
    if (a[i] != b[i]) {
      return false;
    }
    if (a[i] == '\0') {
      return true;
    }
  }
  return true;
}

Entry* find(const char* name, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (same_name(s_table[i].name, name)) {
      return &s_table[i];
    }
  }
  return nullptr;
}

}  // namespace

SIGNETOS_DEFAULT_FAULT_HANDLER("naming")

extern "C" int64_t naming_publish_entry(Capability name_cap,
                                        Capability sentry) {
  char name[init::NAME_MAX];
  if (!read_name(name_cap, name) ||
      !is_global_sealed(OType::EntryPoint, sentry)) {
    return init::NAMING_BAD_REQUEST;
  }
  while (__atomic_exchange_n(&s_pub_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
  }
  const size_t count = __atomic_load_n(&s_count, __ATOMIC_RELAXED);
  if (find(name, count) != nullptr) {
    __atomic_store_n(&s_pub_lock, 0u, __ATOMIC_RELEASE);
    return init::NAMING_EXISTS;
  }
  if (count >= MAX_ENTRIES) {
    __atomic_store_n(&s_pub_lock, 0u, __ATOMIC_RELEASE);
    return init::NAMING_FULL;
  }
  Entry& e = s_table[count];
  for (size_t i = 0; i < init::NAME_MAX; ++i) {
    e.name[i] = name[i];
  }
  e.sentry = sentry;
  __atomic_store_n(&s_count, count + 1, __ATOMIC_RELEASE);
  __atomic_store_n(&s_pub_lock, 0u, __ATOMIC_RELEASE);
  return init::NAMING_OK;
}

extern "C" Capability naming_lookup_entry(Capability name_cap) {
  char name[init::NAME_MAX];
  if (!read_name(name_cap, name)) {
    return init::status_cap(init::NAMING_BAD_REQUEST);
  }
  const size_t count = __atomic_load_n(&s_count, __ATOMIC_ACQUIRE);
  Entry* e = find(name, count);
  if (e == nullptr) {
    return init::status_cap(init::NAMING_NOT_FOUND);
  }
  return e->sentry;
}

extern "C" int64_t compartment_main(Capability arg) {
  if (__atomic_exchange_n(&s_online, true, __ATOMIC_ACQ_REL)) {
    return -1;
  }
  Capability* rw = rw_table();

  Capability self_comp = rw[compartment::SLOT_SELF];
  Capability gate_sentry = rw[SLOT_SYS_SENTRY];
  Capability gate_invoke = rw[SLOT_SYS_COMP_INVOKE];
  Capability uart_sentry = rw[SLOT_UART_SENTRY];

  auto* iface = open_struct<init::NamingInterface>(
      arg, perms::Store | perms::StoreCapability);
  if (!sealing::is_sealed_as(OType::Compartment, self_comp) ||
      !sealing::is_entry(gate_invoke) ||
      !sealing::is_sealed_as(OType::EntryPoint, gate_sentry) ||
      iface == nullptr) {
    __atomic_store_n(&s_online, false, __ATOMIC_RELEASE);
    return -1;
  }

  // Hand the two operation entry points back to the caller (`init`).
  const Capability pub = mint_entry(
      gate_invoke, gate_sentry, self_comp,
      reinterpret_cast<const void*>(&naming_publish_entry));
  const Capability lkp = mint_entry(
      gate_invoke, gate_sentry, self_comp,
      reinterpret_cast<const void*>(&naming_lookup_entry));
  if (!sealing::is_sealed_as(OType::EntryPoint, pub) ||
      !sealing::is_sealed_as(OType::EntryPoint, lkp)) {
    __atomic_store_n(&s_online, false, __ATOMIC_RELEASE);
    return -1;
  }
  iface->publish = pub;
  iface->lookup = lkp;
  rw[SLOT_SYS_SENTRY] = nullptr;

  print(gate_invoke, uart_sentry,
        "[naming]   Service registry online (publish/lookup entry points)\n");
  return 0;
}

}  // namespace signetos::user
