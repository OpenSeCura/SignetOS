<p align="center">
  <img src="assets/signetos_logo.gif" alt="SignetOS Boot Animation" width="680">
</p>

# SignetOS (Work in Progress!!)

A capability-based microkernel for pure-capability CHERI RISC-V (RV64,
`-mabi=l64pc128d`), run under QEMU.

SignetOS depends on **Zyseal**, a CHERI RISC-V sealing extension that isn't
ratified (the `YSEAL`/`YUNSEAL` instructions), on **sentries**, a QEMU
extension that makes return addresses local return sentries, and on
**mmodemmu**, a QEMU extension that lets machine mode use the MMU (SignetOS
runs entirely in M-mode). No released CHERI toolchain has them, so you first
build a patched LLVM and QEMU with [`toolchain/setup.sh`](toolchain/setup.sh).

SignetOS design and vision can be found [here](DESIGN.md).

## 1. Build the CHERI toolchain

Install the prerequisites (Debian/Ubuntu), then run the toolchain setup
script from the repository root:

```bash
sudo apt install -y cmake ninja-build clang lld python3 pkg-config \
                    libglib2.0-dev libpixman-1-dev flex bison

toolchain/setup.sh
```

The script takes about an hour and ~30 GB of disk, nearly all of it LLVM. It:

1. uses [cheribuild](https://github.com/CTSRD-CHERI/cheribuild) to fetch the
   upstream CHERI LLVM and QEMU, and copies them to `~/cheri/zyseal/`;
2. runs the extension scripts, which only apply patches to those copies:
   [`toolchain/zyseal/setup.sh`](toolchain/zyseal/setup.sh) (Zyseal, LLVM and
   QEMU), [`toolchain/mmodemmu/setup.sh`](toolchain/mmodemmu/setup.sh)
   (M-mode MMU, QEMU) and [`toolchain/sentries/setup.sh`](toolchain/sentries/setup.sh)
   (call and local return sentries, QEMU);
3. builds the patched LLVM and QEMU.

If it stops partway, run it again: steps that are already done are skipped.
See [`toolchain/README.md`](toolchain/README.md) for details.

Everything goes into `~/cheri` by default (set `CHERI_ROOT` to change that).
SignetOS uses these two outputs:

```
~/cheri/zyseal/llvm-build/bin/                         clang, ld.lld, llvm-objcopy, ...
~/cheri/zyseal/qemu-build/qemu-system-riscv64cheristd  emulator
```

## 2. Build and run SignetOS

From the repository root:

```bash
./run_signetos_terminal.sh
```

This does a clean build of the kernel and the disk image, then boots it in
QEMU with the serial console on your terminal. At the `SignetOS>` prompt,
`help` lists the commands. Type `shutdown` to power off, or press **Ctrl+A**
then **X** to kill QEMU.

You can also use `make` directly:

| Command | What it does |
|---|---|
| `make` | build `signetos.elf` and `disk.img` |
| `make term` | build if needed, then boot in QEMU on this terminal |
| `make TRACE_SWITCH=1 term` | the same, but log every thread switch |
| `make PAGING=0 term` | the same, built without paging: no pager and no swap, and all memory stays in RAM |
| `make HEAP_DEBUG=1 term` | the same, with the allocator's own consistency checks in the `heap` service. In any build, `run mstress.bin` runs mimalloc's stress test, and `heapstress` runs up to 8 copies of it at once |
| `make disk` | rewrite `disk.img` only |
| `make clean` | remove build outputs (keeps `disk.img`) |

`SMP=<n>` sets the number of harts (default 4). `disk.img` keeps any files the
system wrote on earlier boots; delete it to start fresh.

## 3. Confined Gemma 4 agent in a compartment

`run gemma` runs Google's **Gemma 4 E2B** (4-bit quantized, text-only) as an
ordinary program inside a tightly confined SignetOS compartment: it holds only
a private read-only handle on the model file, its own 256 KiB scratch directory
(`/apps/<id>/own`), a hardware-sealed per-session NPU handle (`NpuSession`),
optional caller-narrowed file/directory/HTTP grants, optional interactive
powerboxes (`fs.grant`, `http.grant`), the console, a heap, and a share of the
processor — with **zero** raw sockets, **zero** DNS authority, and **zero**
ambient access to `/`, `/home`, `/bin`, `/apps`, or `/disk`.

Model weights are not checked into git. A single setup script downloads the
Apache 2.0 checkpoint from Hugging Face, converts it, builds the host
paravirtualized NPU accelerator (`tools/npu_daemon`), and creates
`disk-gemma.img`:

```bash
# 1. Download google/gemma-4-E2B-it-qat-q4_0-unquantized, convert to
#    models/gemma-4-e2b-q4.bin, compile tools/npu_daemon, and build disk-gemma.img
python3 tools/setup_gemma.py

# 2. Launch Gemma interactively inside SignetOS on QEMU
python3 tools/run_gemma.py
```

### Paravirtualized NPU accelerator & per-session isolation

Single-core CHERI QEMU emulation runs pure-CPU inference at ~11 s/token.
`tools/run_gemma.py` attaches a host-backed `virtio-serial` device (`npu`
service compartment + host OpenMP `tools/npu_daemon`) that accelerates token
generation by ~100–200× while preserving SignetOS capability isolation:

- `npu.open` and `npu.close` stay private to `shell` / `launch.hpp`; apps only
  receive `npu.rpc` and their own `sealer`-sealed `NpuSession` handle.
- `npu.cpp` unseals the handle on every RPC, stamps `session_id` itself
  (ignoring guest-supplied IDs), rejects `SESSION_OPEN`/`SESSION_CLOSE` opcodes
  from apps, and automatically closes & zeroes the host KV cache and logits on
  exit or crash.
- Pass `--cpu` to `tools/run_gemma.py` (or `-P` to `run gemma`) to disable the
  accelerator and run inference purely on the emulated CHERI RISC-V CPU.

### Confined filesystem and HTTP tools

`gemma` exposes native Gemma 4 tool calls (`fs_list`, `fs_read`, `fs_write`,
`fs_remove`, `fs_request`, `http_list`, `http_get`, `http_post`, and
`http_grant`) strictly within its granted capabilities:

- **Filesystem:** Scoped to `scratch` (`/apps/<id>/own`, 256 KiB disk quota)
  plus any caller-picked `file=<path>[:r|:rw]` or `dir=<path>[:r|:rw]`.
  `fs_request` prompts the console user (`[grant] allow? [y/N]`) before opening
  any single file under `/home`.
- **HTTP:** Scoped to caller-picked `http=http://<host>[:<port>][/<prefix>][:<methods>]`
  sealed `HttpEndpoint` handles (defaulting to read-only `GET`) with prefix,
  method, traversal, and credential isolation enforced by the `http` service.
  `http_grant` prompts the console user **before** any DNS lookup or network
  contact (default deny).
- **Interactive commands:** `/new`, `/files`, `/ls`, `/read`, `/write`, `/rm`,
  `/grant`, `/net`, `/get`, `/post`, `/httpgrant`, and `/selftest` (also `-T`).

### Malicious-agent exploit test suite

To run the 8-suite live confinement and exploit test harness (post-RCE native
capability forgery, `nputest`, live `httptest` credential isolation, live Gemma
FS escape, read-only tampering, HTTP prefix/method escape, powerbox C2
exfiltration, indirect prompt injections, and cross-session NPU KV isolation):

```bash
python3 tools/exploit_suite.py
# Or select specific suites:
python3 tools/exploit_suite.py --only 1,4,5,8
```

### Toolchain location

The Makefile finds the toolchain through `CHERI_ROOT`, which defaults to
`~/cheri`, the same default as `toolchain/setup.sh`. If you ran it with a
different `CHERI_ROOT`, use the same value here:

```bash
export CHERI_ROOT=/opt/cheri
./run_signetos_terminal.sh
```

If your binaries live somewhere else entirely, set `CHERI_SDK_BIN` (the
directory that contains `clang`) and `QEMU` (the full path to
`qemu-system-riscv64cheristd`) instead.

## Troubleshooting

- **`CHERI clang not found at ...`**: the toolchain isn't where the Makefile
  is looking. Run `toolchain/setup.sh` (step 1) or set `CHERI_ROOT`.
- **clang rejects `-march=rv64gc_zcheripurecap_zyseal`**: you're using an
  unpatched compiler. Use the one from `$CHERI_ROOT/zyseal/llvm-build/bin`.
- **QEMU rejects `Zyseal=on` or `mmodemmu=on`**: you're using an unpatched
  QEMU. Use `$CHERI_ROOT/zyseal/qemu-build/qemu-system-riscv64cheristd`.

## Layout

```
kernel/      the microkernel (boot, VM, traps, threads, sealing, syscalls), with
             hw/ (uart, clint, DTB), debug/ (reports, checks, self-tests)
             and lib/ (kstring) around it
include/     kernel headers and a minimal freestanding libc
user/        runtime and linker script shared by all user compartments, the
             heap library (heap.hpp, heap/) and C malloc shim (malloc.hpp)
boot/        compartments embedded in the kernel: init, fs, uart, dma, blk,
             and the loader every compartment made from an image runs first
external/    compartments loaded from disk.img: services/ (naming, sealer,
             heap, sched, sweeper, nic, net, http, npu, shell) and apps/
             (programs the shell can `run`; apps/gemma/ is the LLM engine)
tools/       signetfs.py, setup_gemma.py, run_gemma.py, gemma_convert.py,
             npu_daemon.cpp, gemma_host.cpp, exploit_suite.py
toolchain/   patches and scripts that build the CHERI LLVM and QEMU (Zyseal,
             mmodemmu, sentries)
third_party/ code from other projects, under their own licences:
             cheriot_allocator/ is the CHERIoT RTOS allocator core (MIT);
             mimalloc_stress/ is mimalloc's stress test (MIT), built as mstress
```
