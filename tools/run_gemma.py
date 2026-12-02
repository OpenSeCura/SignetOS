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
"""Interactive launcher for Gemma 4 E2B inside SignetOS on QEMU.

Ensures `signetos.elf`, `disk-gemma.img`, and `tools/npu_daemon` are up to
date, starts the paravirtualized host NPU accelerator (unless `--cpu` is set),
boots SignetOS visibly, launches `gemma` with `gemma-4-e2b-q4.bin`, and hands
the console over so you can type prompts directly.

First-time setup (downloads and converts the model weights):
  python3 tools/setup_gemma.py

When you press Enter on an empty line inside Gemma, you drop back to `SignetOS>`
(where you can inspect files, run `gemma` again, or type `shutdown`).
Ctrl+A then X quits QEMU at any time.

Examples:
  python3 tools/run_gemma.py
  python3 tools/run_gemma.py --dir notes:rw
  python3 tools/run_gemma.py --file doc.txt:r --no-dir
  python3 tools/run_gemma.py --http http://example.com/
  python3 tools/run_gemma.py -t 0 -n 256
  python3 tools/run_gemma.py --cpu      # pure-CPU CHERI RISC-V (no host NPU)
  python3 tools/run_gemma.py --shell    # stop at SignetOS>
"""

import argparse
import errno
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
import tty

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_DEFAULT = os.path.expanduser(
    "~/cheri/zyseal/qemu-build/qemu-system-riscv64cheristd"
)

MODEL_ALIASES = {
    "4": "gemma-4-e2b-q4.bin",
    "4-q4": "gemma-4-e2b-q4.bin",
}


def ensure_image(model_filename: str, disk_name: str) -> str:
    disk_path = os.path.join(REPO_ROOT, disk_name)
    model_path = os.path.join(REPO_ROOT, "models", model_filename)
    if not os.path.isfile(model_path):
        raise FileNotFoundError(
            f"Model file not found: {model_path}\n"
            "Run `python3 tools/setup_gemma.py` to download and convert Gemma 4 E2B."
        )

    models_to_put = [f"models/{model_filename}"]
    signetfs = os.path.join(REPO_ROOT, "tools/signetfs.py")
    if os.path.isfile(disk_path):
        chk = subprocess.run(
            [sys.executable, signetfs, "ls", disk_path],
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            print(
                f"{disk_path} uses an older SignetFS format — recreating...",
                flush=True,
            )
            os.remove(disk_path)

    gemma_model_arg = " ".join(models_to_put)
    subprocess.run(
        [
            "make",
            "-C",
            REPO_ROOT,
            "-j4",
            f"GEMMA_MODEL={gemma_model_arg}",
            f"DISK_IMG={disk_name}",
            "PAGING=0",
            "all",
        ],
        check=True,
    )
    home_ls = subprocess.run(
        [sys.executable, signetfs, "ls", disk_path],
        capture_output=True,
        text=True,
    )
    missing = [
        m for m in models_to_put
        if f"home/{os.path.basename(m)}" not in home_ls.stdout
    ]
    if missing:
        subprocess.run(
            [sys.executable, signetfs, "put", disk_path, "--dir", "home", "--keep"]
            + [os.path.join(REPO_ROOT, m) for m in missing],
            check=True,
        )
    return disk_path


def wait_for_prompt(master_fd: int, proc: subprocess.Popen, token: bytes,
                    timeout: float = 60.0):
    buf = bytearray()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited early with code {proc.returncode}")
        r, _, _ = select.select([master_fd], [], [], 0.1)
        if not r:
            continue
        try:
            chunk = os.read(master_fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                raise RuntimeError("QEMU closed its console") from exc
            raise
        if not chunk:
            raise RuntimeError("QEMU closed its console")
        os.write(sys.stdout.fileno(), chunk)
        buf.extend(chunk)
        if token in buf:
            return
    raise TimeoutError(f"Timed out waiting for {token!r}")


def interactive_bridge(master_fd: int, proc: subprocess.Popen):
    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    is_tty = os.isatty(stdin_fd)
    old_tty = termios.tcgetattr(stdin_fd) if is_tty else None
    stdin_open = True
    try:
        if is_tty:
            tty.setraw(stdin_fd)
        while True:
            watch = [master_fd] + ([stdin_fd] if stdin_open else [])
            r, _, _ = select.select(watch, [], [], 0.1)
            if master_fd in r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                os.write(stdout_fd, data)
            if stdin_open and stdin_fd in r:
                data = os.read(stdin_fd, 1024)
                if not data:
                    stdin_open = False
                else:
                    os.write(master_fd, data)
            if proc.poll() is not None and not r:
                break
    finally:
        if old_tty is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)


def ensure_npu_daemon() -> str:
    npu_bin = os.path.join(REPO_ROOT, "tools/npu_daemon")
    src = os.path.join(REPO_ROOT, "tools/npu_daemon.cpp")
    deps = [
        src,
        os.path.join(REPO_ROOT, "external/apps/gemma/engine.hpp"),
        os.path.join(REPO_ROOT, "external/apps/gemma/format.hpp"),
        os.path.join(REPO_ROOT, "external/apps/gemma/fmath.hpp"),
    ]
    newest = max(os.path.getmtime(p) for p in deps if os.path.isfile(p))
    if not os.path.isfile(npu_bin) or os.path.getmtime(npu_bin) < newest:
        print("Building host accelerator tools/npu_daemon...", flush=True)
        subprocess.run(
            [
                "g++",
                "-O3",
                "-march=native",
                "-fopenmp",
                "-std=c++20",
                f"-I{os.path.join(REPO_ROOT, 'external/apps')}",
                src,
                "-o",
                npu_bin,
            ],
            check=True,
        )
    return npu_bin


def start_npu_daemon(model_path: str, sock_path: str,
                     positions: int) -> subprocess.Popen:
    npu_bin = ensure_npu_daemon()
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    cmd = [npu_bin, model_path, "--socket", sock_path, "-c", str(positions)]
    env = os.environ.copy()
    env.setdefault("OMP_NUM_THREADS", str(min(8, os.cpu_count() or 4)))
    proc = subprocess.Popen(cmd, env=env)
    for _ in range(300):  # up to 30 s for initial model load
        if proc.poll() is not None:
            raise RuntimeError(f"npu_daemon exited early (rc={proc.returncode})")
        if os.path.exists(sock_path):
            return proc
        time.sleep(0.1)
    proc.terminate()
    raise RuntimeError(f"npu_daemon did not create socket {sock_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Launch Gemma 4 E2B interactively in SignetOS on QEMU"
    )
    parser.add_argument(
        "model",
        nargs="?",
        default="4",
        help="4 (gemma-4-e2b-q4.bin, default) or a filename in models/",
    )
    parser.add_argument(
        "--disk",
        default="disk-gemma.img",
        help="disk image name in repo (default: disk-gemma.img)",
    )
    parser.add_argument(
        "--http",
        dest="http_url",
        default=None,
        help="optional pre-granted HTTP endpoint (e.g. http://example.com/:get)",
    )
    parser.add_argument(
        "--file",
        dest="file_pick",
        default=None,
        help="single-file pick under /home (e.g. notes.txt:r or notes.txt:rw)",
    )
    parser.add_argument(
        "--dir",
        dest="dir_pick",
        default="notes:rw",
        help="directory pick under /home (default: notes:rw)",
    )
    parser.add_argument(
        "--no-dir",
        action="store_true",
        help="launch gemma without a dir= pick",
    )
    parser.add_argument(
        "--no-tools",
        action="store_true",
        help="disable tools (-F)",
    )
    parser.add_argument(
        "--cpu",
        action="store_true",
        help="disable paravirtualized NPU and run pure-CPU CHERI RISC-V",
    )
    parser.add_argument(
        "-n", "--tokens", type=int, default=None,
        help="max reply tokens passed to gemma (-n)",
    )
    parser.add_argument(
        "-t", "--temp", type=str, default=None,
        help="sampling temperature passed to gemma (-t)",
    )
    parser.add_argument(
        "-c", "--positions", type=int, default=None,
        help="context positions passed to gemma (-c)",
    )
    parser.add_argument(
        "--shell",
        action="store_true",
        help="boot to SignetOS> without auto-starting gemma",
    )
    parser.add_argument("--qemu", default=QEMU_DEFAULT, help="path to qemu-system-riscv64cheristd")
    args = parser.parse_args()

    model_file = MODEL_ALIASES.get(args.model, args.model)
    disk_path = ensure_image(model_file, args.disk)

    npu_proc = None
    npu_sock = None
    if not args.cpu:
        npu_sock = f"/tmp/signetos-npu-{os.getpid()}.sock"
        npu_ctx = args.positions or 1536
        npu_proc = start_npu_daemon(
            os.path.join(REPO_ROOT, "models", model_file),
            npu_sock,
            npu_ctx,
        )

    gemma_parts = ["run", "gemma", f"model={model_file}"]
    if args.http_url:
        gemma_parts.append(f"http={args.http_url}")
    if args.file_pick:
        gemma_parts.append(f"file={args.file_pick}")
    if not args.no_dir and args.dir_pick:
        gemma_parts.append(f"dir={args.dir_pick}")
    if args.no_tools:
        gemma_parts.append("-F")
    if args.cpu:
        gemma_parts.append("-P")
    if args.tokens is not None:
        gemma_parts.extend(["-n", str(args.tokens)])
    if args.temp is not None:
        gemma_parts.extend(["-t", str(args.temp)])
    if args.positions is not None:
        gemma_parts.extend(["-c", str(args.positions)])
    gemma_cmd = " ".join(gemma_parts)

    print("=" * 72, flush=True)
    mode_str = "paravirtualized NPU (virtio-serial)" if npu_proc else "pure-CPU CHERI RISC-V"
    print(f"SignetOS Interactive Gemma ({model_file}) [{mode_str}]", flush=True)
    print(f"Command: {gemma_cmd}", flush=True)
    print("Controls: empty line exits Gemma to SignetOS>; Ctrl+A X quits QEMU.", flush=True)
    print("=" * 72, flush=True)

    master_fd, slave_fd = pty.openpty()
    qemu_cmd = [
        args.qemu,
        "-bios", "none",
        "-machine", "virt",
        "-smp", "4",
        "-m", "4G",
        "-cpu", "rv64,Zyseal=on,Zylevels1=on,sentries=on,mmodemmu=on,Svucrg=on,mmodecrg=on",
        "-global", "virtio-mmio.force-legacy=false",
        "-drive", f"file={disk_path},if=none,format=raw,id=hd0,file.locking=off",
        "-device", "virtio-blk-device,drive=hd0,bus=virtio-mmio-bus.0",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-device,netdev=n0,bus=virtio-mmio-bus.1",
    ]
    if npu_sock is not None:
        qemu_cmd.extend([
            "-chardev", f"socket,id=npu0,path={npu_sock}",
            "-device", "virtio-serial-device,max_ports=1,bus=virtio-mmio-bus.2",
            "-device", "virtconsole,chardev=npu0",
        ])
    qemu_cmd.extend([
        "-kernel", os.path.join(REPO_ROOT, "signetos.elf"),
        "-nographic",
        "-serial", "mon:stdio",
    ])
    proc = subprocess.Popen(
        qemu_cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)

    try:
        wait_for_prompt(master_fd, proc, b"SignetOS> ", timeout=60)
        if not args.shell:
            if not args.no_dir and args.dir_pick:
                dir_name = args.dir_pick.split(":", 1)[0]
                os.write(master_fd, f"mkdir {dir_name}\n".encode())
                wait_for_prompt(master_fd, proc, b"SignetOS> ", timeout=30)
            os.write(master_fd, (gemma_cmd + "\n").encode())
        interactive_bridge(master_fd, proc)
    except KeyboardInterrupt:
        pass
    finally:
        os.close(master_fd)
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if npu_proc is not None and npu_proc.poll() is None:
            npu_proc.terminate()
            try:
                npu_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                npu_proc.kill()
        if npu_sock and os.path.exists(npu_sock):
            os.unlink(npu_sock)


if __name__ == "__main__":
    main()
