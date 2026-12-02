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
"""Download, convert, and prepare Gemma 4 E2B (4-bit) for SignetOS.

Steps performed (already-completed steps are skipped unless --force is passed):
  1. Download `google/gemma-4-E2B-it-qat-q4_0-unquantized` (Apache 2.0) from
     Hugging Face into `models/gemma-4-E2B-it-qat-q4_0-unquantized/` (~10 GB).
  2. Convert the checkpoint into `models/gemma-4-e2b-q4.bin` (~3.7 GB) via
     `tools/gemma_convert.py --q4_0`.
  3. Build the host OpenMP NPU accelerator (`tools/npu_daemon`).
  4. Build `signetos.elf` and `disk-gemma.img` (6 GB) with `PAGING=0`.

Only standard-library Python, `g++`, and the SignetOS CHERI toolchain are
required. Set `HF_TOKEN` if you want authenticated Hugging Face downloads.

Examples:
  python3 tools/setup_gemma.py
  python3 tools/setup_gemma.py --skip-build   # download & convert only
  python3 tools/setup_gemma.py --clean-hf     # remove 10 GB HF cache after convert
"""

import argparse
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HF_REPO = "google/gemma-4-E2B-it-qat-q4_0-unquantized"
HF_FILES = (
    "config.json",
    "generation_config.json",
    "tokenizer.json",
    "model.safetensors",
)
MODEL_BIN_NAME = "gemma-4-e2b-q4.bin"


def banner(msg: str):
    print(f"\n=== {msg} ===", flush=True)


def download_file(url: str, dest: str, token: str | None = None):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    existing = os.path.getsize(tmp) if os.path.isfile(tmp) else 0

    headers = {"User-Agent": "SignetOS-setup-gemma/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if existing > 0:
        headers["Range"] = f"bytes={existing}-"

    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as exc:
        if exc.code == 416 and existing > 0:
            os.replace(tmp, dest)
            return
        raise

    with resp:
        status = getattr(resp, "status", 200)
        if status == 206 and existing > 0:
            mode = "ab"
            done = existing
        else:
            mode = "wb"
            done = 0

        cl = resp.headers.get("Content-Length")
        total = (done + int(cl)) if cl and cl.isdigit() else 0
        last_print = 0.0
        t0 = time.time()

        with open(tmp, mode) as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                now = time.time()
                if now - last_print >= 1.0 or (total and done >= total):
                    rate = (done - (existing if mode == "ab" else 0)) / max(
                        now - t0, 1e-3
                    )
                    if total:
                        pct = 100.0 * done / total
                        sys.stdout.write(
                            f"\r  {os.path.basename(dest)}: "
                            f"{done / (1024**2):7.1f} / {total / (1024**2):.1f} MiB "
                            f"({pct:5.1f}%, {rate / (1024**2):.1f} MiB/s)   "
                        )
                    else:
                        sys.stdout.write(
                            f"\r  {os.path.basename(dest)}: "
                            f"{done / (1024**2):7.1f} MiB "
                            f"({rate / (1024**2):.1f} MiB/s)   "
                        )
                    sys.stdout.flush()
                    last_print = now
        sys.stdout.write("\n")
        sys.stdout.flush()

    os.replace(tmp, dest)


def step_download(hf_dir: str, force: bool, token: str | None):
    banner(f"1/4 Downloading {HF_REPO}")
    os.makedirs(hf_dir, exist_ok=True)
    for fname in HF_FILES:
        dest = os.path.join(hf_dir, fname)
        if os.path.isfile(dest) and os.path.getsize(dest) > 0 and not force:
            print(f"  [skip] {fname} already present ({os.path.getsize(dest) / (1024**2):.1f} MiB)")
            continue
        url = f"https://huggingface.co/{HF_REPO}/resolve/main/{fname}"
        print(f"  Fetching {url} ...")
        download_file(url, dest, token=token)


def step_convert(hf_dir: str, out_bin: str, force: bool):
    banner(f"2/4 Converting to {os.path.relpath(out_bin, REPO_ROOT)}")
    if os.path.isfile(out_bin) and os.path.getsize(out_bin) > 0 and not force:
        print(
            f"  [skip] {out_bin} already exists "
            f"({os.path.getsize(out_bin) / (1024**3):.2f} GiB)"
        )
        return
    converter = os.path.join(REPO_ROOT, "tools/gemma_convert.py")
    subprocess.run(
        [sys.executable, converter, "--q4_0", hf_dir, out_bin],
        check=True,
    )


def step_build_npu():
    banner("3/4 Building host NPU accelerator (tools/npu_daemon)")
    npu_bin = os.path.join(REPO_ROOT, "tools/npu_daemon")
    src = os.path.join(REPO_ROOT, "tools/npu_daemon.cpp")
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
    print(f"  Built {os.path.relpath(npu_bin, REPO_ROOT)}")


def step_build_os(out_bin: str, force: bool):
    banner("4/4 Building SignetOS and disk-gemma.img")
    disk_path = os.path.join(REPO_ROOT, "disk-gemma.img")
    if force and os.path.isfile(disk_path):
        os.remove(disk_path)
    rel_model = os.path.relpath(out_bin, REPO_ROOT)
    subprocess.run(
        [
            "make",
            "-C",
            REPO_ROOT,
            "-j4",
            f"GEMMA_MODEL={rel_model}",
            "DISK_IMG=disk-gemma.img",
            "PAGING=0",
            "all",
        ],
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Download, convert, and build Gemma 4 E2B (4-bit) for SignetOS"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download, re-convert, and recreate disk-gemma.img from scratch",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Only download and convert the model (skip compiling npu_daemon and SignetOS)",
    )
    parser.add_argument(
        "--clean-hf",
        action="store_true",
        help="Delete the raw ~10 GB Hugging Face directory after converting to .bin",
    )
    args = parser.parse_args()

    models_dir = os.path.join(REPO_ROOT, "models")
    hf_dir = os.path.join(models_dir, "gemma-4-E2B-it-qat-q4_0-unquantized")
    out_bin = os.path.join(models_dir, MODEL_BIN_NAME)
    token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")

    if not os.path.isfile(out_bin) or args.force:
        step_download(hf_dir, args.force, token)
        step_convert(hf_dir, out_bin, args.force)
        if args.clean_hf and os.path.isdir(hf_dir):
            print(f"Removing {hf_dir} (--clean-hf)...")
            shutil.rmtree(hf_dir)
    else:
        print(
            f"[skip] {os.path.relpath(out_bin, REPO_ROOT)} already exists "
            f"({os.path.getsize(out_bin) / (1024**3):.2f} GiB); pass --force to rebuild."
        )

    if not args.skip_build:
        step_build_npu()
        step_build_os(out_bin, args.force)

    print("\nSetup complete! Launch Gemma inside SignetOS with:")
    print("  python3 tools/run_gemma.py")


if __name__ == "__main__":
    main()
