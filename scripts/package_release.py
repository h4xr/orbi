#!/usr/bin/env python3
"""
Packages a self-contained Apple Silicon binary release tarball for Orbital:
  dist/orbital-<version>-darwin-arm64.tar.gz
Includes all 6 Mach-O runtime engines, native `orbital` (`+ orbi`) CLI, Python ops
modules, freestanding Linux arm64/amd64 `libcuda.so.1` drivers, `hvf.entitlements`,
and license notices. Prints the SHA-256 digest for `Formula/orbital.rb`.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = sys.argv[1].lstrip("v") if len(sys.argv) > 1 else "0.1.0"

REQUIRED_BINS = [
    "orbital",
    "orbi",
    "orbi-py",
    "orbi-aot",
    "orbi-linux-arm64",
    "orbi-linux-x86_64",
    "orbi-linux-i386",
    "orbi-win64",
    "orbi-win-arm64",
    "orbi-win32",
    "LICENSE.blink",
]

SRC_FILES = [
    "docker_sock_daemon.py",
    "orbi_ops.py",
    "secret_proxy.py",
    "hvf.entitlements",
]

CUDA_DRIVERS = [
    "libcuda.so.1",
    "libcuda-amd64.so.1",
]

TOP_DOCS = [
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "README.md",
]


def main():
    subprocess.run([sys.executable, os.path.join(ROOT, "build.py")], check=True)

    dist_dir = os.path.join(ROOT, "dist")
    os.makedirs(dist_dir, exist_ok=True)
    archive_name = f"orbital-{VERSION}-darwin-arm64.tar.gz"
    archive_path = os.path.join(dist_dir, archive_name)

    with tempfile.TemporaryDirectory() as td:
        stage = os.path.join(td, f"orbital-{VERSION}")
        os.makedirs(os.path.join(stage, "bin"), exist_ok=True)
        os.makedirs(os.path.join(stage, "src"), exist_ok=True)
        os.makedirs(os.path.join(stage, "build"), exist_ok=True)

        for b in REQUIRED_BINS:
            src = os.path.join(ROOT, "bin", b)
            if not os.path.exists(src):
                sys.exit(f"[package] missing required artifact: {src}")
            shutil.copy2(src, os.path.join(stage, "bin", b))

        for s in SRC_FILES:
            shutil.copy2(os.path.join(ROOT, "src", s), os.path.join(stage, "src", s))

        for c in CUDA_DRIVERS:
            cp = os.path.join(ROOT, "build", c)
            if os.path.exists(cp):
                shutil.copy2(cp, os.path.join(stage, "build", c))

        for d in TOP_DOCS:
            shutil.copy2(os.path.join(ROOT, d), os.path.join(stage, d))

        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(stage, arcname=f"orbital-{VERSION}")

    sha = hashlib.sha256(open(archive_path, "rb").read()).hexdigest()
    sz_mb = os.path.getsize(archive_path) / (1024 * 1024)
    print(f"[package] Created {archive_path} ({sz_mb:.2f} MiB)")
    print(f"[package] SHA256={sha}")


if __name__ == "__main__":
    main()
