#!/usr/bin/env python3
"""Fail CI if any platform C11 FFI shim relies on GNU inline assembly.

When downstream consumers depend on `blood-net` via `source: .Git`, Blood `0.0.30`+ compiles
fetched external `c_sources` with `-fno-gnu-inline-asm` (unlike local in-workspace `blood test`).
Pulling in Linux kernel headers such as `<linux/tcp.h>` or `<linux/if_packet.h>` transitively
includes `<asm/swab.h>` (`__asm__("bswapl ...")`) and breaks external builds on x86_64 Linux.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "pkg"


def applicable_for_host(path: pathlib.Path) -> bool:
    name = path.name
    if "windows" in name:
        return sys.platform == "win32"
    if "darwin" in name:
        return sys.platform == "darwin"
    if "linux" in name:
        return sys.platform.startswith("linux")
    return sys.platform.startswith("linux") or sys.platform == "darwin"


def main() -> int:
    cc = shutil.which("clang") or shutil.which("clang-19") or shutil.which("clang-18")
    if not cc:
        print("error: clang not found in PATH", file=sys.stderr)
        return 1

    c_files = sorted(p for p in PKG_DIR.rglob("*.c") if applicable_for_host(p))
    if not c_files:
        print("ok: 0 applicable C files on host")
        return 0

    failures = 0
    for c_file in c_files:
        rel = c_file.relative_to(ROOT)
        cmd = [
            cc,
            "-std=c11",
            "-fno-gnu-inline-asm",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            f"-I{c_file.parent}",
            "-fsyntax-only",
            str(c_file),
        ]
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode != 0:
            failures += 1
            print(f"FAIL: {rel} failed under -fno-gnu-inline-asm:", file=sys.stderr)
            sys.stderr.write(proc.stderr)

    if failures:
        print(f"error: {failures} C shim(s) failed -fno-gnu-inline-asm check", file=sys.stderr)
        return 1

    print(f"ok: {len(c_files)} C shim(s) verified with -fno-gnu-inline-asm")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
