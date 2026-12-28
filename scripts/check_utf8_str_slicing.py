#!/usr/bin/env python3
"""Fail CI if any pkg/**/*.blood file slices a `str`/`view str` with a fixed-width byte window.

In Blood, `s[a..b]` on a `str`/`view str` aborts the process with `blood trap: utf8_boundary`
whenever `a` or `b` lands inside a multi-byte UTF-8 code point. Fixed-width window slices such
as `s[i..i + n]` or `s[0..3]` on untrusted text (syslog, XML, CLI output) are a recurring source
of crash-on-UTF-8 bugs.

Fix: view the string as raw bytes (`let raw: [u8] = s`) and use `std.bytes.eq` or
`std.bytes.find` (which are SIMD-accelerated and never trap on UTF-8 boundaries).
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "pkg"

# Matches variable declarations or function parameters typed as `str` or `view str`.
STR_DECL_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*:\s*(?:view\s+)?str\b")

# Matches `var[start..end]` slice expressions.
SLICE_RE = re.compile(r"\b([a-zA-Z_]\w*)\[([^\[\]]+?)\.\.([^\[\]]+?)\]")

# Matches non-zero integer literal (e.g. `3`, `15`, `5u64`).
NONZERO_INT_RE = re.compile(r"^[1-9]\d*(?:u64|usize)?$")


def is_fixed_window_slice(start: str, end: str) -> bool:
    s = start.strip()
    e = end.strip()
    # Pattern 1: `s[0..N]` or `s[M..N]` with a non-zero integer literal end offset.
    if NONZERO_INT_RE.match(e):
        return True
    # Pattern 2: `s[pos..pos + k]` (byte-window starting at `pos` with width `k`).
    if re.match(rf"^{re.escape(s)}\s*\+\s*.+$", e):
        return True
    return False


def strip_comment(line: str) -> str:
    in_str = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx]
    return line


def check_file(path: pathlib.Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    str_vars: set[str] = set()
    for line in lines:
        code = strip_comment(line)
        for m in STR_DECL_RE.finditer(code):
            str_vars.add(m.group(1))

    errors: list[str] = []
    rel = path.relative_to(ROOT)
    for lineno, raw_line in enumerate(lines, 1):
        code = strip_comment(raw_line)
        for m in SLICE_RE.finditer(code):
            var, start, end = m.group(1), m.group(2), m.group(3)
            if var not in str_vars:
                continue
            if is_fixed_window_slice(start, end):
                errors.append(
                    f"{rel}:{lineno}: unsafe byte-window `str` slice `{var}[{start}..{end}]` "
                    f"can trap with `utf8_boundary` on multi-byte UTF-8 input.\n"
                    f"  line: {raw_line.strip()}\n"
                    f"  fix:  convert to `[u8]` (`let raw: [u8] = {var}`) and compare/search with "
                    f"`std.bytes.eq` or `std.bytes.find` instead of slicing `str`."
                )
    return errors


def main() -> int:
    violations: list[str] = []
    for path in sorted(PKG_DIR.rglob("*.blood")):
        if path.name.endswith("_tests.blood"):
            continue
        violations.extend(check_file(path))

    if violations:
        print(f"check_utf8_str_slicing: found {len(violations)} violation(s):\n", file=sys.stderr)
        for v in violations:
            print(v, file=sys.stderr)
            print(file=sys.stderr)
        return 1

    print("ok: check_utf8_str_slicing (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
