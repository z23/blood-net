#!/usr/bin/env python3
"""Fail CI if any pkg/**/*.blood file reimplements `std.bytes.Bytes.consume`.

Across PRs #3-#11, an identical 7-line manual byte-by-byte shift loop (`slice_mut` +
`for i in 0..rem { dst[i] = dst[count + i] }` + `truncate`) was copy-pasted across 8 packages
instead of calling `std.bytes.Bytes.consume(mut b, count)`.

`Bytes.consume` drops full buffers in O(1), shifts tails with native `copy_within` (`memmove`),
and traps on out-of-bounds `count > len` framing bugs instead of silently clearing the buffer.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "pkg"

# Detects a function body taking `mut <b: std.bytes.Bytes>` that manually shifts bytes down and truncates,
# or any manual shift-front loop over `slice_mut` + `dst[i] = dst[... + i]` / `dst[i + ...]` + `.truncate(`.
MANUAL_SHIFT_RE = re.compile(
    r"(\w+)\.slice_mut\s*\([^)]*\)[\s\S]{0,240}?"
    r"\[([a-zA-Z_]\w*)\]\s*=\s*\w+\[(?:[^\]]*\+\s*\2|\2\s*\+[^\]]*)\][\s\S]{0,160}?"
    r"\1\.truncate\s*\(",
    re.MULTILINE,
)

HELPER_NAME_RE = re.compile(
    r"^[ \t]*(?:pub\s+|priv\s+)?fn\s+(?:shift|consume)_front\w*\s*\([^)]*std\.bytes\.Bytes",
    re.MULTILINE,
)


def check_file(path: pathlib.Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT)
    seen_lines: set[int] = set()
    errors: list[str] = []

    for pattern, label in (
        (HELPER_NAME_RE, "duplicated `Bytes` front-shift helper"),
        (MANUAL_SHIFT_RE, "manual byte-by-byte `Bytes` front-shift loop"),
    ):
        for m in pattern.finditer(text):
            lineno = text.count("\n", 0, m.start()) + 1
            if any(abs(lineno - prev) <= 8 for prev in seen_lines):
                continue
            seen_lines.add(lineno)
            first_line = text.splitlines()[lineno - 1].strip()
            errors.append(
                f"{rel}:{lineno}: {label} reimplements `std.bytes.Bytes.consume`.\n"
                f"  line: {first_line}\n"
                f"  fix:  delete the manual shift loop and call `buf.consume(count)` "
                f"(`std.bytes.Bytes.consume`)."
            )
    return errors


def main() -> int:
    violations: list[str] = []
    for path in sorted(PKG_DIR.rglob("*.blood")):
        if path.name.endswith("_tests.blood"):
            continue
        violations.extend(check_file(path))

    if violations:
        print(f"check_bytes_consume: found {len(violations)} violation(s):\n", file=sys.stderr)
        for v in violations:
            print(v, file=sys.stderr)
            print(file=sys.stderr)
        return 1

    print("ok: check_bytes_consume (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
