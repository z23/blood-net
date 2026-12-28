#!/usr/bin/env python3
"""Fail CI if any protocol decoder pre-allocates `Vec.with_capacity(wire_count)` without bounding it.

Pre-allocating a `Vec` directly from an untrusted wire count (such as a 16-bit DNS `qdcount` /
`ancount` or 32-bit sFlow `sample_count`) lets a tiny packet trigger multi-megabyte allocations
before decoding even fails `.Truncated` (OOM amplification DoS).

This class was previously hardened in `pkg/sflow/codec.blood` (PR #8) and missed in
`pkg/dns/codec.blood` (PR #5).

Fix: before `Vec.with_capacity(count)`, validate `count` against remaining wire bytes using
overflow-safe division (e.g. `if count > (packet.len() - offset) / MIN_ELEM_BYTES { fail .Truncated }`)
or clamp the initial capacity with a helper like `capped_cap(count, rem, MIN_ELEM_BYTES)`.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "pkg"

FN_START_RE = re.compile(
    r"^[ \t]*(?:pub\s+|priv\s+)?fn\s+(?:[A-Za-z_]\w*\.)?((?:decode|parse|read)_\w*)\s*\("
)
WITH_CAP_RE = re.compile(r"\bVec\.with_capacity\s*\(([^)]+)\)")
SIMPLE_VAR_RE = re.compile(r"^([a-zA-Z_]\w*)(?:\.to_u64\(\))?$")
INT_LIT_RE = re.compile(r"^\d+(?:u64|usize)?$")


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


def expr_is_inherently_bounded(expr: str) -> bool:
    e = expr.strip()
    if INT_LIT_RE.match(e):
        return True
    if "capped_cap(" in e or ".len()" in e or "-" in e:
        return True
    return False


def var_checked_before(var: str, body_before: str) -> bool:
    # Check for a prior guard comparing `var` (or a source variable it is directly subtracted from,
    # e.g. `let vlen: u64 = alen - 2`) against remaining bytes or a cap.
    candidates = [var]
    m_def = re.search(rf"\blet\s+{re.escape(var)}\b[^=\n]*=\s*([a-zA-Z_]\w*)\s*-\s*\d+", body_before)
    if m_def:
        candidates.append(m_def.group(1))

    for cand in candidates:
        v = re.escape(cand)
        patterns = [
            rf"\b(?:if|requires)\b[^\n{{]*\b{v}\b(?:\.to_u64\(\))?\s*(?:\*[^\n{{>]*)?(?:>|>=)",
            rf"\b(?:if|requires)\b[^\n{{]*(?:<|<=)[^\n{{]*\b{v}\b",
            rf"\b{v}\b\s*=\s*capped_cap\s*\(",
            rf"\b{v}\b\s*:\s*u64\s*=\s*if\b",
        ]
        if any(re.search(p, body_before) for p in patterns):
            return True
    return False


def check_file(path: pathlib.Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = path.relative_to(ROOT)
    errors: list[str] = []

    i = 0
    while i < len(lines):
        code = strip_comment(lines[i])
        m_fn = FN_START_RE.match(code)
        if not m_fn:
            i += 1
            continue

        fn_name = m_fn.group(1)
        fn_start = i
        # Walk until function body closes.
        brace_depth = 0
        saw_open = False
        j = i
        fn_lines: list[tuple[int, str, str]] = []
        while j < len(lines):
            c = strip_comment(lines[j])
            fn_lines.append((j + 1, lines[j], c))
            for ch in c:
                if ch == "{":
                    brace_depth += 1
                    saw_open = True
                elif ch == "}":
                    brace_depth -= 1
            j += 1
            if saw_open and brace_depth == 0:
                break

        seen_code: list[str] = []
        for lineno, raw_line, c in fn_lines:
            for m_cap in WITH_CAP_RE.finditer(c):
                arg = m_cap.group(1).strip()
                if expr_is_inherently_bounded(arg):
                    continue
                m_var = SIMPLE_VAR_RE.match(arg)
                if not m_var:
                    continue
                var = m_var.group(1)
                prior = "\n".join(seen_code)
                if not var_checked_before(var, prior):
                    errors.append(
                        f"{rel}:{lineno}: decoder `{fn_name}` calls `Vec.with_capacity({arg})` "
                        f"without first bounding `{var}` against remaining wire bytes (OOM amplification DoS).\n"
                        f"  line: {raw_line.strip()}\n"
                        f"  fix:  reject truncated counts before pre-allocating, e.g. "
                        f"`if {var} > (buf.len() - offset) / MIN_ELEM_BYTES {{ fail .Truncated }}`, "
                        f"or clamp via `capped_cap({var}, rem, MIN_ELEM_BYTES)`."
                    )
            seen_code.append(c)

        i = max(j, fn_start + 1)

    return errors


def main() -> int:
    violations: list[str] = []
    for path in sorted(PKG_DIR.rglob("*.blood")):
        if path.name.endswith("_tests.blood"):
            continue
        violations.extend(check_file(path))

    if violations:
        print(f"check_decoder_capacity: found {len(violations)} violation(s):\n", file=sys.stderr)
        for v in violations:
            print(v, file=sys.stderr)
            print(file=sys.stderr)
        return 1

    print("ok: check_decoder_capacity (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
