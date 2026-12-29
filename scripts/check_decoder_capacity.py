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
    r"^[ \t]*(?:pub\s+|priv\s+)?fn\s+(?:[A-Za-z_]\w*\.)?((?:decode|parse|read)_\w*)\s*\(",
    re.MULTILINE,
)
WITH_CAP_RE = re.compile(r"\bVec\.with_capacity\s*\(([^)]+)\)")
SIMPLE_VAR_RE = re.compile(r"^([a-zA-Z_]\w*)(?:\.to_u64\(\))?$")
INT_LIT_RE = re.compile(r"^\d+(?:u64|usize)?$")


def sanitize_code(text: str) -> str:
    """Replace comments and string/char literal interiors with spaces, preserving offsets & newlines."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_str = False
    in_char = False
    in_line_comment = False
    escaped = False
    while i < n:
        ch = text[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if escaped:
            escaped = False
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if (in_str or in_char) and ch == "\\":
            escaped = True
            out.append(" ")
            i += 1
            continue
        if not in_char and ch == '"':
            in_str = not in_str
            out.append(" ")
            i += 1
            continue
        if not in_str and ch == "'":
            in_char = not in_char
            out.append(" ")
            i += 1
            continue
        if not in_str and not in_char and ch == "/" and i + 1 < n and text[i + 1] == "/":
            in_line_comment = True
            out.append(" ")
            i += 1
            continue
        if in_str or in_char:
            out.append("\n" if ch == "\n" else " ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def find_fn_body_span(code: str, fn_open_paren: int) -> tuple[int, int] | None:
    """Find `(body_open_brace, body_close_brace)` for a function, skipping `needs {...}` / `fails {...}`."""
    n = len(code)
    # 1. Advance past the parameter list `(...)`.
    pdepth = 0
    i = fn_open_paren
    while i < n:
        ch = code[i]
        if ch == "(":
            pdepth += 1
        elif ch == ")":
            pdepth -= 1
            if pdepth == 0:
                i += 1
                break
        i += 1
    else:
        return None

    # 2. Scan signature tail until the body `{`, skipping `needs { ... }` and `fails { ... }` clauses.
    while i < n:
        ch = code[i]
        if ch == ";" or ch == "}":
            # Declaration without a body (e.g. inside a `service` definition).
            return None
        if code.startswith("needs", i) or code.startswith("fails", i):
            kw_len = 5
            before_ok = i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")
            after_ok = i + kw_len >= n or not (code[i + kw_len].isalnum() or code[i + kw_len] == "_")
            if before_ok and after_ok:
                j = i + kw_len
                while j < n and code[j].isspace():
                    j += 1
                if j < n and code[j] == "{":
                    bdepth = 0
                    while j < n:
                        if code[j] == "{":
                            bdepth += 1
                        elif code[j] == "}":
                            bdepth -= 1
                            if bdepth == 0:
                                j += 1
                                break
                        j += 1
                    i = j
                    continue
        if ch == "{":
            body_start = i
            bdepth = 0
            while i < n:
                if code[i] == "{":
                    bdepth += 1
                elif code[i] == "}":
                    bdepth -= 1
                    if bdepth == 0:
                        return (body_start, i)
                i += 1
            return None
        i += 1
    return None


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
    raw_text = path.read_text(encoding="utf-8")
    raw_lines = raw_text.splitlines()
    code = sanitize_code(raw_text)
    rel = path.relative_to(ROOT)
    errors: list[str] = []

    for m_fn in FN_START_RE.finditer(code):
        fn_name = m_fn.group(1)
        span = find_fn_body_span(code, m_fn.end() - 1)
        if span is None:
            continue
        body_start, body_end = span
        fn_sig_and_body = code[m_fn.start() : body_end]
        sig_prefix_len = body_start - m_fn.start()
        body_code = code[body_start:body_end]

        for m_cap in WITH_CAP_RE.finditer(body_code):
            arg = m_cap.group(1).strip()
            if expr_is_inherently_bounded(arg):
                continue
            m_var = SIMPLE_VAR_RE.match(arg)
            if not m_var:
                continue
            var = m_var.group(1)
            abs_pos = body_start + m_cap.start()
            lineno = raw_text.count("\n", 0, abs_pos) + 1
            prior = fn_sig_and_body[: sig_prefix_len + m_cap.start()]
            if not var_checked_before(var, prior):
                raw_line = raw_lines[lineno - 1]
                errors.append(
                    f"{rel}:{lineno}: decoder `{fn_name}` calls `Vec.with_capacity({arg})` "
                    f"without first bounding `{var}` against remaining wire bytes (OOM amplification DoS).\n"
                    f"  line: {raw_line.strip()}\n"
                    f"  fix:  reject truncated counts before pre-allocating, e.g. "
                    f"`if {var} > (buf.len() - offset) / MIN_ELEM_BYTES {{ fail .Truncated }}`, "
                    f"or clamp via `capped_cap({var}, rem, MIN_ELEM_BYTES)`."
                )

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
