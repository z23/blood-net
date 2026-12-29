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

# Matches function definitions to scope local `str` variable tracking per function.
FN_START_RE = re.compile(r"^[ \t]*(?:pub\s+|priv\s+)?fn\b")
TOP_DECL_RE = re.compile(r"^[ \t]*(?:pub\s+|priv\s+)?(?:linear\s+|shareable\s+)?(?:struct|enum|service|layer|const|type)\b")
CONST_STR_RE = re.compile(r"\bconst\s+([a-zA-Z_]\w*)\s*:\s*(?:view\s+)?str\b")

# Matches variable declarations or function parameters typed as `str` or `view str`.
STR_DECL_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*:\s*(?:view\s+)?str\b")

# Matches tuple declarations like `let (scheme, rest): (Scheme, view str) = ...`.
TUPLE_DECL_RE = re.compile(r"\blet\s*\(([^)]+)\)\s*:\s*\(([^)]+)\)")

# Matches `var[start..end]` slice expressions.
SLICE_RE = re.compile(r"\b([a-zA-Z_]\w*)\[([^\[\]]+?)\.\.([^\[\]]+?)\]")

# Matches non-zero integer literal (e.g. `3`, `15`, `5u64`).
NONZERO_INT_RE = re.compile(r"^[1-9]\d*(?:u64|usize)?$")

IDENT_RE = re.compile(r"^[a-zA-Z_]\w*$")


def strip_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        s = s[1:-1].strip()
    return s


def is_fixed_window_slice(start: str, end: str) -> bool:
    s = strip_parens(start)
    e = strip_parens(end)
    # Pattern 1: `s[0..N]` or `s[M..N]` with a non-zero integer literal end offset.
    if NONZERO_INT_RE.match(e):
        return True
    # Pattern 2: `s[pos..pos + k]`, `s[pos..(pos + k)]`, or `s[pos..k + pos]`.
    if re.match(rf"^{re.escape(s)}\s*\+\s*.+$", e):
        return True
    if IDENT_RE.match(s) and re.match(rf"^.+?\+\s*{re.escape(s)}$", e):
        return True
    return False


def strip_comments_and_strings(line: str) -> str:
    out: list[str] = []
    in_str = False
    in_char = False
    escaped = False
    i = 0
    while i < len(line):
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if (in_str or in_char) and ch == "\\":
            escaped = True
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
        if not in_str and not in_char and ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        out.append(" " if (in_str or in_char) else ch)
        i += 1
    return "".join(out)


def collect_str_vars(code: str) -> set[str]:
    found: set[str] = set()
    for m in STR_DECL_RE.finditer(code):
        found.add(m.group(1))
    for m in TUPLE_DECL_RE.finditer(code):
        names = [n.strip() for n in m.group(1).split(",")]
        types = [t.strip() for t in m.group(2).split(",")]
        if len(names) == len(types):
            for name, ty in zip(names, types):
                if IDENT_RE.match(name) and re.match(r"^(?:view\s+)?str$", ty):
                    found.add(name)
    return found


def check_file(path: pathlib.Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    global_str_vars: set[str] = set()
    fn_str_vars: set[str] = set()
    in_fn = False

    errors: list[str] = []
    rel = path.relative_to(ROOT)
    for lineno, raw_line in enumerate(lines, 1):
        code = strip_comments_and_strings(raw_line)
        if FN_START_RE.match(code):
            in_fn = True
            fn_str_vars = set()
        elif TOP_DECL_RE.match(code):
            in_fn = False
            fn_str_vars = set()

        if in_fn:
            fn_str_vars.update(collect_str_vars(code))
        else:
            for m in CONST_STR_RE.finditer(code):
                global_str_vars.add(m.group(1))

        active_vars = global_str_vars | fn_str_vars
        for m in SLICE_RE.finditer(code):
            var, start, end = m.group(1), m.group(2), m.group(3)
            if var not in active_vars:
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
