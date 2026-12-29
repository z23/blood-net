#!/usr/bin/env python3
"""Fail CI if any I/O wait loop passes an unadjusted fixed timeout instead of a cumulative deadline.

Passing a fixed `timeout_ns` / `timeout_ms` directly into `read_stdout_within`, `read_within`,
`Poll.wait`, or a framed read helper inside a `loop`/`while` resets the timer on every chunk or
interleaved message (a classic slowloris / trickle hang). This bug was previously fixed in
`pkg/tacacs/client.blood` (PR #4) and later recurred in `pkg/netconf/session.blood` (PR #11).

Fix: compute a single monotonic deadline before the loop (`let deadline_ns: u64 = std.perf.now_ns()
+ timeout_ns`) and pass the remaining time (`deadline_ns - now`) on every iteration.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "pkg"

# Calls inside a loop whose timeout argument must be derived from a remaining deadline,
# never an unadjusted `timeout_ns` / `timeout_ms` / `s.timeout_ns` / `options.timeout_ms`.
FIXED_TIMEOUT_CALL_OPEN_RE = re.compile(
    r"\b(read_stdout_within|read_within|read_fd_within|read_framed_msg|pty_read_within|"
    r"wait_readable_ns|wait_readable|wait_fd_ns|wait_on_poller|Poll\.wait)\s*\("
)

# Matches an unadjusted fixed timeout argument like `timeout_ns`, `s.timeout_ns`,
# `.Some(timeout_ns)`, or `timeout_ns.to_i64()`.
UNADJUSTED_TIMEOUT_ARG_RE = re.compile(
    r"^(?:\.Some\s*\(\s*)?(?:[a-zA-Z_]\w*\.)*timeout(?:_ns|_ms)?(?:\.to_(?:u|i)(?:32|64)\(\s*\))?(?:\s*\))?$"
)

LOOP_KW_RE = re.compile(r"\b(?:loop|while)\b")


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


def find_loop_spans(code: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    loop_starts = {m.start() for m in LOOP_KW_RE.finditer(code)}
    brace_depth = 0
    paren_depth = 0
    pending_loop = False
    loop_stack: list[tuple[int, int]] = []

    for idx, ch in enumerate(code):
        if idx in loop_starts:
            pending_loop = True
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "{":
            brace_depth += 1
            if pending_loop and paren_depth == 0:
                loop_stack.append((brace_depth, idx))
                pending_loop = False
        elif ch == "}":
            if loop_stack and loop_stack[-1][0] == brace_depth:
                _, start_idx = loop_stack.pop()
                spans.append((start_idx, idx))
            brace_depth = max(0, brace_depth - 1)
        elif ch == ";" and pending_loop and paren_depth == 0:
            pending_loop = False
    return spans


def extract_balanced_args(code: str, open_paren_idx: int) -> str | None:
    depth = 0
    for idx in range(open_paren_idx, len(code)):
        ch = code[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : idx]
    return None


def split_args(arg_str: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in arg_str:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def check_file(path: pathlib.Path) -> list[str]:
    raw_text = path.read_text(encoding="utf-8")
    raw_lines = raw_text.splitlines()
    code = sanitize_code(raw_text)
    loop_spans = find_loop_spans(code)
    rel = path.relative_to(ROOT)
    errors: list[str] = []

    for m in FIXED_TIMEOUT_CALL_OPEN_RE.finditer(code):
        pos = m.start()
        if not any(start < pos < end for start, end in loop_spans):
            continue
        arg_str = extract_balanced_args(code, m.end() - 1)
        if arg_str is None:
            continue
        callee = m.group(1)
        lineno = raw_text.count("\n", 0, pos) + 1
        raw_line = raw_lines[lineno - 1]
        for arg in split_args(arg_str):
            if UNADJUSTED_TIMEOUT_ARG_RE.match(arg):
                errors.append(
                    f"{rel}:{lineno}: `{callee}` inside a loop passes unadjusted fixed "
                    f"timeout `{arg}` (resets timer on every chunk/iteration — slowloris hang).\n"
                    f"  line: {raw_line.strip()}\n"
                    f"  fix:  compute `let deadline_ns: u64 = std.u64.saturating_add(std.perf.now_ns(), timeout_ns)` "
                    f"before the loop and pass `deadline_ns - now` (failing `.Timeout` when `now >= deadline_ns`)."
                )

    return errors


def main() -> int:
    violations: list[str] = []
    for path in sorted(PKG_DIR.rglob("*.blood")):
        if path.name.endswith("_tests.blood"):
            continue
        violations.extend(check_file(path))

    if violations:
        print(f"check_cumulative_deadlines: found {len(violations)} violation(s):\n", file=sys.stderr)
        for v in violations:
            print(v, file=sys.stderr)
            print(file=sys.stderr)
        return 1

    print("ok: check_cumulative_deadlines (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
