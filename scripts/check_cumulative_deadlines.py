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
FIXED_TIMEOUT_CALL_RE = re.compile(
    r"\b(read_stdout_within|read_within|read_fd_within|read_framed_msg|"
    r"wait_readable_ns|wait_readable|wait_on_poller|Poll\.wait)\s*\(([^)]*)\)"
)

# Matches an unadjusted fixed timeout argument like `timeout_ns`, `s.timeout_ns`, `.Some(timeout_ns)`.
UNADJUSTED_TIMEOUT_ARG_RE = re.compile(
    r"^(?:\.Some\s*\(\s*)?(?:[a-zA-Z_]\w*\.)*timeout(?:_ns|_ms)?(?:\s*\))?$"
)

LOOP_OPEN_RE = re.compile(r"\b(?:loop|while)\b")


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
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = path.relative_to(ROOT)
    errors: list[str] = []

    brace_depth = 0
    loop_depths: list[int] = []
    pending_loop = False

    for lineno, raw_line in enumerate(lines, 1):
        code = strip_comment(raw_line)
        if LOOP_OPEN_RE.search(code):
            pending_loop = True

        # Check calls on this line if we are inside a loop (or on the loop header line).
        if loop_depths:
            for m in FIXED_TIMEOUT_CALL_RE.finditer(code):
                callee = m.group(1)
                args = split_args(m.group(2))
                for arg in args:
                    if UNADJUSTED_TIMEOUT_ARG_RE.match(arg):
                        errors.append(
                            f"{rel}:{lineno}: `{callee}` inside a loop passes unadjusted fixed "
                            f"timeout `{arg}` (resets timer on every chunk/iteration — slowloris hang).\n"
                            f"  line: {raw_line.strip()}\n"
                            f"  fix:  compute `let deadline_ns: u64 = std.perf.now_ns() + timeout_ns` "
                            f"before the loop and pass `deadline_ns - now` (failing `.Timeout` when `now >= deadline_ns`)."
                        )

        for ch in code:
            if ch == "{":
                brace_depth += 1
                if pending_loop:
                    loop_depths.append(brace_depth)
                    pending_loop = False
            elif ch == "}":
                if loop_depths and loop_depths[-1] == brace_depth:
                    loop_depths.pop()
                brace_depth = max(0, brace_depth - 1)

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
