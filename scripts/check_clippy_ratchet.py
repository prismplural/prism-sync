#!/usr/bin/env python3
"""Ratchet for clippy lints that already have hits in the workspace.

`just lint` keeps clippy's default set fatal. The lints below each match a
bug this repository has shipped, but they fire on existing code, so turning
them on outright would mean hundreds of edits or allow attributes. Instead
this script runs clippy with them enabled, counts hits per lint and file, and
compares against scripts/clippy_ratchet_baseline.json:

* more hits than the baseline in any file fails;
* fewer hits prints a reminder to lower the baseline (run with --update).

Only library and binary targets are checked; test targets are left alone.

    python3 scripts/check_clippy_ratchet.py            # check
    python3 scripts/check_clippy_ratchet.py --update   # rewrite the baseline

Counts depend on the clippy version, so run this with the toolchain pinned
in CI (see .github/workflows/test.yml).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "scripts", "clippy_ratchet_baseline.json")

# lint -> the bug it would have caught
LINTS = {
    "clippy::large_futures": (
        "A ~70 KB future holding a post-quantum key inline overflowed the "
        "tokio stack on Android (cc3991c). Box the large value or the future. "
        "Threshold is in clippy.toml."
    ),
    "clippy::let_underscore_must_use": (
        "`let _ = fallible()` hid failed key refreshes and catch-ups "
        "(7fa84dd, 042d22a). Handle the error or log it."
    ),
    "clippy::unused_result_ok": (
        "`.ok();` discards an error without saying so (same class as above)."
    ),
    "clippy::cast_possible_truncation": (
        "Unchecked `as` casts on epochs, generations and lengths (70c51bf, "
        "8569aa2, 3f3233f). Use try_from."
    ),
    "clippy::cast_sign_loss": "See cast_possible_truncation.",
    "clippy::cast_possible_wrap": "See cast_possible_truncation.",
    "clippy::print_stdout": (
        "println!/eprintln! bypass tracing and panicked on iOS where stderr "
        "is closed (3623422, aa4e7ec)."
    ),
    "clippy::print_stderr": "See print_stdout.",
}


def run_clippy() -> dict[str, dict[str, int]]:
    command = ["cargo", "clippy", "--workspace", "--locked", "--message-format=json", "--"]
    for lint in LINTS:
        command += ["-W", lint]
    process = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=False)
    if process.returncode != 0:
        print("check_clippy_ratchet: cargo clippy failed to build the workspace", file=sys.stderr)
        sys.exit(process.returncode)

    seen = set()
    counts: dict[str, dict[str, int]] = {lint: {} for lint in LINTS}
    for line in process.stdout.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if record.get("reason") != "compiler-message":
            continue
        message = record["message"]
        code = (message.get("code") or {}).get("code")
        if code not in LINTS:
            continue
        span = next((s for s in message["spans"] if s.get("is_primary")), None)
        if span is None:
            continue
        path = span["file_name"].replace(os.sep, "/")
        key = (code, path, span["line_start"], span["column_start"])
        if key in seen:
            continue
        seen.add(key)
        counts[code][path] = counts[code].get(path, 0) + 1
    return {lint: dict(sorted(files.items())) for lint, files in counts.items()}


def main() -> int:
    counts = run_clippy()

    if "--update" in sys.argv[1:]:
        with open(BASELINE, "w", encoding="utf-8") as handle:
            json.dump(counts, handle, indent=2, sort_keys=True)
            handle.write("\n")
        total = sum(sum(files.values()) for files in counts.values())
        print(f"wrote {os.path.relpath(BASELINE, ROOT)} ({total} tolerated hits)")
        return 0

    with open(BASELINE, encoding="utf-8") as handle:
        baseline = json.load(handle)

    failed = False
    for lint, why in LINTS.items():
        allowed = baseline.get(lint, {})
        found = counts[lint]
        over = [
            f"  {path}: {count} found, {allowed.get(path, 0)} tolerated"
            for path, count in found.items()
            if count > allowed.get(path, 0)
        ]
        under = [
            f"  {path}: {found.get(path, 0)} found, {count} tolerated"
            for path, count in allowed.items()
            if found.get(path, 0) < count
        ]
        total = sum(found.values())
        if over:
            failed = True
            print(f"FAIL {lint} ({total} hits)")
            print(f"  why: {why}")
            print("\n".join(over))
            print(f"  see them with: cargo clippy --workspace -- -W {lint}")
        else:
            print(f"ok   {lint} ({total} tolerated hits)")
        if under:
            print("  fewer hits than the baseline; lower it with --update:")
            print("\n".join(under))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
