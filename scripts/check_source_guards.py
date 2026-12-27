#!/usr/bin/env python3
"""Source guards for code shapes that have already shipped bugs.

Each guard scans production Rust under crates/*/src for one textual pattern
that a past fix removed. Clippy cannot express these (or could only with
dozens of in-source allow attributes), so they live here as a ratchet:

* BASELINE holds the per-file count of matches that existed when the guard
  was added. They are tolerated, not endorsed.
* A file that gains matches fails the check.
* A file that drops below its baseline also fails, so the number can only
  move towards zero. Lower the baseline in the same change.

Test code is not scanned: `tests/`, `benches/`, `examples/`, the bench crate,
and everything after the first `#[cfg(test)]` in a file. Comment-only lines
are ignored.

Run from the repository root:

    python3 scripts/check_source_guards.py
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIR_PARTS = {"tests", "benches", "examples", "prism-sync-bench", "generated"}

SECRET_FIELD = re.compile(
    r"\b(mnemonic|password|passphrase|\w*secret\w*|\w*_token|epoch_keys?|dek|mek"
    r"|\w*private_key\w*|signing_key\w*)\s*:"
)
# Token-named fields that are identifiers, not credentials.
NOT_SECRET_FIELDS = {"log_token", "relay_log_token"}
SECURITY_FIELD = re.compile(
    r"timestamp|generation|epoch|version|_key|challenge|nonce|signature"
)
DERIVED_STRUCT = re.compile(
    r"#\[derive\(([^)]*)\)\]\s*(?:#\[[^\]]*\]\s*)*"
    r"pub(?:\([^)]*\))?\s+struct\s+(\w+)\s*\{([^}]*)\}"
)
SERDE_DEFAULT_FIELD = re.compile(
    r"#\[serde\(([^\]]*\bdefault\b[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*"
    r"pub(?:\([^)]*\))?\s+(\w+)\s*:"
)


def regex_guard(pattern: str):
    compiled = re.compile(pattern)

    def find(source: str) -> list[tuple[int, str]]:
        return [(m.start(), m.group(0)) for m in compiled.finditer(source)]

    return find


def debug_on_secret_struct(source: str) -> list[tuple[int, str]]:
    hits = []
    for m in DERIVED_STRUCT.finditer(source):
        if "Debug" not in m.group(1):
            continue
        fields = sorted(set(SECRET_FIELD.findall(m.group(3))) - NOT_SECRET_FIELDS)
        if fields:
            hits.append((m.start(), f"{m.group(2)} ({', '.join(fields)})"))
    return hits


def serde_default_on_security_field(source: str) -> list[tuple[int, str]]:
    return [
        (m.start(), m.group(2))
        for m in SERDE_DEFAULT_FIELD.finditer(source)
        if SECURITY_FIELD.search(m.group(2))
    ]


@dataclass
class Guard:
    name: str
    find: object
    why: str
    instead: str
    baseline: dict[str, int] = field(default_factory=dict)


GUARDS = [
    Guard(
        name="timestamps are stored fixed-width",
        find=regex_guard(r"\.to_rfc3339\(\)"),
        why=(
            "to_rfc3339() drops trailing zero fractional digits, so stored "
            "timestamps have varying width and SQL text ordering no longer "
            "matches time ordering. Push order diverged across devices (23d3c37)."
        ),
        instead="Use to_rfc3339_opts(SecondsFormat::Micros, true).",
        baseline={
            "crates/prism-sync-core/src/debug_log.rs": 1,
            "crates/prism-sync-core/src/storage/rusqlite_storage.rs": 28,
        },
    ),
    Guard(
        name="relay write transactions take the write lock up front",
        find=regex_guard(r"\.unchecked_transaction\("),
        why=(
            "unchecked_transaction() is DEFERRED: a read followed by a write "
            "inside it can be raced by another writer. Quota and prune checks "
            "were bypassed that way (f0e6b54, a3ee02b)."
        ),
        instead=(
            "Use Transaction::new_unchecked(conn, TransactionBehavior::Immediate)."
        ),
        baseline={
            "crates/prism-sync-relay/src/db.rs": 6,
            "crates/prism-sync-relay/src/routes/devices.rs": 2,
            "crates/prism-sync-relay/src/routes/register.rs": 1,
        },
    ),
    Guard(
        name="epoch key storage names are built in one place",
        find=regex_guard(r'format!\(\s*"epoch_key_'),
        why=(
            "Every entry point that rebuilt the epoch_key_N name by hand had to "
            "agree on encoding and remember to restore the keys. Several did "
            "not, which broke pairing and stalled sync after a rotation "
            "(5465078, c522466, a2fec84)."
        ),
        instead="Call the shared epoch-key helper instead of formatting the name.",
        baseline={
            "crates/prism-sync-core/src/client.rs": 2,
            "crates/prism-sync-core/src/recovery.rs": 3,
        },
    ),
    Guard(
        name="device status is not compared as a string literal",
        find=regex_guard(r'\.status\s*[!=]=\s*"'),
        why=(
            'Comparing status to "active" by hand let auto-revoked devices keep '
            "counting as active (3fefbca, 1044886)."
        ),
        instead="Match on a status enum, or use a shared is_active helper.",
        baseline={
            "crates/prism-sync-core/src/client.rs": 12,
            "crates/prism-sync-core/src/device_registry.rs": 19,
            "crates/prism-sync-core/src/engine/mod.rs": 4,
            "crates/prism-sync-core/src/epoch.rs": 3,
            "crates/prism-sync-core/src/sync_service.rs": 1,
            "crates/prism-sync-relay/src/routes/devices.rs": 4,
            "crates/prism-sync-relay/src/routes/mod.rs": 1,
            "crates/prism-sync-relay/src/routes/register.rs": 6,
            "crates/prism-sync-relay/src/routes/session.rs": 1,
            "crates/prism-sync-relay/src/routes/sync.rs": 1,
        },
    ),
    Guard(
        name="errors are not classified by message text",
        find=regex_guard(r'\b(?:message|body|msg|text)\.contains\(\s*"'),
        why=(
            "Recovery paths keyed on error wording stop working when the wording "
            "or the error variant changes (73f7b0d, 5f00754)."
        ),
        instead="Add a structured error variant or code and match on that.",
        baseline={
            "crates/prism-sync-core/src/epoch.rs": 2,
            "crates/prism-sync-core/src/relay/server_relay.rs": 1,
        },
    ),
    Guard(
        name="loopback URLs are recognised by host, not by prefix",
        find=regex_guard(r'starts_with\(\s*"(?:http|ws)://(?:localhost|127\.0\.0\.1)'),
        why=(
            'starts_with("http://localhost") also accepts '
            "http://localhost.evil.com, which permits plaintext to a remote "
            "host (fee3376)."
        ),
        instead="Parse the URL and compare the host, as the FFI layer does.",
    ),
    Guard(
        name="structs holding secrets do not derive Debug",
        find=debug_on_secret_struct,
        why=(
            "A derived Debug prints every field, so one {:?} in a log line "
            "leaks the mnemonic, keys or tokens (244c66d, 6bd0ec0)."
        ),
        instead="Write a Debug impl that redacts the secret fields.",
    ),
    Guard(
        name="security-relevant wire fields are not silently defaulted",
        find=serde_default_on_security_field,
        why=(
            "#[serde(default)] turns a missing timestamp, generation, epoch or "
            "key into 0 or None, which can skip a freshness or version check. "
            "Flagged by the 2026-07 crypto hardening review."
        ),
        instead=(
            "Make the field required, or handle absence explicitly and fail closed."
        ),
        baseline={
            "crates/prism-sync-core/src/bootstrap/pairing_models.rs": 1,
            "crates/prism-sync-core/src/pairing/models.rs": 10,
            "crates/prism-sync-core/src/relay/traits.rs": 10,
            "crates/prism-sync-core/src/storage/snapshot_format.rs": 2,
            "crates/prism-sync-crypto/src/pq/continuity_proof.rs": 1,
            "crates/prism-sync-relay/src/routes/devices.rs": 1,
        },
    ),
]


def production_source(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    cut = source.find("#[cfg(test)]")
    if cut >= 0:
        source = source[:cut]
    return "\n".join(
        "" if line.lstrip().startswith("//") else line for line in source.split("\n")
    )


def production_files() -> list[str]:
    files = []
    for directory, _, names in os.walk(os.path.join(ROOT, "crates")):
        relative = os.path.relpath(directory, ROOT).replace(os.sep, "/")
        parts = relative.split("/")
        if "src" not in parts or SKIP_DIR_PARTS.intersection(parts):
            continue
        files.extend(
            f"{relative}/{name}" for name in sorted(names) if name.endswith(".rs")
        )
    return sorted(files)


def main() -> int:
    sources = {path: production_source(os.path.join(ROOT, path)) for path in production_files()}
    if not sources:
        print("check_source_guards: no Rust sources found under crates/", file=sys.stderr)
        return 2

    failed = False
    for guard in GUARDS:
        problems = []
        for path, source in sources.items():
            hits = guard.find(source)
            allowed = guard.baseline.get(path, 0)
            if len(hits) > allowed:
                where = ", ".join(
                    f"line {source.count(chr(10), 0, start) + 1}: {text.strip()}"
                    for start, text in hits
                )
                problems.append(f"  {path}: {len(hits)} found, {allowed} tolerated ({where})")
            elif len(hits) < allowed:
                problems.append(
                    f"  {path}: {len(hits)} found, {allowed} tolerated - "
                    "lower the baseline in scripts/check_source_guards.py"
                )
        for path in guard.baseline:
            if path not in sources:
                problems.append(f"  {path}: baseline entry for a file that no longer exists")
        if problems:
            failed = True
            print(f"FAIL {guard.name}")
            print(f"  why: {guard.why}")
            print(f"  instead: {guard.instead}")
            print("\n".join(problems))
        else:
            print(f"ok   {guard.name}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
