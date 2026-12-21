#!/usr/bin/env python3
"""Unit tests for the false-positive suppression ledger in
security-review-action.py.

The ledger (`.soundcheck/ignore.toml`) lets a maintainer mark a finding a
false positive. The properties that matter, all tested here:

1. A suppressed finding is moved out of the blocking set but kept on the
   record (apply_suppressions returns it in `suppressed`, not dropped).
2. An entry matches only its own skill+file (and optional `match` substring);
   it never blankets a different finding.
3. A malformed or expired entry suppresses nothing — the finding blocks
   (fail closed).
4. In diff mode the ledger is read from the BASE ref, never the working tree,
   so a PR cannot add an entry that silences its own finding.

Usage:
    python scripts/test-suppressions.py
"""
from __future__ import annotations

import importlib.util
import subprocess
import tempfile
from datetime import date, timedelta
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "security_review_action",
    Path(__file__).with_name("security-review-action.py"),
)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)
apply_suppressions = _MOD.apply_suppressions
load_suppressions = _MOD.load_suppressions
_load_suppression_text = _MOD._load_suppression_text

TODAY = date(2027, 1, 1)
FUTURE = (TODAY + timedelta(days=90)).isoformat()
PAST = (TODAY - timedelta(days=1)).isoformat()

FINDING = {
    "severity": "High", "file": "scripts/_claude_cli.py", "line": 65,
    "skill": "sensitive-disclosure",
    "finding": "SECRET_READ_DENY is a deny list; a self-hosted runner's "
               "credential directory is reachable.",
}


def _entry(**over) -> dict:
    base = {
        "skill": "sensitive-disclosure",
        "file": "scripts/_claude_cli.py",
        "reason": "Deny-list is the enforceable option here.",
        "expires": FUTURE,
    }
    base.update(over)
    return base


def _check(name: str, got, expected, failures: list[str]) -> None:
    if got != expected:
        failures.append(f"FAIL: {name} = {got!r}, expected {expected!r}")
        print(f"FAIL: {name} = {got!r}, expected {expected!r}")
    else:
        print(f"ok:   {name}")


def _apply(entries) -> tuple[int, int]:
    """Return (active_count, suppressed_count) for the single FINDING."""
    active, suppressed = apply_suppressions([FINDING], entries, TODAY)
    return len(active), len(suppressed)


def _test_matching(failures: list[str]) -> None:
    _check("exact skill+file suppresses", _apply([_entry()]), (0, 1), failures)
    _check("case-insensitive skill",
           _apply([_entry(skill="Sensitive-Disclosure")]), (0, 1), failures)
    _check("different file does not match",
           _apply([_entry(file="scripts/other.py")]), (1, 0), failures)
    _check("different skill does not match",
           _apply([_entry(skill="ssrf")]), (1, 0), failures)
    _check("match substring present narrows to a hit",
           _apply([_entry(match="self-hosted runner")]), (0, 1), failures)
    _check("match substring absent does not suppress",
           _apply([_entry(match="SQL injection")]), (1, 0), failures)


def _test_fail_closed(failures: list[str]) -> None:
    _check("expired entry does not suppress",
           _apply([_entry(expires=PAST)]), (1, 0), failures)
    _check("missing reason does not suppress",
           _apply([_entry(reason="")]), (1, 0), failures)
    _check("missing expires does not suppress",
           _apply([{k: v for k, v in _entry().items() if k != "expires"}]),
           (1, 0), failures)
    _check("unparseable expires does not suppress",
           _apply([_entry(expires="not-a-date")]), (1, 0), failures)
    _check("non-dict entry does not suppress",
           _apply(["just a string"]), (1, 0), failures)


def _test_record_kept(failures: list[str]) -> None:
    active, suppressed = apply_suppressions([FINDING], [_entry()], TODAY)
    ok = (not active and len(suppressed) == 1
          and suppressed[0].get("_suppressed_by", {}).get("expires") == FUTURE
          and suppressed[0]["finding"] == FINDING["finding"])
    _check("suppressed finding keeps its detail + reason", ok, True, failures)
    # The original finding is not mutated.
    _check("original finding untouched", "_suppressed_by" in FINDING, False,
           failures)


def _test_multiple_findings_order(failures: list[str]) -> None:
    other = {**FINDING, "file": "scripts/auto-review.py", "skill": "ssrf"}
    active, suppressed = apply_suppressions(
        [FINDING, other], [_entry()], TODAY)
    _check("only the matching finding is suppressed",
           (len(active), len(suppressed)), (1, 1), failures)
    _check("the surviving finding is the non-matching one",
           active[0]["skill"], "ssrf", failures)


def _test_base_ref_trust(failures: list[str]) -> None:
    """In diff mode the ledger comes from the base commit, not the working
    tree — a PR editing the file on its branch cannot change what is read."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        for cmd in (
            ["git", "init", "-q"],
            ["git", "config", "user.email", "t@t"],
            ["git", "config", "user.name", "t"],
        ):
            subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
        sc = repo / ".soundcheck"
        sc.mkdir()
        committed = 'title = "base"\n'
        (sc / "ignore.toml").write_text(committed)
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True,
                       capture_output=True)
        subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=repo,
                       check=True, capture_output=True)
        # Working-tree change a PR might make.
        (sc / "ignore.toml").write_text('title = "tampered by PR head"\n')
        from_base = _load_suppression_text(repo, "HEAD")
        _check("diff mode reads the committed ledger, not the working tree",
               from_base, committed, failures)
        # Non-diff mode (local --files/--full-repo) reads the working tree.
        from_tree = _load_suppression_text(repo, None)
        _check("non-diff mode reads the working tree",
               from_tree, 'title = "tampered by PR head"\n', failures)
        # Absent ledger -> no suppressions, no error.
        (sc / "ignore.toml").unlink()
        _check("absent ledger yields no suppressions",
               load_suppressions(repo, None), [], failures)


def _test_toml_parsing(failures: list[str]) -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / ".soundcheck").mkdir()
        ledger = repo / ".soundcheck" / "ignore.toml"
        ledger.write_text(
            f'[[suppress]]\nskill = "ssrf"\nfile = "a.py"\n'
            f'reason = "r"\nexpires = {FUTURE}\n'
        )
        entries = load_suppressions(repo, None)
        _check("valid TOML yields one entry", len(entries), 1, failures)
        ledger.write_text('[[suppress]\nbroken')
        _check("malformed TOML yields no entries (fail closed)",
               load_suppressions(repo, None), [], failures)


def main() -> int:
    failures: list[str] = []
    _test_matching(failures)
    _test_fail_closed(failures)
    _test_record_kept(failures)
    _test_multiple_findings_order(failures)
    _test_base_ref_trust(failures)
    _test_toml_parsing(failures)
    if failures:
        print(f"\n{len(failures)} failure(s)")
        return 1
    print("\nAll cases passed")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
