#!/usr/bin/env python3
"""Unit tests for release.py's next soundcheck-action tag.

The next tag must sort above every existing vMAJOR.MINOR.PATCH tag, on any
line, because Dependabot upgrades a SHA pin to whichever tag sorts highest:
a v1.0.N release cut while v2.2.0 exists reads as older than v2.2.0, so
Dependabot "upgrades" consumers to the older v2.2.0 commit.

Usage:
    python scripts/test-release-version.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "release", Path(__file__).with_name("release.py"),
)
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)
next_version = _MOD.next_version
ReleaseError = _MOD.ReleaseError


def _check(name: str, got: object, want: object, failures: list[str]) -> None:
    if got == want:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}: got {got!r}, want {want!r}")
        failures.append(name)


def main() -> int:
    failures: list[str] = []
    _check("tags above the highest line, not the v1.0 line",
           next_version(["v1.0.46", "v1.0.45", "v2.2.0", "v2.1.3"]), "v2.2.1", failures)
    _check("compares numerically, not as text",
           next_version(["v2.9.0", "v2.10.0"]), "v2.10.1", failures)
    _check("ignores floating and non-semver tags",
           next_version(["v1", "v2", "latest", "v2.3.0-rc1", "v2.3.0"]), "v2.3.1", failures)
    _check("tolerates surrounding whitespace",
           next_version([" v2.3.0\n"]), "v2.3.1", failures)
    _check("duplicates from local and remote lists",
           next_version(["v2.3.0", "v2.3.0"]), "v2.3.1", failures)
    try:
        next_version(["v1", "main"])
        failures.append("no semver tags raises")
        print("FAIL no semver tags raises: returned")
    except ReleaseError:
        print("PASS no semver tags raises")
    if failures:
        print(f"\n{len(failures)} failure(s)")
        return 1
    print("\nAll cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
