#!/usr/bin/env python3
"""Unit tests for release.py action-tag selection.

Covers the ordering fix for the dual-tag-series bug: the action's real line is
v2, but the old script only minted v1.0.N, so a freshly cut v1.0.46 sorted below
the older v2.2.0 in semver and Dependabot walked consumers backward. The selector
must now pick the next version above the highest *semver* tag regardless of which
series it is on, and the floating-tag move must stay fast-forward-only.

CLI-free (temp git repos only) — safe to run in the static-checks job.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("release", SCRIPT_DIR / "release.py")
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


def _make_repo_with_tags(root: Path, tags: list[str]) -> Path:
    """origin (bare) + clone with one commit and `tags` pushed to origin.

    The last tag is annotated so ls-remote emits a peeled ``^{}`` ref and the
    parser's suffix stripping is exercised; the rest are lightweight.
    """
    origin = root / "origin.git"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
    work = root / "work"
    subprocess.run(["git", "clone", str(origin), str(work)], check=True, capture_output=True)
    _git(work, "config", "user.email", "t@example.com")
    _git(work, "config", "user.name", "Test")
    (work / "f").write_text("x")
    _git(work, "add", "f")
    _git(work, "commit", "-m", "init")
    _git(work, "branch", "-M", "main")
    _git(work, "push", "origin", "main")
    for i, t in enumerate(tags):
        if i == len(tags) - 1:
            _git(work, "tag", "-a", t, "-m", t)  # annotated → peeled ref
        else:
            _git(work, "tag", t)
    _git(work, "push", "origin", "--tags")
    return work


# --- test cases: (name, fn) ---

def t_picks_v2_line_over_v1_patch(root: Path) -> None:
    work = _make_repo_with_tags(root, ["v1.0.45", "v1.0.46", "v2.2.0", "v2.3.0"])
    got = release.next_action_version(work)
    assert got == "v2.3.1", f"expected v2.3.1, got {got}"


def t_pure_v1_series_still_increments(root: Path) -> None:
    work = _make_repo_with_tags(root, ["v1.0.44", "v1.0.45"])
    got = release.next_action_version(work)
    assert got == "v1.0.46", f"expected v1.0.46, got {got}"


def t_ignores_floating_and_nonsemver(root: Path) -> None:
    work = _make_repo_with_tags(root, ["v1", "v2", "v1.0.5", "v2.1.0"])
    got = release.next_action_version(work)
    assert got == "v2.1.1", f"expected v2.1.1 (v1/v2 floats ignored), got {got}"


def t_result_strictly_exceeds_max(root: Path) -> None:
    work = _make_repo_with_tags(root, ["v1.0.46", "v2.2.0", "v2.3.0"])
    versions = release.collect_semver_tags(work)
    m = release._SEMVER_TAG.fullmatch(release.next_action_version(work))
    nxt = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    assert nxt > max(versions), f"{nxt} must exceed max {max(versions)}"


def t_no_tags_raises(root: Path) -> None:
    origin = root / "origin.git"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
    work = root / "work"
    subprocess.run(["git", "clone", str(origin), str(work)], check=True, capture_output=True)
    _git(work, "config", "user.email", "t@example.com")
    _git(work, "config", "user.name", "Test")
    (work / "f").write_text("x")
    _git(work, "add", "f")
    _git(work, "commit", "-m", "init")
    _git(work, "branch", "-M", "main")
    _git(work, "push", "origin", "main")
    try:
        release.next_action_version(work)
    except release.ReleaseError:
        return
    raise AssertionError("expected ReleaseError when no vX.Y.Z tags exist")


def t_ancestor_guard_allows_ff_and_blocks_divergent(root: Path) -> None:
    work = root / "work"
    _git(root, "init", str(work))  # non-bare, no origin needed for this one
    _git(work, "config", "user.email", "t@example.com")
    _git(work, "config", "user.name", "Test")
    (work / "f").write_text("1")
    _git(work, "add", "f")
    _git(work, "commit", "-m", "c1")
    c1 = _git(work, "rev-parse", "HEAD")
    (work / "f").write_text("2")
    _git(work, "add", "f")
    _git(work, "commit", "-m", "c2")
    c2 = _git(work, "rev-parse", "HEAD")
    # sibling commit off c1 — diverges from c2 (neither is an ancestor of the other)
    _git(work, "checkout", "-q", "-b", "side", c1)
    (work / "g").write_text("z")
    _git(work, "add", "g")
    _git(work, "commit", "-m", "divergent")
    side = _git(work, "rev-parse", "HEAD")
    # fast-forward: tag at c1, move to descendant c2 → allowed
    _git(work, "tag", "vff", c1)
    release.verify_floating_ancestor(work, c2, "vff")  # must not raise
    # non-fast-forward: tag at c2, move to sibling side → refused
    _git(work, "tag", "vdiv", c2)
    try:
        release.verify_floating_ancestor(work, side, "vdiv")
    except release.ReleaseError:
        pass
    else:
        raise AssertionError("expected ReleaseError on non-fast-forward move")


def t_missing_tag_first_creation_ok(root: Path) -> None:
    work = root / "work"
    _git(root, "init", str(work))
    _git(work, "config", "user.email", "t@example.com")
    _git(work, "config", "user.name", "Test")
    (work / "f").write_text("1")
    _git(work, "add", "f")
    _git(work, "commit", "-m", "c1")
    head = _git(work, "rev-parse", "HEAD")
    release.verify_floating_ancestor(work, head, "v2")  # no v2 yet → no raise


TESTS = [
    ("picks v2 line over v1.0.x patch", t_picks_v2_line_over_v1_patch),
    ("pure v1 series still increments", t_pure_v1_series_still_increments),
    ("ignores floating/non-semver tags", t_ignores_floating_and_nonsemver),
    ("result strictly exceeds max", t_result_strictly_exceeds_max),
    ("no semver tags raises", t_no_tags_raises),
    ("ancestor guard: ff ok, divergent blocked", t_ancestor_guard_allows_ff_and_blocks_divergent),
    ("missing floating tag: first creation ok", t_missing_tag_first_creation_ok),
]


def main() -> int:
    failed = 0
    for name, fn in TESTS:
        with tempfile.TemporaryDirectory() as d:
            try:
                fn(Path(d))
                print(f"PASS  {name}")
            except Exception as e:  # noqa: BLE001 - test harness reports all
                failed += 1
                print(f"FAIL  {name}: {e}")
    print(f"\n{len(TESTS) - failed}/{len(TESTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
