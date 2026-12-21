---
name: False-Positive Report
about: Report a Soundcheck gate finding that is wrong, so it can be tracked and suppressed
title: "[FALSE POSITIVE] <skill> @ <file>"
labels: false-positive
assignees: ""
---

## The finding

<!-- Paste the finding row from the PR check / summary, verbatim:
     | Severity | File:Line | Skill | Finding | Fix | -->

## Skill and file

<!-- The `skill` name and the `file` path exactly as the finding reported them.
     These two are what a suppression entry matches on. -->

- Skill:
- File:

## Why it is a false positive

<!-- What makes the finding wrong or inapplicable here? Be concrete: a guard that
     already exists, an assumption about the deployment the diff cannot show
     (e.g. a self-hosted runner), a pattern that is safe in this context. -->

## Does it recur?

<!-- One-off, or does the gate raise this shape repeatedly? Recurring class-level
     noise is usually better fixed in the skill than suppressed per-finding. -->

---

<!-- Maintainer action: if confirmed, add an entry to `.soundcheck/ignore.toml`.
     A suppressed finding still appears in the review output and the audit log —
     it just stops blocking the gate. See CLAUDE.md → "Suppressing false
     positives". For a recurring class, prefer tightening the skill. -->
