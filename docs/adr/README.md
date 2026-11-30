# Architecture Decision Records

Each ADR records one decision that shapes how RPM2AppImage builds or runs applications: the
problem, what was decided, and what follows from it. ADRs are not rewritten when things change;
a new ADR supersedes the old one and both stay here.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-stable-launch-path.md) | Run applications from a stable path, not the random AppImage mount | Accepted |

## Writing a new ADR

Copy the template below to `NNNN-short-title.md` (next free number), fill it in, add a row to the
table above, and link it from the README where the decision matters.

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD
- Related: PRs, releases, issues

## Context
What problem we hit, with the evidence. Name the mechanism, not just the symptom.

## Decision
What we do now, and where it lives in the code.

## Consequences
What gets better, what it costs, what we must keep doing.

## Alternatives considered
What else we looked at and why it was not chosen.
```
