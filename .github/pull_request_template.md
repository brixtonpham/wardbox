<!-- Title: a Conventional Commit, e.g. "fix(sync): retry IMAP IDLE after timeout".
     It becomes the squash commit title on main. -->

## What and why

<!-- What changes, and the problem it solves. -->

## Verification

<!-- How you proved it through the real interface (CLI, MCP, HTTP, studio UI).
     Show before and after output for behavior changes. -->

```text
```

## Checklist

- [ ] `mise run check` passes (fmt, clippy `-D warnings`, tests)
- [ ] `mise run guard` passes (attribution, secrets, `okf validate .okf --strict`)
- [ ] `.okf/` and `AGENTS.md` updated in this PR when behavior or layout changed
- [ ] Version bump in `Cargo.toml` only when this PR is a release
