---
type: Decision
title: Squash Auto-Merge PR Flow with Fan-In Required Checks and Tag-on-Bump Releases
description: main changes only through squash-merged PRs gated by two required checks (aggregate, guard); a merged Cargo.toml version bump tags and publishes the release with no manual step.
tags:
  - decision
  - ci
  - release
  - workflow
keywords:
  - branch protection
  - ruleset
  - auto-merge
  - squash merge
  - required status checks
  - aggregate
  - guard
  - gitleaks
  - attribution
  - dependabot
  - release
  - tag
  - conventional commits
covers:
  - .github/**
  - scripts/attribution-guard.sh
  - mise.toml
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T09:40:00Z'
sources:
  - id: omh-workflows
    resource: https://github.com/rlaope/oh-my-hermes/tree/main/.github/workflows
    title: oh-my-hermes CI, identifier guard and Cut Release workflows
  - id: omh-ruleset
    resource: https://github.com/rlaope/oh-my-hermes/rules
    title: 'oh-my-hermes ruleset "main: merge only on green aggregate and DCO"'
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository rules and workflow
---

# Context

wardbox had CI and a tag-triggered release, but `main` was unprotected, merges were manual, and a release needed a hand-pushed tag. `rlaope/oh-my-hermes` runs a large Python and Tauri repo through one fan-in `aggregate` job plus DCO as the only required checks, a fail-closed identifier guard on every tracked file, SHA-pinned actions with weekly Dependabot, and a release path in which a tag made with `GITHUB_TOKEN` dispatches the distribution workflow explicitly.[^omh-workflows][^omh-ruleset]

# Decision

1. **Ruleset on `main`** ("main: merge only on green aggregate and guard"): block deletion and force pushes; require the `aggregate` and `guard` checks from GitHub Actions only; no review requirement (solo maintainer); not strict, so a PR need not be rebased on every merge; repository admins may bypass only through a PR merge, never by a direct push.[^wardbox-agents]
2. **Repository settings**: squash merge only, squash title from the PR title and message from the PR body, auto-merge on, head branch deleted on merge, "update branch" button on.
3. **`aggregate`** (`ci.yml`) fans in every CI job with `if: always()`, so adding or renaming a job never touches the ruleset. Tests run with `--locked`.
4. **`guard`** (`guard.yml`) runs apart from CI, so a PR title or body edit re-runs only the cheap checks: AI attribution in tracked files, commit messages and PR text (`scripts/attribution-guard.sh`), a full-history `gitleaks` scan, and `okf validate .okf --strict`. `gitleaks` and `okf` are release binaries pinned by version and SHA-256, so no paid action or license is needed.
5. **Auto-merge**: the author enables it (`mise run pr`, which runs `gh pr merge --auto --squash --delete-branch`). Dependabot patch and minor updates enable it from `dependabot-automerge.yml`; majors wait for a person.
6. **Release on bump**: a `release/vX.Y.Z` PR changes `Cargo.toml`. After the merge, `tag-release.yml` tags the commit and dispatches `release.yml`, because a tag pushed with `GITHUB_TOKEN` starts no workflow. `release.yml` refuses a tag that is not `vX.Y.Z`, not on `main`, or not equal to the crate version.
7. **Pinning**: every action is pinned to a commit SHA with its tag in a comment; Dependabot groups action updates weekly.

Rejected from oh-my-hermes: DCO sign-off (one maintainer, no outside contributors yet); test sharding and the shard reconciler (the Rust suite runs in minutes); a manual Cut Release workflow that pushes a bump commit to `main` (the ruleset blocks direct pushes, and a release PR is reviewable).[^omh-workflows]

# Consequences

- `main` is always green on both checks, and history is one squash commit per PR.
- A merge made by `GITHUB_TOKEN` (the Dependabot path) starts no push workflow on `main`; that is harmless for dependency bumps, but a version bump must be merged through auto-merge a person enabled. `tag-release.yml` also runs by hand.
- The `gitleaks` and `okf` pins in `guard.yml` are not tracked by Dependabot; bump the version and SHA-256 together.
- An admin can still merge a red PR in an emergency, and the ruleset records it as a bypass.
