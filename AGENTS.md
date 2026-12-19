# Veil Project Agent & Git Governance Rules

This file defines repository-level engineering, security, and Git workflow rules for Veil V1 maintenance and V2 research/development.

## 1. Product Positioning & Non-Negotiable Security Boundaries
- **Role**: Veil is a standalone, local-first, model-agnostic, bidirectional AI information security gateway ("information customs"), NOT an Agent host, launcher, orchestrator, model router, or quota manager.
- **Core Principles**:
  1. Local harnesses may access authorized plaintext locally.
  2. Protected outbound communication must pass security adjudication before leaving the machine.
  3. Cloud frontier models remain primary reasoning engines; local small models serve specialized detection/verification roles.
  4. Minimal Necessary Disclosure (MND): direct identifiers and mandatory policies always win; preserve task utility where safe.
  5. Fail-closed on unsupported protocols, unknown opaque states, parser errors, or detector failures.
  6. Never weaken safety guarantees to hit latency targets.
  7. Never proxy/MITM personal OAuth subscription channels without explicit authorization.
- **Public Repository Hygiene**: This repository is public (MIT). Never commit real PII, real business documents, API keys, OAuth tokens, cookies, vault maps, corporate VPN configs, internal domains/IPs, local personal paths, raw packet captures, or unredacted research notes. Keep raw handoff materials in gitignored local directories (e.g., `Veil_V2_Handoff/`, `research/v2/local_private/`).

## 2. Branch & Worktree Governance
- **`main`**: Active V1 stable baseline. Keep clean and runnable at all times. Never commit unverified V2 experiments or experimental dependencies to `main`.
- **`research/v2`**: V2 falsification research (H0–H3 probes, benchmarks, synthetic datasets, decisions, Go/No-Go reports).
- **Optional parallel experiment branches**: `research/v2-h0-coverage`, `research/v2-h1-transport`, `research/v2-h2-engine`, `research/v2-h3-authority` only when concurrent work risks conflicts.
- **`feature/v2-kernel` & `feature/v2-*`**: Create ONLY after Gate 1 Go/No-Go approval.
- **Worktrees**: Place isolated worktrees outside the main checkout (e.g., sibling `../veil-worktrees/<name>`). Never write to the same branch from two worktrees simultaneously. Clean up temporary worktrees only after confirming all valuable work is committed/archived and no other agent is active.

## 3. Commits, Checkpoints & Pre-Commit Checks
- Commit at clear logical boundaries (independent probe, verified benchmark, bug fix, ADR, milestone) using Conventional Commits (`feat(...)`, `fix(...)`, `perf(...)`, `test(...)`, `research(...)`, `docs(...)`).
- Stage explicit file paths; avoid blind `git add .`.
- Before every commit, verify:
  1. Diff scope matches current branch responsibility.
  2. Zero secrets, personal paths, corporate network details, or real PII.
  3. No large model binaries or accidental generated artifacts.
  4. Relevant tests/verification commands pass.
- Failed experiments with research value may be committed on `research/*` branches with explicit `FAIL` status, reproduction steps, and conclusions, never mixed into stable product code.

## 4. Merge, Conflict & Escalation Rules
- Autonomous actions allowed on research/dev branches: fetch, non-destructive sync, cherry-picking verified fixes, merging accepted experimental results into `research/v2`, resolving clear non-security merge conflicts with regression verification.
- **Explicit maintainer approval required for**:
  1. Changing Veil's product positioning or weakening security baselines.
  2. Full rewrite of the stable V1 base or introducing irreversible major dependencies.
  3. Merging V2 into `main` or cutting a formal release/version bump.
  4. Force-pushing shared branches, rewriting `main` history, or deleting unsaved work.
  5. Modifying production OS/network/VPN settings or incurring real external API spend.
  6. Handling suspected real sensitive data exposure in Git history (stop push immediately and report).

## 5. Multi-Agent Coordination & Resume Protocol
- The `research/v2` branch tracks persistent V2 research state in `research/v2/` (`STATUS.md`, `TASK_STATUS.json`, `BRANCH_REGISTRY.md`, `DECISIONS.md`). Keep these files off `main`.
- Every new session taking over V2 work must read `research/v2/STATUS.md`, `research/v2/TASK_STATUS.json`, `git status`, and `git worktree list` first to restore context cleanly.
- Task states use: `PENDING`, `RUNNING`, `BLOCKED`, `FAILED`, `PASSED`, `MERGED`, `ARCHIVED`.
