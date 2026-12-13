---
name: security-review
description: 4-stage commercial security, secret, SCA, and diff-scoped code review workflow pairing deterministic scanners (Gitleaks, OSV-Scanner, SAST, policy gates) with specialist review passes and human escalation hooks.
trigger: Security audit, PR review, secret scanning, dependency SCA check, or high-confidence diff walkthrough before shipping UI or frontend code.
---

# Commercial 4-Stage Security & Code Review Workflow

Follow this strict sequence so LLMs verify real deterministic findings rather than guessing or hallucinating vulnerabilities.

## Stage 1 — Scope & Context Pass
1. Scope analysis to the exact git diff / staged proposal files plus direct callers, tests, and `.ui-workflow.json` project rules.
2. Ground framework and library checks in version-accurate documentation (e.g., Context7 MCP or local project lockfile versions) so valid modern APIs are never flagged as bugs.
3. Never run untrusted repository install/build scripts automatically during intake.

## Stage 2 — Deterministic Gate First
Run deterministic scanners before agentic commentary:
- **SAST & Frontend Security**: XSS sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, `javascript:` URIs), unsafe `_blank` links, inline scripts/handlers, missing CSP guidance, Next.js `'use client'` and `NEXT_PUBLIC_` secret leaks, path traversal/symlink safety.
- **Secret Detection**: High-entropy/pattern detection + local **Gitleaks** (`--no-git --redact=100`). Never echo raw secret values in logs, diffs, or reports.
- **Dependency / SCA Gate**: Lockfile & manifest check (`package.json` risky lifecycle scripts, unencrypted HTTP/wildcard dependencies, plus local **OSV-Scanner** lockfile advisory check).
- **Policy Compliance**: Enforce non-ignorable security checks in `.ui-workflow.json`.

## Stage 3 — Specialist Review Pass
Group findings cleanly by specialist domain with exact `file:line`, severity (`critical` / `high` / `medium` / `low`), and concrete fix guidance:
1. **Security & Auth / Data Flow**
2. **Logic & Edge Cases** (state bugs, boundary conditions, async race conditions, TDD coverage)
3. **UI, Accessibility & Performance** (WCAG contrast, keyboard focus, layout overflow, reduced motion)
4. **Dependencies & Policy** (SCA advisories, supply-chain scripts, license boundaries)

## Stage 4 — Verification & Escalation Hook
- Mark every finding with its proof tier (`deterministic-verified`, `runtime-verified`, or `needs-human-review`).
- Require passing build, Playwright visual/interaction checks, or unit tests before certifying fixes.
- Escalate any `critical` or `high` security finding to an explicit **Human Review Gate** before Apply.
- Keep analysis isolated in ephemeral read-only copies with zero cross-tenant leakage.
