---
name: security-review
description: 4-stage deterministic security, secret, dependency (SCA), and diff-scoped code review workflow pairing deterministic scanners with specialist passes and human review gates.
---

# 4-Stage Security & Code Review

Follow this sequence so every finding is grounded in verified evidence rather than guesswork:

1. **Scope & Context**: Focus on changed files, direct callers, tests, and `.ui-workflow.json` rules. Never run untrusted repository install or build scripts during intake.
2. **Deterministic Gate First**: Run `ui-workflow security-review` (or `audit_ui_quality` MCP tool) to execute built-in SAST/secret/SCA checks plus local Gitleaks (`--redact=100`) and OSV-Scanner lockfile checks when installed. Never print raw secret values.
3. **Specialist Review Pass**: Group findings by domain with exact `file:line`, severity (`critical` / `high` / `medium` / `low`), and concrete fix guidance:
   - Security & Auth / Data Flow (XSS, command/shell injection, SSRF, path traversal, leaked client env vars)
   - Logic & Edge Cases (async races, stale state, boundary errors, real negative test coverage)
   - UI, Accessibility & Performance (WCAG contrast, keyboard focus, mobile overflow, reduced motion)
   - Dependencies & Policy (lockfile CVEs, risky install scripts, pinned CI actions)
4. **Verification Gate**: Re-run tests and `ui-workflow audit --compact` after applying fixes. Escalate any `critical` or `high` security issue for explicit human confirmation before applying changes.
