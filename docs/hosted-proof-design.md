# Hosted Proof Groundwork Design (`Proof Bundle v1`)

Updated 13 December 2026. Design-only specification for the future hosted proof viewer, approval gates, and GitHub App integration. **No hosted service, upload client, webhook handler, or billing code ships in `@ui-workflow/core` (Apache-2.0).** Local bundling (`ui-workflow proof pack`) is implemented as the open, auditable seam between customer CI and any proof viewer.

---

## 1. Proof Bundle v1 Format (`ui-workflow.proof-bundle.v1`)

Compute stays on the customer's machine or CI runner. The CLI produces a deterministic, self-contained, redacted directory (or `.tar.gz` / `.zip` archive in Phase A) with the following layout:

```text
proof-bundle/
├── manifest.json          # Schema version, summary, redaction metadata, per-file SHA-256, bundleSha256
├── findings.json          # Redacted delta findings (introduced, resolved, visual metrics, routes)
├── fix-prompt.md          # Ready-to-paste AI fix prompt for Cursor / Claude Code / Codex / Antigravity
└── screenshots/           # Optional rendered PNGs (before, after, pixel-diff per route & viewport)
    ├── home-desktop-before.png
    ├── home-desktop-after.png
    └── home-desktop-diff.png
```

### `manifest.json` contract

```json
{
  "schema": "ui-workflow.proof-bundle.v1",
  "createdAt": "2026-12-13T15:00:00.000Z",
  "tool": { "name": "@ui-workflow/core", "version": "0.2.4" },
  "summary": {
    "mode": "git-base",
    "comparisonLabel": "main -> working tree",
    "passed": true,
    "routes": ["/"],
    "introducedCount": 0,
    "resolvedCount": 1,
    "visualChangedRoutes": 0
  },
  "redaction": {
    "secretsRedacted": true,
    "hostPathsStripped": true,
    "maxFileBytes": 5242880,
    "maxTotalBytes": 26214400
  },
  "files": [
    { "path": "findings.json", "kind": "findings", "sha256": "...", "bytes": 1420 },
    { "path": "fix-prompt.md", "kind": "fix-prompt", "sha256": "...", "bytes": 380 }
  ],
  "bundleSha256": "..."
}
```

### Integrity, redaction & size limits

- **Hashes**: Every file in `manifest.json#files` carries a lowercase hex SHA-256 digest. `bundleSha256` hashes the canonicalized `{ schema, summary, files }` structure so the viewer and GitHub Check Run can bind approvals to an immutable proof revision.
- **Redaction (client-side before packing)**:
  - Strip absolute host filesystem paths (e.g., `C:\Users\...`, `/home/...`, `/Users/...`) to repo-relative POSIX paths.
  - Scrub any string matching `hasPossibleSecret` (API keys, JWTs, private keys, bearer tokens, connection strings) from `findings.json` and `fix-prompt.md`.
  - Never include raw source files, `.env` files, git credentials, or browser cookies/localStorage.
- **Size limits (enforced locally and on ingest)**:
  - Per-screenshot cap: `5 MiB` (`.png` only; reject symlinks and path traversal).
  - Total bundle cap: `25 MiB` (max `64` files per bundle).
  - `findings.json` cap: `2 MiB`; `fix-prompt.md` cap: `256 KiB`.

---

## 2. Phase A — Zero-App Hosted Proof Links (Action Upload -> `--proof-url`)

Deliver the paid-value moment (shareable Before/After proof link for designers, PMs, and reviewers) with minimal surface area:

1. Customer CI runs `ui-workflow diff --base origin/main --render --pr-proof` and `ui-workflow proof pack --out ./proof-bundle`.
2. A single optional step in `examples/github-actions/action/action.yml` uploads the packed bundle using a short-lived project upload token (`UI_WORKFLOW_UPLOAD_TOKEN`) to the Cloudflare Worker (`POST /v1/proofs/upload`).
3. The Worker validates schema, size caps, and `bundleSha256`, writes objects to R2 under tenant-prefixed keys (`orgs/<orgId>/projects/<projectId>/proofs/<proofId>/...`), records metadata in Firestore, and returns an unguessable viewer URL (`https://proof.<domain>/p/<proofId>`).
4. The Action passes that URL to `ui-workflow diff --proof-url <url>` so the existing sticky PR comment (`<!-- ui-workflow-proof -->`) links directly to the interactive Before/After slider and findings view.
5. Reviewers open the link without needing local CLI setup or repo clone access.

---

## 3. Phase B — GitHub App, Webhooks & Approval Gates

Required for zero-YAML installs, PR Check Runs / commit statuses, and 1-click designer/PM approval gates:

- **Reuse vs. second GitHub App decision**:
  - The existing GitHub App is used **only** for Firebase Auth user sign-in (identity). **Never** use Firebase's returned GitHub user OAuth token for bot comments, Check Runs, or private PR reads (it expires and carries overly broad user permissions).
  - **Decision**: Create a **dedicated installer GitHub App** for Phase B (separate callback, webhook secret, private key, and minimal repo permissions) so identity sign-in and repository bot permissions stay cleanly isolated and independently revocable.
  - **Registered App (created 13 Dec 2026, webhook inactive until Phase B)**: Owner `Ahmed-Asif1`, App ID `6198187`, Client ID `Iv23liYBCXeEzb7iPHPB` (public identifiers only; private key & webhook secret stay strictly in Cloudflare Worker secrets, never in git).
- **Minimal GitHub App permissions**:
  - `Pull requests: Read & write` (sticky proof comments)
  - `Checks: Read & write` (or `Commit statuses: Read & write` for approval gates)
  - `Metadata: Read-only`
  - `Deployments: Read-only` (reacting to `deployment_status` preview URLs when opted in)
  - No `Contents: Write` or `Workflows: Write`.
- **Installation tokens**:
  - Worker signs a short-lived App JWT (RS256, `<= 10 min`) using the App private key stored as a Cloudflare Worker secret, then exchanges it for a scoped `installation_access_token` (`POST /app/installations/{id}/access_tokens`) limited to the target repo. Tokens are never persisted to disk or KV.
- **Webhook verification**:
  - Public HTTPS endpoint (`POST /v1/webhooks/github`) verifies `X-Hub-Signature-256` with constant-time HMAC-SHA256 against `GITHUB_WEBHOOK_SECRET` before parsing JSON.
  - Handles `installation`, `installation_repositories`, `pull_request`, and `deployment_status` idempotently using `X-GitHub-Delivery` deduplication.
- **Approval gate flow**:
  - A signed-in team member or invited Reviewer (guest role) clicks **Approve Proof** on the hosted viewer.
  - The Worker verifies their Firebase ID token and org/project entitlement in Firestore, records an immutable approval row tied to `bundleSha256` + commit SHA, and posts a passing GitHub Check Run (`conclusion: "success"`) for that commit SHA.

---

## 4. Hosted Stack: Cloudflare Worker + R2 + Firestore + Firebase Auth

- **Edge API & Viewer (`services/proof-worker/`, private repo only)**:
  - Cloudflare Worker (same platform as `services/auth-broker/`).
  - Verifies Firebase ID tokens on every authenticated request using the existing `verifyFirebaseIdToken` helper (JWKS signature + `aud`/`iss`/`exp` validation).
- **Object Storage (Cloudflare R2)**:
  - Private bucket; zero public bucket listing.
  - Tenant-prefixed keys: `orgs/{orgId}/projects/{projectId}/proofs/{proofId}/{file}`.
  - Served only via short-lived presigned URLs (`<= 15 min`) or authenticated Worker proxy after entitlement & org membership checks.
  - Lifecycle rules enforce plan retention (`30d` Solo, `90d` Team) and immediate delete-on-request (`DELETE /v1/proofs/{proofId}`).
- **Metadata & Entitlements (Firestore)**:
  - Collections: `orgs/{orgId}`, `orgs/{orgId}/members/{uid}`, `orgs/{orgId}/projects/{projectId}`, `orgs/{orgId}/entitlements/current`, `proofs/{proofId}`, `installations/{installationId}`.
  - Product code reads only `entitlements` (plan, snapshot quota, retention days, status); billing webhooks (built only after 3 teams commit) are the sole writer.

---

## 5. Screenshot & Customer Data Threat Model

Screenshots of private staging apps are **sensitive customer data** (may depict unreleased features, PII, internal metrics, or auth-gated dashboards):

| Threat | Mitigation |
| --- | --- |
| Cross-tenant screenshot access | Tenant-prefixed R2 keys + server-side org/project authorization on every request + short-lived signed URLs (`<= 15 min`); unguessable 128-bit `proofId` tokens for explicit guest review links with expiration. |
| Secrets leaked in findings or prompts | Mandatory client-side redaction (`hasPossibleSecret`, host path stripping) in `proof pack` AND server-side rejection/redaction on ingest. |
| XSS via untrusted PR titles, routes, or findings | Strict CSP (`default-src 'self'`, `img-src 'self' blob: https:`), JSON-escaped rendering, zero `dangerouslySetInnerHTML`, `Content-Type: image/png` + `X-Content-Type-Options: nosniff` + `Content-Disposition: inline` on screenshot responses. |
| Hostile code execution | Customer code NEVER executes on Cloudflare Workers or shared hosts; rendering stays on customer CI. |
| Tampered approvals | Every approval is cryptographically bound to `bundleSha256` and `commitSha`; any new push invalidates prior approval. |
| Retention / GDPR deletion | Explicit per-proof and per-org delete API removes Firestore metadata and R2 objects; 14-day read-only grace period on billing lapse (never silent deletion). |
