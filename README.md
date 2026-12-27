# BriefGuard Brief Audit Action

Deterministic 12-check readiness audit for Markdown or plain-text specs and briefs in GitHub Actions: a 0-10 score, a clear verdict, a crisp GitHub Step Summary, an optional shareable receipt card, and one idempotent PR comment. Zero external Python dependencies — it runs with Python 3 stdlib on `ubuntu-latest`.

Live service: **https://briefguard.kasumi-lab.duckdns.org**

[![BriefGuard live](https://img.shields.io/badge/BriefGuard-live-brightgreen)](https://briefguard.kasumi-lab.duckdns.org)

## Quick start

```yaml
name: BriefGuard Brief Audit
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  pull-requests: write

jobs:
  briefguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Sa7cez/briefguard-action@v1
        with:
          file: 'SPEC.md'
          min-score: '7.0'
          fail-on-high-ambiguity: 'true'
          publish-card: 'false'
          comment-on-pr: 'true'
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

Replace the `uses:` owner with the account or organization that publishes the action. On pull requests from forks the default `GITHUB_TOKEN` is read-only, so comment updates are skipped with a warning while scoring, outputs, and the step summary still work. The `github-token` input is optional: leave it empty to skip PR comments entirely.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `file` | no | `'SPEC.md'` | Path to the Markdown or plain-text spec/brief file to audit, relative to the workspace or a full filesystem path. |
| `min-score` | no | `'7.0'` | Minimum 0-10 score required for the action to pass. |
| `fail-on-high-ambiguity` | no | `'true'` | When `true`, fail the action if the verdict is `HIGH_AMBIGUITY`. |
| `publish-card` | no | `'false'` | When `true`, POST the sanitized brief to BriefGuard to mint a shareable receipt card and badge. |
| `comment-on-pr` | no | `'true'` | Create or update one idempotent PR comment carrying the `<!-- briefguard-action -->` marker. |
| `github-token` | no | `''` | Optional GitHub credential used only when `comment-on-pr` is `true` and only against `api.github.com`. |

## Outputs

| Output | Description |
| --- | --- |
| `score` | Deterministic score from 0 to 10. |
| `verdict` | `READY_FOR_AGENT`, `NEEDS_DETAIL`, or `HIGH_AMBIGUITY`. |
| `badge_url` | Shareable SVG badge URL when `publish-card` is `true`; empty otherwise. |
| `card_url` | Shareable receipt URL when `publish-card` is `true`; empty otherwise. |

## What it does

- Reads the spec/brief file from the workspace and evaluates it locally with the same deterministic rubric as the BriefGuard service (12 weighted checks, regex and line heuristics only, no external AI API calls, no code execution).
- Writes a Markdown GitHub Step Summary with the score, verdict, verdict reasons, a compact 12-check table, non-pass evidence excerpts, and fixes.
- Writes the four outputs to `GITHUB_OUTPUT`.
- Optionally publishes a sanitized brief to `https://briefguard.kasumi-lab.duckdns.org/api/briefs` with `title`, redacted `text`, and `listed=false` to mint a shareable card and badge.
- Optionally creates or updates one idempotent PR comment that links to **https://briefguard.kasumi-lab.duckdns.org**.
- Fails the check when `score` is below `min-score`, or when `fail-on-high-ambiguity` is `true` and the verdict is `HIGH_AMBIGUITY`. Outputs, summary, and comment are written first.

## Scoring rubric (v1.0)

Twelve deterministic checks with weights summing to 12.0. Each check earns full credit (`pass`), half credit (`warn`), or zero (`fail`); the final score is `10 × weighted_points / 12.0`, rounded to one decimal.

| Check | Weight | Pass signal |
| --- | ---: | --- |
| User & problem | 1.00 | Audience and pain/workaround signal |
| Outcome & scope | 1.50 | Deliverable or smallest-slice outcome named |
| Non-goals | 1.00 | Explicit exclusions (3+, or heading plus 2) |
| Acceptance criteria | 1.50 | 3+ testable criteria or checkbox items |
| Interface/data schema | 1.00 | API, data, I/O, or interface contract detail |
| Stack & deployment constraints | 1.00 | Runtime, deployment, storage, or limit constraints |
| File/dependency guardrails | 1.00 | Allowed paths, forbidden edits, or dependency policy |
| Secrets/privacy boundaries | 0.75 | Secrets, privacy, or logging rules |
| Verification commands & completion criteria | 1.00 | Exact commands plus completion criteria |
| Provider/model portability | 0.75 | Portability or fallback behavior named |
| Risks & open questions | 0.75 | Risks plus open questions (or 3+ risks) |
| Delivery, rollback & ownership | 0.75 | Owner, rollout, rollback, or delivery note |

Verdicts:

- `READY_FOR_AGENT` — score 8.0 or higher.
- `NEEDS_DETAIL` — score from 5.0 to 7.9.
- `HIGH_AMBIGUITY` — score below 5.0.

## Sample PR comment

```markdown
<!-- briefguard-action -->
### BriefGuard Brief Audit — 10.0/10 · READY_FOR_AGENT

**File:** SPEC.md
**Title:** Add CSV export to the report view
**Checks:** 12 total · 12 passed · 0 warnings · 0 failed
**Verdict reasons:**
- Score 10.0/10 with 12/12 checks passing (0 warnings, 0 failed).
- All 12 deterministic checks pass; ready to hand to a coding agent.
**Findings & fixes:**
- All 12 deterministic checks passed.

**Evidence:** [View the full BriefGuard receipt](https://briefguard.kasumi-lab.duckdns.org/b/abc123yz7890)
**Badge:** [![BriefGuard 10.0/10 READY_FOR_AGENT](https://briefguard.kasumi-lab.duckdns.org/badge/abc123yz7890.svg)](https://briefguard.kasumi-lab.duckdns.org/b/abc123yz7890)

_Deterministic pre-code brief audit with zero external AI API calls. [BriefGuard](https://briefguard.kasumi-lab.duckdns.org)_
```

The first line marker lets the action find and update its previous comment instead of posting duplicates.

## Privacy guarantee

- **No outbound network during scoring.** Reading the local spec file and evaluating the 12 checks is fully offline with Python 3 stdlib. Network requests happen only when `publish-card` or `comment-on-pr` is enabled.
- **No AI API calls, no code execution, no telemetry.** The rubric is a fixed set of regex and line rules running locally.
- **Redaction before previews and publication.** Every excerpt is capped at 200 characters and secret-like strings (private keys, assignments such as `API_KEY=...`, and known credential prefixes) are replaced with `[REDACTED]`. The published text is redacted the same way before it leaves the runner.
- **GitHub credential scope.** The optional `github-token` input is sent only to `https://api.github.com` over HTTPS with redirects blocked. It is never sent to BriefGuard or any other host.
- **Sanitized opt-in publishing.** With `publish-card: 'true'`, the action POSTs only to the exact endpoint `https://briefguard.kasumi-lab.duckdns.org/api/briefs` with a sanitized `title`, redacted `text`, and `listed=false`. The allowlist rejects every other host, port, query, or path.
- **Idempotent comments.** Existing PR comments are searched for the `<!-- briefguard-action -->` marker across pages; a matching comment is updated in place instead of creating a new comment.

## Limits

- Spec files are capped at 64 KB and 1,000 lines, matching the BriefGuard service schema.
- `min-score` accepts numbers from 0 to 10 with one decimal place (for example `7.0` or `8.5`).

## Links

- Live BriefGuard: https://briefguard.kasumi-lab.duckdns.org
- Public briefs API: `https://briefguard.kasumi-lab.duckdns.org/api/briefs`
- New brief page: https://briefguard.kasumi-lab.duckdns.org/new

## Development and tests

```sh
cd packages/briefguard-action
/home/office/projects/idea/services/kasumi-lab/.venv/bin/pytest -q
```

The test suite uses mocked HTTP responses only (no live network calls) and includes rubric parity checks against `services/briefguard/app/engine.py` across all five preset briefs.

## License

MIT — see [LICENSE](./LICENSE).
