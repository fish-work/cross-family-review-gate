# cross-family-review-gate

**Stop letting AI models grade their own homework.**

`cross-family-review-gate` is a zero-dependency, fail-closed CI merge gate (Python 3.11+ stdlib only) that enforces **cross-model-family code review** on pull requests — verifying attested review receipts against a trusted base-commit policy and the real Git diff.

Works out of the box with **GitHub Actions** and **Forgejo / Gitea Actions**.

![Architecture](docs/architecture.svg)

[中文说明](README.zh-CN.md)

---

## Why This Exists

Most AI-assisted coding pipelines fall straight into the **Self-Grading Trap**: the same model family writes a PR, "reviews" it, says *"LGTM"*, and merges subtle security or edge-case bugs.

Prompt instructions like *"please be strict"* don't enforce governance. Server-side CI gates do.

`cross-family-review-gate` enforces five deterministic invariants at **zero token cost**:

1. **No Same-Family Self-Review**: `author_family != reviewer_family` (e.g., `openai`, `anthropic`, `google`, `deepseek`, `zhipu`, `qwen`, `human`); `reviewer`, `author_id` and `reviewer_id` are required, `reviewer_id` must differ from `author_id`, and the final reviewer must differ from both the first reviewer and the author.
2. **No Self-Signed Receipts (`strict` mode, the default)**: a receipt pasted into the PR body is untrusted text. The gate only accepts it when `attestation_sig` is the HMAC-SHA256 of a canonical JSON payload that binds **every receipt field** (`head_sha`, `author_family`, `author_id`, `reviewer`, `reviewer_id`, `reviewer_family`, `verdict`, `p0`, `p1`, `p1_waiver_reason`, `final_reviewer`, `final_verdict`, `final_p0`, `final_p1`, `final_p1_waiver_reason`, `final_review_legacy_reason`, `approval_id`) together with the repository, PR number and policy digest, signed with the key in `REVIEW_GATE_HMAC_KEY` (constant-time compare). Any single-field edit after signing is rejected (`attestation_invalid`).
   `advisory` mode (`--trust-mode advisory` or `"trust_mode": "advisory"` in the policy) trusts the unsigned PR body for local trial runs only and is always reported as `"attested": false`.
3. **No Stale Receipts**: `head_sha` in the receipt must be the **full 40-hex id** of the commit being merged — any new commit, rebase or short prefix invalidates old receipts.
4. **Tamper-Resistant Diff & Policy**:
   - Reads the review policy from the **trusted base commit** (`git show <base>:<path>`), so a PR can never weaken its own rules.
   - Recomputes the real three-dot diff (`base...head`) using `GIT_ATTR_SOURCE=<base>` and `GIT_ATTR_NOSYSTEM=1`, blocking PR-side `.gitattributes` (`* binary`) spoofing attacks that try to hide changed lines.
   - Checks **both old and new paths** on NUL-separated (`-z`) renames, preventing redline evasion by renaming `auth/check.py` to `utils/helper.py`, while counting the renamed file's lines exactly once.
5. **Risk-Tiered Escalation**:
   - Routine PRs (`<= 400` changed lines, zero redline paths): 1 cross-family `PASS` with `p0: 0` and `p1: 0` (or explicit `p1_waiver_reason`).
   - **Redline paths** (workflows, auth/security, migrations, deploy configs, `pyproject.toml`, etc.): require cross-family R1 + an allowlisted **final reviewer** (`final_reviewer`, `final_verdict: PASS`, `final_p0: 0`, `final_p1: 0`) + `approval_id`.
   - **Oversized PRs** (`> max_unapproved_lines`, default `400`): require explicit `approval_id` (size circuit-breaker).

---

## 5-Minute Quickstart (GitHub Actions)

### 1. Add `.github/review-policy.json` to your default branch (`main`)

Copy [`review-policy.example.json`](review-policy.example.json) into `.github/review-policy.json` and customize your allowed families, final reviewers, and redline paths.

### 2. Add `.github/workflows/review-policy-gate.yml`

Store a shared secret in `REVIEW_GATE_HMAC_KEY`; your review bot uses the same key to sign receipts (see step 3).

```yaml
name: Cross-Family Review Gate

on:
  pull_request_target:
    branches: [main]
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  pull-requests: read

jobs:
  review-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fish-work/cross-family-review-gate@v0.2.0
        env:
          REVIEW_GATE_HMAC_KEY: ${{ secrets.REVIEW_GATE_HMAC_KEY }}
        with:
          policy-from-base: ".github/review-policy.json"
          format: "text"
```

> **Why `pull_request_target`?** The workflow runs from the trusted default branch, checks out only `pull_request.base.sha` with `persist-credentials: false`, fetches PR head objects read-only through a step-scoped auth header, and **never executes any code from the PR head**.

### 3. Publish a Review Receipt

Run `cross-family-review-gate --print-receipt-template` locally. The reviewer bot signs it:

```bash
REVIEW_GATE_HMAC_KEY="$REVIEW_GATE_HMAC_KEY" cross-family-review-gate \
  --sign-receipt --repo owner/name --pr-number 42 \
  --head-sha 0123456789abcdef0123456789abcdef01234567 \
  --author-family openai --author-id author-bot \
  --reviewer reviewer-bot --reviewer-id review-bot --reviewer-family anthropic \
  --verdict PASS --p0 0 --p1 0 \
  --repo-dir . --base-sha "$BASE_SHA" --policy-from-base .github/review-policy.json
```

The printed block goes into the PR description:

```markdown
<!-- REVIEW-RECEIPT
head_sha: 0123456789abcdef0123456789abcdef01234567
author_family: openai
author_id: author-bot
reviewer: reviewer-bot
reviewer_id: review-bot
reviewer_family: anthropic
verdict: PASS
p0: 0
p1: 0
p1_waiver_reason:
final_reviewer:
final_verdict:
final_p0:
final_p1:
final_p1_waiver_reason:
final_review_legacy_reason:
approval_id:
attestation_sig: <64-hex HMAC-SHA256 from --sign-receipt>
-->
```

For redline PRs (e.g., touching `.github/`, `auth/`, `migrations/`, `deploy/`), include the final review and approval fields:

```markdown
<!-- REVIEW-RECEIPT
head_sha: 0123456789abcdef0123456789abcdef01234567
author_family: deepseek
author_id: author-bot
reviewer: reviewer-bot
reviewer_id: review-bot
reviewer_family: openai
verdict: PASS
p0: 0
p1: 0
p1_waiver_reason:
final_reviewer: human-security-lead
final_verdict: PASS
final_p0: 0
final_p1: 0
final_p1_waiver_reason:
final_review_legacy_reason:
approval_id: plan-auth-refactor-20260101
attestation_sig: <64-hex HMAC-SHA256 from --sign-receipt>
-->
```

---

## Local CLI Usage

```bash
# Install locally (zero third-party runtime dependencies)
pip install -e .

# Print ready-to-paste receipt templates
cross-family-review-gate --print-receipt-template

# Print default policy JSON
cross-family-review-gate --print-example-policy > .github/review-policy.json

# Run gate locally against any git repo + PR event JSON (strict mode)
cross-family-review-gate \
  --repo-dir . \
  --base-sha "$BASE_SHA" \
  --head-sha "$HEAD_SHA" \
  --event-path event.json \
  --policy-from-base .github/review-policy.json \
  --format json \
  --summary-out gate-summary.json

# Trial run without a signing key (never for CI)
cross-family-review-gate ... --trust-mode advisory
```

Exit codes:
- `0` — `PASS`
- `1` — `BLOCK` (all violated rule codes are listed in `violations`)
- `2` — Invalid CLI arguments

`--summary-out <path>` always writes the report as one compact, single-line JSON document (`trust_mode`, `attested`, `violations`, `summary`), regardless of `--format`. Text and JSON output neutralise control characters, `::` and `##[` so file names or receipt values can never inject GitHub workflow commands; the JSON escapes (`\u003a`, `\u0023`) are lossless and decode to the original data.

---

## Action Inputs / Outputs

| Input | Default | Purpose |
| --- | --- | --- |
| `policy-from-base` | `.github/review-policy.json` | Policy path read from the trusted base commit (`""` = auto-detect) |
| `policy-file` | `""` | Local policy file (mutually exclusive) |
| `max-unapproved-lines` | `""` | Trusted workflow override of the size circuit-breaker |
| `format` | `text` | Log format, `text` or `json` |
| `trust-mode` | `strict` | `strict` (HMAC-SHA256 attestation) or `advisory` |
| `hmac-key-env` | `REVIEW_GATE_HMAC_KEY` | Env var holding the HMAC key |

Report inputs `sarif-out` and `html-report` are optional. See the upload example below.

Outputs include `ok` (`"true"` / `"false"`) and `summary-json` (full report, written through a multi-line safe delimiter).

---

## Security & Threat Model

| Attack / Failure Mode | Defense |
| --- | --- |
| AI model reviews its own PR (`author == reviewer`) | Rejected (`same_family_review`, `same_identity_review`, `reviewer_required`, `author_id_required`, `reviewer_id_required`) |
| PR author pastes a self-written receipt | `strict` mode requires an HMAC-SHA256 attestation (`attestation_missing`) |
| Receipt signed with another key / any single field edited after signing | `attestation_invalid` (full-field canonical JSON payload, constant-time compare) |
| Final reviewer equals the first reviewer or the author | Rejected (`final_reviewer_not_independent`) |
| Stale review reused after new commit / rebase / short SHA | Rejected (`head_sha_mismatch`); only full 40-hex `head_sha` |
| PR weakens `.github/review-policy.json` in same PR | Policy read from trusted `base_sha` via `git show`; its digest is part of the signed payload |
| PR adds `.gitattributes` (`* binary`) to hide 500 lines | `GIT_ATTR_SOURCE=<base_sha>` + `GIT_ATTR_NOSYSTEM=1` + `--text` |
| PR renames `auth/check.py` → `utils/helper.py` | Both sides of `-z` rename inspected against redline rules |
| Duplicate receipts or duplicate keys in PR body | Rejected (`review_receipt_duplicate` / `review_receipt_duplicate_key`) |
| Symlinked policy file | Rejected via `O_NOFOLLOW` + regular-file check |
| Workflow command injection through file names or receipt values | `::` / `##[` neutralised in text, JSON and `--summary-out`; `::stop-commands::` token wraps the gate call |
| Credentials leak into `git` or `.git/config` | `persist-credentials: false`, step-scoped `GIT_CONFIG_*` header, strict environment allowlist for every `git` call |

**Scope boundary (v0.2.0)**: the gate deterministically verifies the PR diff, HMAC-SHA256 receipt attestation, identity separation, and policy compliance. The HMAC key is a shared secret — rotate it and keep it only in protected CI secrets.

---

## GitHub Code Scanning and offline audits

To publish results on both PASS and BLOCK, add `security-events: write` and `actions: read` to the workflow permissions above and replace the contents of `steps` with the following. Keep the trusted `pull_request_target` checkout. The upload identifies the PR head explicitly.

```yaml
      - uses: fish-work/cross-family-review-gate@v0.2.0
        id: gate
        env:
          REVIEW_GATE_HMAC_KEY: ${{ secrets.REVIEW_GATE_HMAC_KEY }}
        with:
          sarif-out: ${{ runner.temp }}/gate.sarif
          html-report: ${{ runner.temp }}/gate.html
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.gate.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.gate.outputs.sarif-file }}
          category: cross-family-review
          ref: refs/pull/${{ github.event.pull_request.number }}/head
          sha: ${{ github.event.pull_request.head.sha }}
      - uses: actions/upload-artifact@v4
        if: ${{ !cancelled() && steps.gate.outputs.html-report-file != '' }}
        with:
          name: review-audit
          path: ${{ steps.gate.outputs.html-report-file }}
```

The optional `sarif-out` and `html-report` inputs take distinct, trusted paths in existing directories. Both default to empty. The action exposes the paths as `sarif-file` and `html-report-file`. Open the downloaded HTML directly offline to inspect the decision, receipt HMAC status, review roles, redline paths and next steps. Treat unverified reviewer details as claims. Limit artifact access because paths and waiver text may be sensitive.

SARIF 2.1.0 uses stable `CFRG` rules, error severity in strict mode and notes in advisory mode. A pass produces no results. The first safe redline path or changed file anchors a finding. Early errors without a diff remain in SARIF and HTML but [GitHub needs a location to display an alert](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

## Keep a receipt ledger

On a POSIX host with persistent storage, set `REVIEW_GATE_HMAC_KEY` for receipts and a separate protected `REVIEW_LEDGER_KEY` for the ledger. Run the first command for each PR event. Verify independently with the second.

```bash
cross-family-review-gate --event-path event.json --policy-from-base \
  --sarif-out gate.sarif --html-report gate.html \
  --append-ledger receipts.jsonl --ledger-hmac-key-env REVIEW_LEDGER_KEY
cross-family-review-gate --verify-ledger receipts.jsonl \
  --require-hmac --ledger-hmac-key-env REVIEW_LEDGER_KEY
```

Each append verifies existing entries under a file lock. The gate records both decisions, including block reason codes. Unavailable counts are null. The canonical JSON payload uses sorted keys, ASCII escapes and compact separators. SHA-256 and optional HMAC-SHA256 cover the same payload, excluding both digest fields. Keep the same key for the entire file. For an unsigned ledger, omit both ledger key flags and verify with `cross-family-review-gate --verify-ledger receipts.jsonl`.

Verification returns `0` on success and `1` for missing, empty, malformed or mismatched records. Output failures also return `1`, even if the policy passed. Preserve the sibling `.lock` file with the ledger. It stores the latest hash to detect removal of complete trailing records. A standalone copy can verify internal links only. Keep the verified tip separately in protected storage to detect rollback of both files. Anyone able to rewrite an unsigned chain can recompute its hashes.

---

## License

MIT © 2026 `fish-work`
