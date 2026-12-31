# Changelog

## 0.2.0

- Export SARIF 2.1.0 findings with stable rule IDs and repository-relative paths using `--sarif-out`.
- Generate a self-contained HTML and SVG report with `--html-report`. Both formats cover PASS and BLOCK decisions.
- Add optional Action inputs `sarif-out` and `html-report` and corresponding outputs `sarif-file` and `html-report-file`.
- Record decisions with `--append-ledger` and verify them with `--verify-ledger`. The POSIX ledger uses file locking, SHA-256 links and an optional independent HMAC key. Preserve the sibling lock file to detect tail truncation.
- Retain strict receipt verification by default, the existing CLI and exit codes, and zero third-party runtime dependencies.

## 0.1.0

- Introduced the cross-family review gate, signed review receipts, trusted base policy, Git diff checks and redline review requirements.
- Shipped the composite Action, text and JSON output, and local receipt signing.
