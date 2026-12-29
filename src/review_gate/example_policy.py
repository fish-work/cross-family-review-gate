"""Default review policy shipped with ``cross-family-review-gate``.

The root ``review-policy.example.json`` is this dictionary serialized with
``json.dumps(..., indent=2)``; the test suite asserts the two never drift.

Field reference (``schema_version`` must be ``1``)
-------------------------------------------------
allowed_families
    Lower-case family names (model vendors, or ``human``) that may appear as
    ``author_family`` / ``reviewer_family`` in a review receipt.
forbidden_author_families
    Families that may never author a pull request (optional, default empty).
redline_r1_forbidden_families
    Families that may neither author nor review a change that touches a redline
    path (optional, default empty).
active_final_reviewers
    Reviewers currently allowed to give the final review for redline changes.
legacy_final_reviewers
    Retired reviewers still accepted for redline changes, but only when the
    receipt carries a non-empty ``final_review_legacy_reason``.
max_unapproved_lines
    Size circuit-breaker: added + deleted lines above this number require a
    valid ``approval_id``.
redline_prefixes
    Path prefixes (case-insensitive) that make every change under them a redline.
redline_segments
    Any single path segment (case-insensitive) that marks the change as redline.
redline_basenames
    File names (case-insensitive) that are redline wherever they live.
redline_deploy_suffixes
    File suffixes (case-insensitive) that are redline wherever they live.
trust_mode
    Optional, default ``strict``. ``strict`` accepts a receipt only with a valid
    HMAC-SHA256 ``attestation_sig`` over every receipt field; ``advisory`` trusts
    the unsigned PR body (local trial runs only).
"""

import json

DEFAULT_POLICY: dict = {
    "schema_version": 1,
    "allowed_families": [
        "openai",
        "anthropic",
        "google",
        "deepseek",
        "zhipu",
        "qwen",
        "meta",
        "human",
    ],
    "forbidden_author_families": [],
    "redline_r1_forbidden_families": [],
    "active_final_reviewers": ["claude-opus", "o3-pro", "gemini-pro", "human-security-lead"],
    "legacy_final_reviewers": [],
    "max_unapproved_lines": 400,
    "redline_prefixes": [
        ".github/",
        ".forgejo/",
        "migrations/",
        "security/",
        "auth/",
        "deploy/",
        "infra/",
    ],
    "redline_segments": [
        "auth",
        "security",
        "policy",
        "migration",
        "secret",
        "privacy",
        "guard",
        "delete",
    ],
    "redline_basenames": [
        "pyproject.toml",
        "ruff.toml",
        ".ruff.toml",
        "pytest.ini",
        ".gitattributes",
        "agents.md",
        "claude.md",
    ],
    "redline_deploy_suffixes": [".plist", ".service", ".timer", ".dockerfile"],
    "trust_mode": "strict",
}


def render_example_policy() -> str:
    """Return the default policy as pretty-printed JSON text."""
    return json.dumps(DEFAULT_POLICY, indent=2, ensure_ascii=True) + "\n"
