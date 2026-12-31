"""Fail-closed gate that enforces cross-family code review before a merge.

Security invariants
-------------------
* The review policy can be read straight from the trusted base commit
  (``--policy-from-base``), so a pull request cannot weaken its own gate.
* Diff attributes always come from the base commit (``GIT_ATTR_SOURCE``), so a
  PR-side ``.gitattributes`` cannot hide changes by marking them ``binary``.
* Renames are resolved with ``-z`` and BOTH the old and the new path are checked
  against the redline rules, while their line counts are added exactly once.
* Nothing from the pull request head is ever executed; only ``git diff`` and
  ``git show`` run, with external diffs, textconv and prompts disabled and
  without any credential or ``GIT_*`` variable from the caller's environment.
* ``strict`` trust mode (the default) never believes an unsigned PR body: the
  receipt must carry an HMAC-SHA256 attestation over every decision-affecting
  field, the repository, the PR number, the head commit and the policy digest.

Exit codes: ``0`` PASS, ``1`` BLOCK / REJECT, ``2`` CLI usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, replace
from pathlib import Path

from review_gate.example_policy import render_example_policy
from review_gate.html_report import render_html
from review_gate.ledger import append_ledger, verify_ledger
from review_gate.sarif import render_sarif

EXIT_PASS = 0
EXIT_BLOCK = 1
EXIT_USAGE = 2

TOOL_NAME = "cross-family-review-gate"
MAX_POLICY_BYTES = 65536
MAX_EVENT_BYTES = 16 * 1024 * 1024
MAX_DIFF_BYTES = 64 * 1024 * 1024
GIT_TIMEOUT_SECONDS = 120

FULL_SHA_RE = re.compile(r"[0-9a-f]{40}")
APPROVAL_ID_RE = re.compile(r"[A-Za-z0-9._-]{6,120}")
ID_RE = re.compile(r"[A-Za-z0-9._-]{1,80}")
NAME_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9._-]*[a-z0-9_-])?|\.[a-z0-9_-][a-z0-9._-]*)")
HEX_64_RE = re.compile(r"[0-9a-f]{64}")

POLICY_PATH_RE = re.compile(r"[A-Za-z0-9._/-]+")

DEFAULT_POLICY_CANDIDATES = (
    ".github/review-policy.json",
    ".forgejo/review-policy.json",
    "review-policy.json",
)

TRUST_STRICT = "strict"
TRUST_ADVISORY = "advisory"
TRUST_MODES = (TRUST_STRICT, TRUST_ADVISORY)
DEFAULT_HMAC_KEY_ENV = "REVIEW_GATE_HMAC_KEY"

RECEIPT_OPEN = "<!-- REVIEW-RECEIPT"
RECEIPT_BLOCK_RE = re.compile(r"<!-- REVIEW-RECEIPT\n(.*?)\n-->", re.DOTALL)
RECEIPT_LINE_RE = re.compile(r"([a-z][a-z0-9_]*):( (.*))?")
RECEIPT_KEYS = (
    "head_sha",
    "author_family",
    "author_id",
    "reviewer",
    "reviewer_id",
    "reviewer_family",
    "verdict",
    "p0",
    "p1",
    "p1_waiver_reason",
    "final_reviewer",
    "final_verdict",
    "final_p0",
    "final_p1",
    "final_p1_waiver_reason",
    "final_review_legacy_reason",
    "approval_id",
    "attestation_sig",
)
# Every key must be present; unused optional keys are left empty (fail-closed).
RECEIPT_REQUIRED_KEYS = frozenset(RECEIPT_KEYS)
# Every receipt field that affects the decision is covered by the HMAC payload.
SIGNED_RECEIPT_KEYS = tuple(k for k in RECEIPT_KEYS if k != "attestation_sig")

RECEIPT_TEMPLATE = """\
<!-- REVIEW-RECEIPT
head_sha: <full 40-hex id of the PR head commit>
author_family: <family that wrote the code, e.g. openai>
author_id: <REQUIRED account id or login of the author>
reviewer: <REQUIRED name of the reviewing model or person>
reviewer_id: <REQUIRED account id or login of the reviewer; must differ from author_id>
reviewer_family: <family of the reviewer; MUST differ from author_family>
verdict: <PASS or FAIL>
p0: <number of blocking findings>
p1: <number of non-blocking findings>
p1_waiver_reason: <required when p1 > 0, otherwise empty>
final_reviewer:
final_verdict:
final_p0:
final_p1:
final_p1_waiver_reason:
final_review_legacy_reason:
approval_id:
attestation_sig: <HMAC-SHA256 hex from --sign-receipt; required in strict mode>
-->
"""

RECEIPT_TEMPLATE_REDLINE = """\
<!-- REVIEW-RECEIPT
head_sha: <full 40-hex id of the PR head commit>
author_family: <family that wrote the code>
author_id: <REQUIRED account id or login of the author>
reviewer: <REQUIRED name of the cross-family reviewer>
reviewer_id: <REQUIRED account id or login of the reviewer; must differ from author_id>
reviewer_family: <family of the reviewer; MUST differ from author_family>
verdict: <PASS or FAIL>
p0: <must be 0>
p1: <number of non-blocking findings>
p1_waiver_reason: <required when p1 > 0, otherwise empty>
final_reviewer: <one of active_final_reviewers (or legacy_final_reviewers); MUST differ from reviewer / reviewer_id / author_id>
final_verdict: <must be PASS>
final_p0: <must be 0>
final_p1: <must be 0>
final_p1_waiver_reason: <required when final_p1 > 0, otherwise empty>
final_review_legacy_reason: <required when final_reviewer is a legacy reviewer>
approval_id: <6-120 chars of A-Z a-z 0-9 . _ - referencing the approval record>
attestation_sig: <HMAC-SHA256 hex from --sign-receipt; required in strict mode>
-->
"""

CODE_OK = "ok"


class GateError(Exception):
    """A fail-closed condition with a stable machine-readable ``code``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UsageError(Exception):
    """A CLI usage problem (exit code 2)."""


# --------------------------------------------------------------------------- policy


@dataclass(frozen=True)
class Policy:
    allowed_families: frozenset[str]
    forbidden_author_families: frozenset[str]
    redline_r1_forbidden_families: frozenset[str]
    active_final_reviewers: frozenset[str]
    legacy_final_reviewers: frozenset[str]
    max_unapproved_lines: int
    redline_prefixes: tuple[str, ...]
    redline_segments: frozenset[str]
    redline_basenames: frozenset[str]
    redline_deploy_suffixes: tuple[str, ...]
    trust_mode: str = TRUST_STRICT
    sha256: str = ""
    source: str = "<memory>"

    def redline_rules(self, path: str) -> tuple[str, ...]:
        """Return the names of every redline rule matched by ``path``."""
        normalized = path.replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        lowered = normalized.lower()
        segments = [seg for seg in lowered.split("/") if seg]
        if not segments:
            return ("redline_empty_path",)
        basename = segments[-1]
        rules = []
        if any(lowered.startswith(prefix) for prefix in self.redline_prefixes):
            rules.append("redline_prefix")
        if any(seg in self.redline_segments for seg in segments):
            rules.append("redline_segment")
        if basename in self.redline_basenames:
            rules.append("redline_basename")
        if any(basename.endswith(suffix) for suffix in self.redline_deploy_suffixes):
            rules.append("redline_deploy_suffix")
        return tuple(rules)


def _invalid(detail: str) -> GateError:
    return GateError("review_policy_invalid", f"invalid review policy: {detail}")


def _name_list(obj: dict, key: str) -> tuple[str, ...]:
    value = obj.get(key)
    if not isinstance(value, list):
        raise _invalid(f"'{key}' must be a list")
    for item in value:
        if not isinstance(item, str) or not NAME_RE.fullmatch(item):
            raise _invalid(f"'{key}' entries must be non-empty lower-case names ([a-z0-9._-])")
    return tuple(value)


def _validate_trust(obj: dict) -> str:
    trust_mode = obj.get("trust_mode", TRUST_STRICT)
    if trust_mode not in TRUST_MODES:
        raise _invalid(f"'trust_mode' must be one of {', '.join(TRUST_MODES)}")
    return trust_mode


def validate_policy(obj: object, *, source: str = "<memory>", policy_sha256: str = "") -> Policy:
    """Strictly validate a parsed policy document; any deviation is an error."""
    if not isinstance(obj, dict):
        raise _invalid("policy must be a JSON object")
    expected = {
        "schema_version",
        "allowed_families",
        "forbidden_author_families",
        "redline_r1_forbidden_families",
        "active_final_reviewers",
        "legacy_final_reviewers",
        "max_unapproved_lines",
        "redline_prefixes",
        "redline_segments",
        "redline_basenames",
        "redline_deploy_suffixes",
    }
    optional = {"trust_mode"}
    unknown = sorted(set(obj) - expected - optional)
    if unknown:
        raise _invalid(f"unknown keys: {', '.join(unknown)}")
    missing = sorted(expected - set(obj))
    if missing:
        raise _invalid(f"missing keys: {', '.join(missing)}")
    version = obj["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise _invalid("'schema_version' must be 1")
    for key in ("redline_prefixes", "redline_deploy_suffixes"):
        value = obj[key]
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise _invalid(f"'{key}' entries must be non-empty strings")
    max_lines = obj["max_unapproved_lines"]
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 0:
        raise _invalid("'max_unapproved_lines' must be a non-negative integer")
    trust_mode = _validate_trust(obj)
    return Policy(
        allowed_families=frozenset(_name_list(obj, "allowed_families")),
        forbidden_author_families=frozenset(_name_list(obj, "forbidden_author_families")),
        redline_r1_forbidden_families=frozenset(_name_list(obj, "redline_r1_forbidden_families")),
        active_final_reviewers=frozenset(_name_list(obj, "active_final_reviewers")),
        legacy_final_reviewers=frozenset(_name_list(obj, "legacy_final_reviewers")),
        max_unapproved_lines=max_lines,
        redline_prefixes=tuple(item.lower() for item in obj["redline_prefixes"]),
        redline_segments=frozenset(_name_list(obj, "redline_segments")),
        redline_basenames=frozenset(_name_list(obj, "redline_basenames")),
        redline_deploy_suffixes=tuple(item.lower() for item in obj["redline_deploy_suffixes"]),
        trust_mode=trust_mode,
        sha256=policy_sha256,
        source=source,
    )


def parse_policy(data: bytes, *, source: str) -> Policy:
    if len(data) > MAX_POLICY_BYTES:
        raise _invalid(f"exceeds {MAX_POLICY_BYTES} bytes")
    try:
        text = data.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise _invalid(f"not valid UTF-8 JSON ({exc})") from exc
    return validate_policy(obj, source=source, policy_sha256=hashlib.sha256(data).hexdigest())


def _reject_json_constant(name: str) -> None:
    raise ValueError(f"JSON constant {name} is not allowed")


def _read_regular_file(path: Path, limit: int, *, code: str = "review_policy_invalid") -> bytes:
    """Read ``path`` refusing symlinks, non-regular files and oversized content."""

    def bad(detail: str) -> GateError:
        return GateError(code, f"invalid file '{path}': {detail}")

    for candidate in (path, *path.parents):
        if candidate.is_symlink():
            raise bad("is or resolves through a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise bad(f"cannot open ({exc.strerror or exc})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise bad("not a regular file")
        if st.st_size > limit:
            raise bad(f"exceeds {limit} bytes")
        chunks = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise bad(f"cannot read ({exc.strerror or exc})") from exc
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > limit:
        raise bad(f"exceeds {limit} bytes")
    return data


def load_policy(path: str | Path) -> Policy:
    """Load and validate a policy from a local file (symlinks are rejected)."""
    policy_path = Path(path)
    return parse_policy(_read_regular_file(policy_path, MAX_POLICY_BYTES), source=str(policy_path))


# ------------------------------------------------------------------------------ git

# Only these variables are ever copied from the caller's environment into a
# ``git`` child process: nothing secret, nothing ``GIT_*``, nothing host-specific.
_GIT_ENV_ALLOWLIST = frozenset(
    {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR", "COMSPEC"}
)
# Minimal, fully controlled environment for every ``git`` invocation.
_GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_ATTR_NOSYSTEM": "1",
}


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _GIT_ENV_ALLOWLIST}
    env.update(_GIT_ENV)
    return env


def _run_git(repo_dir: Path, args: list[str], *, extra_env: dict[str, str], code: str) -> bytes:
    try:
        proc = subprocess.run(  # fixed argv, no shell
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            check=False,
            env=_git_env() | extra_env,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateError(code, f"git failed to run: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GateError(
            code, f"git {' '.join(args[:3])} failed: {detail[-1] if detail else proc.returncode}"
        )
    if len(proc.stdout) > MAX_DIFF_BYTES:
        raise GateError(code, f"git output exceeds {MAX_DIFF_BYTES} bytes")
    return proc.stdout


def policy_candidates(relpath: str | None) -> list[str]:
    """Resolve which trusted base-commit paths to try for the policy."""
    if relpath is None:
        return list(DEFAULT_POLICY_CANDIDATES)
    if ".." in relpath.split("/") or not POLICY_PATH_RE.fullmatch(relpath):
        raise UsageError(
            f"--policy-from-base must be a relative path inside the repository: {relpath!r}"
        )
    return [relpath]


def load_policy_from_base(repo_dir: Path, base_sha: str, relpath: str | None) -> Policy:
    """Read the policy from the trusted base commit via ``git show <base>:<path>``."""
    tried = []
    for candidate in policy_candidates(relpath):
        try:
            data = _run_git(
                repo_dir,
                ["show", f"{base_sha}:{candidate}"],
                extra_env={},
                code="review_policy_missing",
            )
        except GateError:
            tried.append(candidate)
            continue
        if len(data) > MAX_POLICY_BYTES:
            raise _invalid(f"'{candidate}' at base exceeds {MAX_POLICY_BYTES} bytes")
        return parse_policy(data, source=f"{base_sha[:12]}:{candidate}")
    raise GateError(
        "review_policy_missing",
        f"no review policy found in base commit {base_sha[:12]} (tried: {', '.join(tried)})",
    )


# ----------------------------------------------------------------------------- diff


@dataclass(frozen=True)
class FileChange:
    path: str
    added: int
    deleted: int
    is_rename_source: bool = False

    @property
    def changed_lines(self) -> int:
        """A rename source path is only checked for redlines; its lines live on the new path."""
        return 0 if self.is_rename_source else self.added + self.deleted


@dataclass(frozen=True)
class DiffStats:
    files: tuple[FileChange, ...]

    @property
    def total_changed_lines(self) -> int:
        return sum(fc.changed_lines for fc in self.files)

    @property
    def changed_files(self) -> int:
        return sum(1 for fc in self.files if not fc.is_rename_source)

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(fc.path for fc in self.files)


def collect_git_diff_stats(repo_dir: Path, base_sha: str, head_sha: str) -> DiffStats:
    """Collect numstat for ``base...head`` using base-commit attributes (tamper resistant)."""
    for label, sha in (("base", base_sha), ("head", head_sha)):
        if not FULL_SHA_RE.fullmatch(sha):
            raise UsageError(f"{label} sha must be a full 40-hex commit id, got {sha!r}")
    output = _run_git(
        repo_dir,
        [
            "diff",
            "--numstat",
            "-z",
            "--text",
            "--no-ext-diff",
            "--no-textconv",
            f"{base_sha}...{head_sha}",
            "--",
        ],
        extra_env={"GIT_ATTR_SOURCE": base_sha},
        code="git_diff_failed",
    )
    # Record layout with -z: "added<TAB>deleted<TAB>path<NUL>", or for a rename
    # "added<TAB>deleted<TAB><NUL>old<NUL>new<NUL>".
    records = output.split(b"\0")
    changes: list[FileChange] = []
    index = 0
    while index < len(records) and records[index]:
        parts = records[index].split(b"\t")
        if len(parts) != 3:
            raise GateError("git_diff_failed", "malformed numstat record")
        added, deleted, raw_path = parts
        if raw_path:
            paths, index = [raw_path], index + 1
        else:
            if index + 2 >= len(records) or not records[index + 1] or not records[index + 2]:
                raise GateError("git_diff_failed", "malformed rename entry in numstat output")
            paths, index = records[index + 1 : index + 3], index + 3
        try:
            if added == b"-" and deleted == b"-":
                add_count = del_count = 0
            else:
                add_count, del_count = int(added), int(deleted)
        except ValueError as exc:
            raise GateError("git_diff_failed", "malformed line counts in numstat output") from exc
        for position, path_bytes in enumerate(paths):
            # Both paths of a rename are kept for redline matching; the counts
            # belong to the record only once (carried by the new path).
            changes.append(
                FileChange(
                    path=path_bytes.decode("utf-8", "surrogateescape"),
                    added=add_count,
                    deleted=del_count,
                    is_rename_source=position == 0 and len(paths) == 2,
                )
            )
    if not changes:
        raise GateError("empty_diff", "the diff is empty; nothing to review (fail-closed)")
    return DiffStats(tuple(changes))


# -------------------------------------------------------------------------- receipt


def parse_review_receipt(body: str) -> dict[str, str]:
    """Extract exactly one ``<!-- REVIEW-RECEIPT ... -->`` block from a text body."""
    text = body.replace("\r\n", "\n").replace("\r", "\n")
    opens = text.count(RECEIPT_OPEN)
    if opens == 0:
        raise GateError("review_receipt_missing", "no <!-- REVIEW-RECEIPT --> block in the PR body")
    if opens > 1:
        raise GateError(
            "review_receipt_duplicate",
            f"found {opens} REVIEW-RECEIPT blocks; exactly one is allowed",
        )
    blocks = RECEIPT_BLOCK_RE.findall(text)
    if len(blocks) != 1:
        raise GateError(
            "review_receipt_malformed", "REVIEW-RECEIPT block is not closed with a newline + '-->'"
        )
    receipt: dict[str, str] = {}
    for raw_line in blocks[0].split("\n"):
        match = RECEIPT_LINE_RE.fullmatch(raw_line)
        if match is None:
            raise GateError("review_receipt_malformed", f"malformed receipt line: {raw_line!r}")
        key, value = match.group(1), (match.group(3) or "").strip()
        if key not in RECEIPT_KEYS:
            raise GateError("review_receipt_malformed", f"unknown receipt key: {key!r}")
        if key in receipt:
            raise GateError("review_receipt_duplicate_key", f"duplicate receipt key: {key!r}")
        if any(unicodedata.category(ch) in ("Cc", "Cf") or ch in "\u2028\u2029" for ch in value):
            raise GateError(
                "review_receipt_malformed", f"control characters in receipt key: {key!r}"
            )
        receipt[key] = value
    missing = [key for key in RECEIPT_KEYS if key not in receipt]
    if missing:
        raise GateError("review_receipt_malformed", f"missing receipt keys: {', '.join(missing)}")
    return receipt


def render_review_receipt(values: dict[str, str]) -> str:
    """Render a receipt block from ``values`` (every RECEIPT_KEYS entry must be present)."""
    lines = ["<!-- REVIEW-RECEIPT"]
    for key in RECEIPT_KEYS:
        value = values[key]
        if any(ch in "\r\n" or unicodedata.category(ch) in ("Cc", "Cf") for ch in value):
            raise UsageError(f"receipt value for {key!r} contains control characters or newlines")
        lines.append(f"{key}: {value}" if value else f"{key}:")
    lines.append("-->")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------- attestation


def attestation_payload(
    *, repo: str, pr_number: str, head_sha: str, policy_sha256: str, receipt: dict[str, str]
) -> str:
    """Deterministic canonical JSON covering every decision-affecting receipt field."""
    doc = {
        "version": 1,
        "repo": repo,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "policy_sha256": policy_sha256,
        "receipt": {key: receipt[key] for key in SIGNED_RECEIPT_KEYS},
    }
    return json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def sign_payload(key: bytes, payload: str) -> str:
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _hmac_key(env_name: str) -> bytes | None:
    value = os.environ.get(env_name)
    if not value:
        return None
    return value.encode("utf-8")


def authenticate_receipt(
    *,
    trust_mode: str,
    policy: Policy,
    body_receipt: dict[str, str] | None,
    body_error: GateError | None,
    hmac_key: bytes | None,
    repo: str,
    pr_number: str,
    head_sha: str,
) -> tuple[dict[str, str], bool, str | None]:
    """Return ``(receipt, attested, via)`` where ``via`` is ``"hmac"`` or ``None``.

    ``advisory`` mode trusts the PR body without proof (``attested=False``).
    ``strict`` mode requires a valid HMAC-SHA256 ``attestation_sig`` on the body receipt.
    """
    if body_receipt is None:
        raise body_error  # type: ignore[misc]
    if trust_mode == TRUST_ADVISORY:
        return body_receipt, False, None
    signature = body_receipt["attestation_sig"]
    if not signature:
        raise GateError("attestation_missing", "strict mode requires attestation_sig in the receipt")
    if not HEX_64_RE.fullmatch(signature):
        raise GateError("attestation_invalid", "attestation_sig must be 64 lower-case hex characters")
    if hmac_key is None:
        raise GateError("attestation_key_missing", "HMAC key environment variable is not set")
    payload = attestation_payload(
        repo=repo,
        pr_number=pr_number,
        head_sha=head_sha,
        policy_sha256=policy.sha256,
        receipt=body_receipt,
    )
    if not hmac.compare_digest(sign_payload(hmac_key, payload), signature):
        raise GateError("attestation_invalid", "attestation_sig does not match the receipt")
    return body_receipt, True, "hmac"


# ------------------------------------------------------------------------ evaluate


def _verdict_violations(
    fail, prefix: str, receipt: dict[str, str], *, waiver_key: str, waiver_code: str
) -> None:
    label = "final_" if prefix == "final_" else ""
    if receipt[f"{prefix}verdict"] != "PASS":
        fail(
            f"{prefix}verdict_not_pass",
            f"{label}verdict must be PASS, got {receipt[f'{prefix}verdict']!r}",
        )
    if not re.fullmatch(r"0", receipt[f"{prefix}p0"]):
        fail(f"{prefix}p0_present", f"{label}p0 must be 0, got {receipt[f'{prefix}p0']!r}")
    p1_text = receipt[f"{prefix}p1"]
    if not re.fullmatch(r"[0-9]+", p1_text):
        fail(f"{prefix}p1_invalid", f"{label}p1 must be a non-negative integer, got {p1_text!r}")
    elif p1_text.strip("0") and not receipt[waiver_key]:
        fail(waiver_code, f"{waiver_key} is required when {prefix}p1 > 0")


def evaluate_review_policy(
    policy: Policy, receipt: dict[str, str], head_sha: str, diff: DiffStats
) -> tuple[list[dict[str, str]], dict]:
    """Return ``(violations, summary)``; an empty violation list means PASS."""
    violations: list[dict[str, str]] = []

    def fail(code: str, message: str) -> None:
        violations.append({"code": code, "message": message})

    receipt_sha = receipt["head_sha"].lower()
    if not FULL_SHA_RE.fullmatch(receipt_sha):
        fail("head_sha_invalid", "receipt head_sha must be a full 40-hex commit id")
    elif receipt_sha != head_sha:
        fail(
            "head_sha_mismatch",
            f"receipt head_sha {receipt_sha[:12]} does not equal actual PR head {head_sha[:12]} (stale receipt?)",
        )

    author = receipt["author_family"].lower()
    reviewer_family = receipt["reviewer_family"].lower()
    reviewer = receipt["reviewer"]
    if not reviewer:
        fail("reviewer_required", "reviewer is required")
    elif not ID_RE.fullmatch(reviewer):
        fail("reviewer_invalid", "reviewer must match ^[A-Za-z0-9._-]{1,80}$")
    author_id = receipt["author_id"].lower()
    reviewer_id = receipt["reviewer_id"].lower()
    for key, value in (("author_id", author_id), ("reviewer_id", reviewer_id)):
        if not value:
            fail(f"{key}_required", f"{key} is required")
        elif not ID_RE.fullmatch(value):
            fail(f"{key}_invalid", f"{key} must match ^[A-Za-z0-9._-]{{1,80}}$")
    if author_id and reviewer_id and author_id == reviewer_id:
        fail("same_identity_review", "author_id and reviewer_id must differ")
    redline = {}
    for fc in diff.files:
        rules = policy.redline_rules(fc.path)
        if rules:
            redline[fc.path] = rules
    touches_redline = bool(redline)

    if author not in policy.allowed_families:
        fail("author_family_not_allowed", f"author_family {author!r} is not in allowed_families")
    if reviewer_family not in policy.allowed_families:
        fail(
            "reviewer_family_not_allowed",
            f"reviewer_family {reviewer_family!r} is not in allowed_families",
        )
    if author and author == reviewer_family:
        fail("same_family_review", f"author_family and reviewer_family are both {author!r}")
    if author in policy.forbidden_author_families:
        fail("author_family_forbidden", f"author_family {author!r} is in forbidden_author_families")
    if touches_redline:
        for role, family in (("author_family", author), ("reviewer_family", reviewer_family)):
            if family in policy.redline_r1_forbidden_families:
                fail(
                    "redline_family_forbidden",
                    f"{role} {family!r} may not take part in a redline change",
                )

    _verdict_violations(
        fail, "", receipt, waiver_key="p1_waiver_reason", waiver_code="p1_waiver_required"
    )

    approval_id = receipt["approval_id"]
    if approval_id and not APPROVAL_ID_RE.fullmatch(approval_id):
        fail("approval_id_invalid", "approval_id must match ^[A-Za-z0-9._-]{6,120}$")

    if touches_redline:
        final_reviewer_lower = receipt["final_reviewer"].lower()
        if not final_reviewer_lower:
            fail("final_reviewer_required", "a redline change requires final_reviewer")
        elif final_reviewer_lower in policy.active_final_reviewers:
            pass
        elif final_reviewer_lower in policy.legacy_final_reviewers:
            if not receipt["final_review_legacy_reason"]:
                fail(
                    "final_review_legacy_reason_required",
                    f"{final_reviewer_lower!r} is a legacy final reviewer and needs final_review_legacy_reason",
                )
        else:
            fail(
                "final_reviewer_not_active",
                f"final_reviewer {final_reviewer_lower!r} is not an allowed final reviewer",
            )
        if final_reviewer_lower and final_reviewer_lower in {reviewer.lower(), reviewer_id, author_id}:
            fail(
                "final_reviewer_not_independent",
                "final_reviewer must differ from the first reviewer and the author",
            )
        _verdict_violations(
            fail,
            "final_",
            receipt,
            waiver_key="final_p1_waiver_reason",
            waiver_code="final_p1_waiver_required",
        )
        if not approval_id:
            fail("approval_id_required_redline", "a redline change requires a valid approval_id")

    if diff.total_changed_lines > policy.max_unapproved_lines and not approval_id:
        fail(
            "approval_id_required_over_limit",
            f"{diff.total_changed_lines} changed lines exceed max_unapproved_lines={policy.max_unapproved_lines}",
        )

    summary = {
        "tool": TOOL_NAME,
        "head_sha": head_sha,
        "author_family": author,
        "reviewer": receipt["reviewer"],
        "reviewer_family": reviewer_family,
        "final_reviewer": receipt["final_reviewer"],
        "changed_files": diff.changed_files,
        "total_changed_lines": diff.total_changed_lines,
        "max_unapproved_lines": policy.max_unapproved_lines,
        "touches_redline": touches_redline,
        "redline_paths": {path: list(rules) for path, rules in sorted(redline.items())},
        "policy_source": policy.source,
    }
    return violations, summary


# ------------------------------------------------------------------------------ cli


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=TOOL_NAME,
        description="""Fail-closed cross-family review gate.

The gate reads the pull request event, verifies exactly one REVIEW-RECEIPT
block against the trusted review policy, and checks the real diff between the
base and head commits. In strict mode (default) the receipt is only accepted
when it carries a valid HMAC-SHA256 attestation_sig over every receipt field.
It never executes PR head code.

Receipt keys: head_sha, author_family, author_id, reviewer, reviewer_id,
reviewer_family, verdict, p0, p1, p1_waiver_reason, final_reviewer,
final_verdict, final_p0, final_p1, final_p1_waiver_reason,
final_review_legacy_reason, approval_id, attestation_sig.
""",
        epilog=(
            "exit codes: 0 PASS, 1 BLOCK/REJECT, 2 usage error. "
            "Prefer --policy-from-base so a PR cannot weaken its own policy. "
            "Use --sign-receipt with the same policy flags to mint an attested receipt."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--repo-dir", default=".", help="git repository to inspect (default: current directory)"
    )
    parser.add_argument(
        "--base-sha", help="full 40-hex base commit (default: event pull_request.base.sha)"
    )
    parser.add_argument(
        "--head-sha", help="full 40-hex head commit (default: event pull_request.head.sha)"
    )
    parser.add_argument(
        "--event-path", help="path to the pull_request / pull_request_target event JSON"
    )
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--policy-file", help="local policy file (symlinks are rejected)")
    policy.add_argument(
        "--policy-from-base",
        nargs="?",
        const="",
        default=None,
        help=(
            "read the policy from the trusted base commit via 'git show <base>:<path>'; "
            "without a value the first of .github/review-policy.json, .forgejo/review-policy.json, "
            "review-policy.json that exists is used (recommended)"
        ),
    )
    parser.add_argument(
        "--max-unapproved-lines",
        type=int,
        help="override policy.max_unapproved_lines (trusted workflow configuration only)",
    )
    parser.add_argument(
        "--trust-mode",
        choices=TRUST_MODES,
        help="strict (default): require an HMAC-SHA256 attestation_sig; "
        "advisory: trust the unsigned PR body receipt (local / collaboration runs only)",
    )
    parser.add_argument(
        "--hmac-key-env",
        default=DEFAULT_HMAC_KEY_ENV,
        help=f"environment variable holding the HMAC-SHA256 key (default: {DEFAULT_HMAC_KEY_ENV})",
    )
    parser.add_argument(
        "--summary-out", help="always write the compact single-line JSON report to this path"
    )
    parser.add_argument("--sarif-out", help="write a SARIF 2.1.0 scan")
    parser.add_argument("--html-report", help="write a self-contained HTML audit report")
    parser.add_argument("--append-ledger", help="append this decision to a JSONL ledger")
    parser.add_argument("--verify-ledger", help="verify a JSONL ledger and exit")
    parser.add_argument("--ledger-hmac-key-env", help="environment variable for the ledger key")
    parser.add_argument("--require-hmac", action="store_true", help="require signed ledger entries")
    parser.add_argument(
        "--format", choices=("json", "text"), default="text", help="output format (default: text)"
    )
    parser.add_argument(
        "--print-receipt-template",
        action="store_true",
        help="print copy-pasteable receipt templates (standard and redline) and exit 0",
    )
    parser.add_argument(
        "--print-example-policy",
        action="store_true",
        help="print the default example policy and exit 0",
    )
    # --- --sign-receipt (review bot / trusted CI) ---------------------------------
    sign = parser.add_argument_group("sign-receipt")
    sign.add_argument(
        "--sign-receipt",
        action="store_true",
        help="sign the receipt described by the arguments below with HMAC-SHA256 and print the block",
    )
    sign.add_argument("--repo", help="[sign-receipt] repository as owner/name")
    sign.add_argument("--pr-number", type=int, help="[sign-receipt] pull request number")
    sign.add_argument("--author-family", help="[sign-receipt] value for author_family")
    sign.add_argument("--reviewer", help="[sign-receipt] value for reviewer")
    sign.add_argument("--reviewer-family", help="[sign-receipt] value for reviewer_family")
    sign.add_argument("--verdict", choices=("PASS", "FAIL"), help="[sign-receipt] value for verdict")
    sign.add_argument("--p0", type=int, help="[sign-receipt] number of P0 findings")
    sign.add_argument("--p1", type=int, help="[sign-receipt] number of P1 findings")
    sign.add_argument("--p1-waiver-reason", default="", help="[sign-receipt] waiver when p1 > 0")
    sign.add_argument("--final-reviewer", default="", help="[sign-receipt] final reviewer name")
    sign.add_argument("--final-verdict", default="", choices=("", "PASS", "FAIL"), help="[sign-receipt] final verdict")
    sign.add_argument("--final-p0", default="", help="[sign-receipt] final P0 count")
    sign.add_argument("--final-p1", default="", help="[sign-receipt] final P1 count")
    sign.add_argument("--final-p1-waiver-reason", default="", help="[sign-receipt] final waiver")
    sign.add_argument("--final-review-legacy-reason", default="", help="[sign-receipt] legacy reason")
    sign.add_argument("--approval-id", default="", help="[sign-receipt] approval record id")
    sign.add_argument("--author-id", default="", help="[sign-receipt] required author account id/login")
    sign.add_argument("--reviewer-id", default="", help="[sign-receipt] required reviewer account id/login")
    sign.add_argument(
        "--policy-sha256",
        default="",
        help="[sign-receipt] policy digest when the policy file is not available locally",
    )
    return parser


def _load_event(event_path: str) -> dict:
    try:
        raw = _read_regular_file(Path(event_path), MAX_EVENT_BYTES, code="event_invalid")
    except GateError as exc:
        raise GateError("event_invalid", f"cannot read event file: {exc.message}") from exc
    try:
        event = json.loads(raw.decode("utf-8"))
        pr = event["pull_request"]
        head = pr["head"]["sha"]
        base = pr["base"]["sha"]
        body = pr.get("body") or ""
        repo = event.get("repository", {}).get("full_name", "")
        number = pr.get("number")
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise GateError("event_invalid", f"event file is not a pull_request event: {exc}") from exc
    if not isinstance(head, str) or not isinstance(body, str):
        raise GateError("event_invalid", "event file is not a pull_request event")
    if not isinstance(repo, str):
        raise GateError("event_invalid", "repository.full_name must be a string")
    return {
        "head_sha": head,
        "base_sha": base if isinstance(base, str) else "",
        "body": body,
        "title": pr.get("title") if isinstance(pr.get("title"), str) else "",
        "repo": repo,
        "pr_number": number,
    }


def _require_event_identity(event: dict) -> tuple[str, str]:
    """Strict mode binds the signature to ``repository.full_name`` and ``pull_request.number``."""
    repo, number = event["repo"], event["pr_number"]
    if not repo:
        raise GateError("event_invalid", "strict mode needs repository.full_name in the event")
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
        raise GateError("event_invalid", "pull_request.number must be a positive integer")
    return repo, str(number)


def _resolve_policy(
    args: argparse.Namespace, repo_dir: Path, base_sha: str
) -> Policy:
    if getattr(args, "policy_file", None):
        return load_policy(args.policy_file)
    if getattr(args, "policy_from_base", None) is not None:
        return load_policy_from_base(repo_dir, base_sha, args.policy_from_base or None)
    raise UsageError("one of --policy-file or --policy-from-base is required")


def run_gate(args: argparse.Namespace, audit: dict | None = None) -> tuple[int, dict]:
    repo_dir = Path(args.repo_dir)
    trust_mode = args.trust_mode or TRUST_STRICT  # refined by the policy below
    try:
        if not args.event_path:
            raise UsageError("--event-path is required in gate mode")
        event = _load_event(args.event_path)
        base_sha = (args.base_sha or event["base_sha"]).lower()
        head_sha = (args.head_sha or event["head_sha"]).lower()
        if not FULL_SHA_RE.fullmatch(base_sha):
            raise UsageError(f"base sha must be a full 40-hex commit id, got {base_sha!r}")
        if not FULL_SHA_RE.fullmatch(head_sha):
            raise UsageError(f"head sha must be a full 40-hex commit id, got {head_sha!r}")
        if args.max_unapproved_lines is not None and args.max_unapproved_lines < 0:
            raise UsageError("--max-unapproved-lines must be >= 0")
        if audit is not None:
            number = event["pr_number"]
            audit.update(
                repo=event["repo"], title=event["title"], base_sha=base_sha, head_sha=head_sha,
                pr_number=number if type(number) is int and number > 0 else None,
            )
        policy = _resolve_policy(args, repo_dir, base_sha)
        if args.max_unapproved_lines is not None:
            policy = replace(policy, max_unapproved_lines=args.max_unapproved_lines)
        trust_mode = args.trust_mode or policy.trust_mode
        if audit is not None:
            audit.update(policy_sha256=policy.sha256, threshold=policy.max_unapproved_lines)
        if trust_mode == TRUST_ADVISORY:
            repo, pr_number = event["repo"], str(event["pr_number"])
        else:
            repo, pr_number = _require_event_identity(event)
        diff = collect_git_diff_stats(repo_dir, base_sha, head_sha)
        if audit is not None:
            audit.update(
                files=diff.files,
                changed_lines=diff.total_changed_lines,
                redline_paths={p: rules for p in diff.paths if (rules := policy.redline_rules(p))},
            )
        body_receipt: dict[str, str] | None = None
        body_error: GateError | None = None
        try:
            body_receipt = parse_review_receipt(event["body"])
            if audit is not None:
                for field in ("author_family", "reviewer_family", "reviewer", "final_reviewer",
                              "approval_id", "p1_waiver_reason", "final_p1_waiver_reason",
                              "final_review_legacy_reason"):
                    audit[field] = body_receipt[field]
        except GateError as exc:
            body_error = exc
        hmac_key = None if trust_mode == TRUST_ADVISORY else _hmac_key(args.hmac_key_env)
        receipt, attested, via = authenticate_receipt(
            trust_mode=trust_mode,
            policy=policy,
            body_receipt=body_receipt,
            body_error=body_error,
            hmac_key=hmac_key,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
        )
        violations, summary = evaluate_review_policy(policy, receipt, head_sha, diff)
    except UsageError as exc:
        return EXIT_USAGE, {
            "ok": False,
            "code": "usage_error",
            "violations": [],
            "error": str(exc),
            "trust_mode": trust_mode,
            "attested": False,
            "attested_via": None,
        }
    except GateError as exc:
        return EXIT_BLOCK, {
            "ok": False,
            "code": exc.code,
            "violations": [],
            "error": exc.message,
            "trust_mode": trust_mode,
            "attested": False,
            "attested_via": None,
        }
    base_report = {
        "trust_mode": trust_mode,
        "attested": attested,
        "attested_via": via,
    }
    if violations:
        return EXIT_BLOCK, {
            "ok": False,
            "code": violations[0]["code"],
            "violations": violations,
            "summary": summary,
            **base_report,
        }
    return EXIT_PASS, {
        "ok": True,
        "code": CODE_OK,
        "violations": [],
        "summary": summary,
        **base_report,
    }


# -------------------------------------------------------------------------- output

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_CONTROL_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\u2028": "\\u2028", "\u2029": "\\u2029"}


def _escape_control(text: str) -> str:
    """Escape control characters and Unicode line separators so text can never inject lines."""
    return _CONTROL_RE.sub(lambda m: _CONTROL_ESCAPES.get(m.group(0), f"\\x{ord(m.group(0)):02x}"), text)


def sanitize_line(*parts: str) -> str:
    """Join ``parts`` with control characters escaped and workflow command markers neutralised.

    ``::`` and ``##[`` are replaced anywhere in the line (not only at column 0), so
    no external text can ever emit or spoof a GitHub workflow command.
    """
    line = _escape_control("".join(parts))
    return line.replace("::", "\\x3a\\x3a").replace("##[", "\\x23\\x23[")


def _dump_safe_json(report: dict, *, compact: bool) -> str:
    """Serialise ``report`` so the output contains no ``::`` or ``##[`` substring.

    ``:`` and ``#`` only ever appear inside those two markers in JSON text, and
    ``\\u003a`` / ``\\u0023`` are valid RFC 8259 escapes, so the result is lossless.
    """
    text = json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":") if compact else None)
    return text.replace("::", "\\u003a\\u003a").replace("##[", "\\u0023\\u0023[")


def _render_text(report: dict) -> str:
    status = "PASS" if report["ok"] else "BLOCK"
    lines = [sanitize_line(f"{TOOL_NAME}: {status} ({report['code']})")]
    lines.append(
        sanitize_line(
            f"  trust_mode={report.get('trust_mode', TRUST_STRICT)} "
            f"attested={str(report.get('attested', False)).lower()}"
        )
    )
    for violation in report["violations"]:
        lines.append(sanitize_line(f"  [{violation['code']}] {violation['message']}"))
    if "error" in report:
        lines.append(sanitize_line("  error: ", report["error"]))
    summary = report.get("summary")
    if summary:
        lines.append(
            sanitize_line(
                f"  files={summary['changed_files']} lines={summary['total_changed_lines']} "
                f"limit={summary['max_unapproved_lines']} redline={str(summary['touches_redline']).lower()} "
                f"author={summary['author_family']} reviewer_family={summary['reviewer_family']}"
            )
        )
        for path, rules in summary["redline_paths"].items():
            lines.append(sanitize_line(f"  redline: {path} ({', '.join(rules)})"))
        lines.append(sanitize_line(f"  policy: {summary['policy_source']}"))
    return "\n".join(lines)


def _atomic_write(path: Path, text: str) -> None:
    """Replace a regular output file without ever writing through an existing link."""
    try:
        if path.is_symlink():
            raise ValueError("refusing symlink output")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
    except FileNotFoundError:
        pass
    else:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("output must be a regular file")
        finally:
            os.close(fd)
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp:
            temp.write(text.encode("utf-8", "backslashreplace"))
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def write_summary(path: str, report: dict) -> None:
    """Write ``report`` as one compact, sorted, single-line JSON document."""
    _atomic_write(Path(path), _dump_safe_json(report, compact=True) + "\n")


def _ledger_key(args: argparse.Namespace) -> bytes | None:
    if args.ledger_hmac_key_env is not None:
        key = _hmac_key(args.ledger_hmac_key_env)
        if not key:
            raise ValueError("ledger HMAC key environment variable is empty or unset")
        return key
    if args.require_hmac:
        raise ValueError("--require-hmac needs --ledger-hmac-key-env")
    return None


def _write_outputs(args: argparse.Namespace, report: dict, audit: dict, code: int) -> int:
    audit.update(ok=report["ok"], trust_mode=report.get("trust_mode"), attested=report.get("attested"))
    audit["findings"] = report["violations"]
    if "error" in report:
        audit["findings"] = [{"code": report["code"], "message": report["error"]}]
    outputs = [
        (args.summary_out, lambda path: write_summary(str(path), report)),
    ]
    if code != EXIT_USAGE:
        outputs.extend([
            (args.sarif_out, lambda path: _atomic_write(path, render_sarif(audit))),
            (args.html_report, lambda path: _atomic_write(path, render_html(audit))),
            (args.append_ledger, lambda path: append_ledger(path, audit, _ledger_key(args))),
        ])
    destinations = [Path(name) for name, _ in outputs if name is not None]
    if args.append_ledger:
        destinations.append(Path(args.append_ledger + ".lock"))
    try:
        distinct = {(p.parent.resolve(), p.name) for p in destinations}
    except (OSError, RuntimeError) as exc:
        print(sanitize_line(f"cannot resolve output path: {exc}"), file=sys.stderr)
        return EXIT_BLOCK
    if len(distinct) != len(destinations):
        print("output paths and ledger lock must be distinct", file=sys.stderr)
        return EXIT_BLOCK
    for name, write in outputs:
        if name is None:
            continue
        try:
            write(Path(name))
        except (OSError, ValueError) as exc:
            print(sanitize_line(f"cannot write {name!r}: {exc}"), file=sys.stderr)
            code = EXIT_BLOCK
    return code


def run_sign_receipt(args: argparse.Namespace) -> str:
    required = (
        "repo",
        "pr_number",
        "head_sha",
        "author_family",
        "author_id",
        "reviewer",
        "reviewer_id",
        "reviewer_family",
        "verdict",
    )
    missing = [name for name in required if not getattr(args, name)]
    if args.p0 is None:
        missing.append("p0")
    if args.p1 is None:
        missing.append("p1")
    if missing:
        flags = " ".join(f"--{name.replace('_', '-')}" for name in missing)
        raise UsageError(f"--sign-receipt requires {flags}")
    if args.pr_number <= 0:
        raise UsageError("--pr-number must be a positive integer")
    if args.p0 < 0 or args.p1 < 0:
        raise UsageError("--p0 and --p1 must be non-negative integers")
    args.head_sha = (args.head_sha or "").lower()
    if not FULL_SHA_RE.fullmatch(args.head_sha):
        raise UsageError(f"--head-sha must be a full 40-hex commit id, got {args.head_sha!r}")
    key = _hmac_key(args.hmac_key_env)
    if key is None:
        raise UsageError(f"environment variable {args.hmac_key_env} is not set")
    args.policy_sha256 = (args.policy_sha256 or "").lower()
    if args.policy_sha256:
        if not HEX_64_RE.fullmatch(args.policy_sha256):
            raise UsageError("--policy-sha256 must be 64 hex characters")
        policy_sha256 = args.policy_sha256
    else:
        base_sha = (args.base_sha or "").lower()
        if not FULL_SHA_RE.fullmatch(base_sha):
            raise UsageError("--sign-receipt needs --base-sha or --policy-sha256")
        policy = _resolve_policy(args, Path(args.repo_dir), base_sha)
        policy_sha256 = policy.sha256
    receipt = {
        "head_sha": args.head_sha,
        "author_family": args.author_family.lower(),
        "author_id": args.author_id,
        "reviewer": args.reviewer,
        "reviewer_id": args.reviewer_id,
        "reviewer_family": args.reviewer_family.lower(),
        "verdict": args.verdict,
        "p0": str(args.p0),
        "p1": str(args.p1),
        "p1_waiver_reason": args.p1_waiver_reason,
        "final_reviewer": args.final_reviewer,
        "final_verdict": args.final_verdict,
        "final_p0": args.final_p0,
        "final_p1": args.final_p1,
        "final_p1_waiver_reason": args.final_p1_waiver_reason,
        "final_review_legacy_reason": args.final_review_legacy_reason,
        "approval_id": args.approval_id,
        "attestation_sig": "",
    }
    payload = attestation_payload(
        repo=args.repo, pr_number=str(args.pr_number), head_sha=args.head_sha,
        policy_sha256=policy_sha256, receipt=receipt,
    )
    receipt["attestation_sig"] = sign_payload(key, payload)
    return render_review_receipt(receipt)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except UsageError as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    audit = {}
    try:
        if args.verify_ledger is not None:
            if any((args.append_ledger, args.event_path, args.sign_receipt, args.summary_out,
                    args.sarif_out, args.html_report, args.print_receipt_template,
                    args.print_example_policy)):
                raise UsageError("--verify-ledger is a standalone operation")
            try:
                count, tip = verify_ledger(Path(args.verify_ledger), _ledger_key(args))
            except (OSError, ValueError) as exc:
                print(sanitize_line(f"ledger verification failed: {exc}"), file=sys.stderr)
                return EXIT_BLOCK
            print(f"Verified {count} entries. Latest hash {tip}")
            return EXIT_PASS
        if (args.require_hmac or args.ledger_hmac_key_env is not None) and not args.append_ledger:
            raise UsageError("ledger key options require --append-ledger or --verify-ledger")
        if args.print_receipt_template:
            print("Standard change:")
            print(RECEIPT_TEMPLATE)
            print("Redline change (security-sensitive paths):")
            print(RECEIPT_TEMPLATE_REDLINE)
            return EXIT_PASS
        if args.print_example_policy:
            print(render_example_policy(), end="")
            return EXIT_PASS
        if args.sign_receipt:
            print(run_sign_receipt(args), end="")
            return EXIT_PASS
        collect = args.sarif_out or args.html_report or args.append_ledger
        code, report = run_gate(args, audit if collect else None)
    except UsageError as exc:
        report = {"ok": False, "code": "usage_error", "violations": [], "error": str(exc)}
        code = EXIT_USAGE
    code = _write_outputs(args, report, audit, code)
    if args.format == "json":
        print(_dump_safe_json(report, compact=False))
    else:
        print(_render_text(report))
    return code


if __name__ == "__main__":
    sys.exit(main())
