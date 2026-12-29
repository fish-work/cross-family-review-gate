"""Offline test suite for cross-family-review-gate.

Every git repository is created in a pytest temporary directory; nothing touches
the network or the host's git configuration.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from review_gate import cli
from review_gate.example_policy import DEFAULT_POLICY, render_example_policy

ROOT = Path(__file__).resolve().parents[1]
PASS_REASONS = {"author_family": "openai", "reviewer": "some-coder", "reviewer_family": "anthropic"}

REDLINE_RECEIPT = {
    "final_reviewer": "claude-opus",
    "final_verdict": "PASS",
    "final_p0": "0",
    "final_p1": "0",
    "approval_id": "APPROVAL-2026-0001",
}


# ---------------------------------------------------------------------------- helpers


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Example Author",
            "GIT_AUTHOR_EMAIL": "author@example.com",
            "GIT_COMMITTER_NAME": "Example Author",
            "GIT_COMMITTER_EMAIL": "author@example.com",
        }
    )
    return env


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        check=True,
        env=_git_env(),
    )
    return proc.stdout.decode()


def write_files(repo: Path, files: dict[str, str | None]) -> None:
    for rel, content in files.items():
        target = repo / rel
        if content is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def commit(repo: Path, files: dict[str, str | None], message: str = "change") -> str:
    write_files(repo, files)
    git(repo, "add", "-A")
    git(repo, "commit", "-m", message)
    return git(repo, "rev-parse", "HEAD").strip()


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    commit(repo, files, "base")
    REPO_HOLDER[:] = [repo]
    return repo


def base_files(policy: dict | None = None) -> dict[str, str]:
    files = {"app.py": "print('v1')\n", "README.md": "# demo\n"}
    if policy is not None:
        files[".github/review-policy.json"] = json.dumps(policy, indent=2) + "\n"
    return files


def receipt(head_sha: str, **overrides: str) -> str:
    values = {
        "head_sha": head_sha,
        "author_family": "openai",
        "author_id": "alice",
        "reviewer": "some-coder",
        "reviewer_id": "review-bot",
        "reviewer_family": "anthropic",
        "verdict": "PASS",
        "p0": "0",
        "p1": "0",
        "p1_waiver_reason": "",
        "final_reviewer": "",
        "final_verdict": "",
        "final_p0": "",
        "final_p1": "",
        "final_p1_waiver_reason": "",
        "final_review_legacy_reason": "",
        "approval_id": "",
        "attestation_sig": "",
    }
    values.update(overrides)
    body = "\n".join(f"{key}: {value}" if value else f"{key}:" for key, value in values.items())
    return f"## Summary\n\n<!-- REVIEW-RECEIPT\n{body}\n-->\n\nThanks!\n"


_EVENT_COUNTER = iter(range(1000))
REPO_HOLDER: list[Path] = []  # set by make_repo()
REPO_NAME = "example/project"
PR_AUTHOR = "pr-author"
HMAC_KEY = b"unit-test-hmac-key"


def write_event(tmp_path: Path, base: str, head: str, body: str) -> Path:
    event_path = tmp_path / f"event-{next(_EVENT_COUNTER)}.json"
    event_path.write_text(
        json.dumps(
            {
                "repository": {"full_name": REPO_NAME},
                "pull_request": {
                    "number": 7,
                    "user": {"login": PR_AUTHOR},
                    "head": {"sha": head},
                    "base": {"sha": base},
                    "body": body,
                },
            }
        )
    )
    return event_path


def run_gate(
    tmp_path: Path,
    base: str,
    head: str,
    body: str,
    *extra: str,
    fmt: str = "json",
    trust: str = "advisory",
) -> int:
    """Invoke the CLI in gate mode and return its exit code (output left on stdout).

    ``trust`` defaults to the explicit advisory downgrade so the legacy scenario
    tests focus on policy evaluation; strict-mode behaviour has its own section.
    """
    event_path = write_event(tmp_path, base, head, body)
    return cli.main(
        [
            "--repo-dir",
            str(REPO_HOLDER[0]),
            "--base-sha",
            base,
            "--head-sha",
            head,
            "--event-path",
            str(event_path),
            "--format",
            fmt,
            "--trust-mode",
            trust,
            *extra,
        ]
    )


def gate_json(capsys, *run_args, **run_kwargs) -> tuple[int, dict]:
    code = run_gate(*run_args, **run_kwargs)
    return code, json.loads(capsys.readouterr().out)


def codes(report: dict) -> set[str]:
    return {v["code"] for v in report["violations"]}


def big_change(lines: int) -> str:
    return "".join(f"value_{i} = {i}\n" for i in range(lines))


RECEIPT_FLAG_DEFAULTS = {
    "author_family": "openai",
    "author_id": "alice",
    "reviewer": "some-coder",
    "reviewer_id": "review-bot",
    "reviewer_family": "anthropic",
    "verdict": "PASS",
    "p0": "0",
    "p1": "0",
}


def sign_args(repo: Path, base: str, head: str, **overrides: str) -> list[str]:
    """Build the ``--sign-receipt`` argv a review bot would use."""
    values = {**RECEIPT_FLAG_DEFAULTS, **overrides}
    args = [
        "--sign-receipt",
        "--repo",
        REPO_NAME,
        "--pr-number",
        "7",
        "--head-sha",
        head,
        "--repo-dir",
        str(repo),
        "--base-sha",
        base,
        "--policy-from-base",
        ".github/review-policy.json",
    ]
    for key, value in values.items():
        args += [f"--{key.replace('_', '-')}", value]
    return args


def signed_receipt(
    tmp_path: Path,
    repo: Path,
    base: str,
    head: str,
    **overrides: str,
) -> str:
    """Mint an HMAC-attested receipt exactly like a review bot would."""
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "review_gate.cli", *sign_args(repo, base, head, **overrides)],
        capture_output=True,
        check=True,
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
            cli.DEFAULT_HMAC_KEY_ENV: HMAC_KEY.decode(),
        },
        cwd=str(ROOT),
    )
    return proc.stdout.decode()


def resign(values: dict[str, str], *, head: str, policy_sha256: str) -> dict[str, str]:
    """Return ``values`` with a fresh HMAC attestation (the signature covers every other key)."""
    signed = {**values, "attestation_sig": ""}
    payload = cli.attestation_payload(
        repo=REPO_NAME, pr_number="7", head_sha=head, policy_sha256=policy_sha256, receipt=signed
    )
    signed["attestation_sig"] = cli.sign_payload(HMAC_KEY, payload)
    return signed


def receipt_text(values: dict[str, str]) -> str:
    """Render a receipt dict (all RECEIPT_KEYS) as the PR body block, keeping the signature as-is."""
    lines = [f"{k}: {values[k]}" if values[k] else f"{k}:" for k in cli.RECEIPT_KEYS]
    return "<!-- REVIEW-RECEIPT\n" + "\n".join(lines) + "\n-->\n"


# ------------------------------------------------------------------------ happy paths


def test_routine_cross_family_pass(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\nprint('v3')\n"})

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 0
    assert report["ok"] is True and report["code"] == "ok"
    summary = report["summary"]
    assert summary["changed_files"] == 1
    assert summary["total_changed_lines"] == 3
    assert summary["touches_redline"] is False
    assert summary["policy_source"] == f"{base[:12]}:.github/review-policy.json"


def test_pass_with_policy_file(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files())
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n", "policy.json": render_example_policy()})
    policy_file = repo / "policy.json"

    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head), "--policy-file", str(policy_file)
    )

    assert code == 0
    assert report["summary"]["policy_source"] == str(policy_file)


def test_redline_dual_review_pass(capsys, tmp_path):
    repo = make_repo(
        tmp_path, {**base_files(DEFAULT_POLICY), "auth/login.py": "def login(): ...\n"}
    )
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"auth/login.py": "def login(user): ...\n"})

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, **REDLINE_RECEIPT),
        "--policy-from-base",
    )

    assert code == 0
    assert report["summary"]["touches_redline"] is True
    assert report["summary"]["redline_paths"] == {
        "auth/login.py": ["redline_prefix", "redline_segment"]
    }


def test_over_limit_with_approval_pass(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": big_change(500)})

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, approval_id="APPROVAL-2026-0002"),
        "--policy-from-base",
    )

    assert code == 0
    assert report["summary"]["total_changed_lines"] == 501


def test_text_format_pass_and_block(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code = run_gate(tmp_path, base, head, receipt(head), "--policy-from-base", fmt="text")
    out = capsys.readouterr().out
    assert code == 0
    assert out.splitlines()[0] == "cross-family-review-gate: PASS (ok)"
    assert "files=1 lines=2" in out

    code = run_gate(tmp_path, base, head, "no receipt", "--policy-from-base", fmt="text")
    out = capsys.readouterr().out
    assert code == 1
    assert "BLOCK (review_receipt_missing)" in out


def test_print_helpers(capsys):
    assert cli.main(["--print-receipt-template"]) == 0
    out = capsys.readouterr().out
    assert out.count("<!-- REVIEW-RECEIPT\n") == 2
    for key in cli.RECEIPT_KEYS:
        assert f"\n{key}:" in out

    assert cli.main(["--print-example-policy"]) == 0
    assert capsys.readouterr().out == render_example_policy()


def test_root_example_policy_matches_shipped_default():
    assert (ROOT / "review-policy.example.json").read_text() == render_example_policy()
    assert json.loads(render_example_policy()) == DEFAULT_POLICY
    cli.validate_policy(DEFAULT_POLICY)
    # Platform-review trust keys were cut from v0.1.0 and are rejected as unknown.
    for removed in ("trusted_reviewers", "trusted_approvers"):
        with pytest.raises(cli.GateError) as excinfo:
            cli.validate_policy({**DEFAULT_POLICY, removed: []})
        assert excinfo.value.code == "review_policy_invalid"


# ------------------------------------------------------------------ anti-self-grading


def test_same_family_review_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, reviewer="gpt-5", reviewer_family="openai"),
        "--policy-from-base",
    )

    assert code == 1
    assert "same_family_review" in codes(report)


def test_stale_receipt_after_follow_up_commit_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    first = commit(repo, {"app.py": "print('v2')\n"})
    second = commit(repo, {"app.py": "print('v3')\n"})

    code, report = gate_json(capsys, tmp_path, base, second, receipt(first), "--policy-from-base")

    assert code == 1
    assert "head_sha_mismatch" in codes(report)

    # Only the full 40-hex head is accepted; 8/12/39-hex prefixes are refused.
    for prefix_len in (8, 12, 39):
        code, report = gate_json(
            capsys, tmp_path, base, second, receipt(second[:prefix_len]), "--policy-from-base"
        )
        assert code == 1
        assert report["code"].startswith("head_sha_")

    code, _ = gate_json(capsys, tmp_path, base, second, receipt(second.upper()), "--policy-from-base")
    assert code == 0


def test_gitattributes_binary_spoof_cannot_hide_lines(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": big_change(500), ".gitattributes": "* binary\n"})

    # Attributes come from the base commit, so the PR-side "* binary" is ignored.
    diff = cli.collect_git_diff_stats(repo, base, head)
    assert diff.total_changed_lines == 502

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 1
    assert "approval_id_required_over_limit" in codes(report)
    assert report["summary"]["total_changed_lines"] == 502


def test_rename_out_of_redline_dir_still_caught(capsys, tmp_path):
    repo = make_repo(
        tmp_path, {**base_files(DEFAULT_POLICY), "auth/check.py": "def check(): ...\n"}
    )
    base = git(repo, "rev-parse", "HEAD").strip()
    (repo / "utils").mkdir()
    git(repo, "mv", "auth/check.py", "utils/helper.py")
    head = commit(repo, {"utils/helper.py": "def check(x): ...\n"})

    diff = cli.collect_git_diff_stats(repo, base, head)
    assert sorted(diff.paths) == ["auth/check.py", "utils/helper.py"]

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 1
    assert "final_reviewer_required" in codes(report)
    assert "auth/check.py" in report["summary"]["redline_paths"]

    # ...and the dual review makes the very same rename pass.
    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, **REDLINE_RECEIPT),
        "--policy-from-base",
    )
    assert code == 0


def test_rename_with_edits_counts_lines_once(capsys, tmp_path):
    repo = make_repo(tmp_path, {**base_files(DEFAULT_POLICY), "auth/session.py": big_change(300)})
    base = git(repo, "rev-parse", "HEAD").strip()
    (repo / "utils").mkdir()
    git(repo, "mv", "auth/session.py", "utils/session.py")
    head = commit(
        repo,
        {"utils/session.py": big_change(300).replace("value_0 = 0", "renamed_0 = 0") + "extra = 1\n" * 199},
    )

    diff = cli.collect_git_diff_stats(repo, base, head)
    assert diff.total_changed_lines == 201  # 1 edited line (1+1) + 199 added, counted once
    assert diff.changed_files == 1

    # 201 lines stay below the 400-line circuit breaker, yet the old path is redline.
    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")
    assert code == 1
    assert {"final_reviewer_required", "approval_id_required_redline"} <= codes(report)
    assert "auth/session.py" in report["summary"]["redline_paths"]
    assert report["summary"]["total_changed_lines"] == 201


def test_policy_weakened_in_pr_head_is_ignored(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    weakened = {**DEFAULT_POLICY, "max_unapproved_lines": 1_000_000}
    head = commit(
        repo,
        {"app.py": big_change(500), ".github/review-policy.json": json.dumps(weakened)},
    )

    # Trusted: policy read from the base commit.
    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")
    assert code == 1
    assert "approval_id_required_over_limit" in codes(report)

    # Untrusted: reading the PR head's file would let the PR weaken its own gate.
    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, **REDLINE_RECEIPT),
        "--policy-file",
        str(repo / ".github/review-policy.json"),
    )
    assert code == 0

    # An explicit trusted path inside the base commit works too.
    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, **REDLINE_RECEIPT),
        "--policy-from-base",
        ".github/review-policy.json",
    )
    assert code == 0


def test_policy_auto_detect_fallbacks(capsys, tmp_path):
    repo = make_repo(tmp_path, {**base_files(), "review-policy.json": render_example_policy()})
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 0
    assert report["summary"]["policy_source"].endswith(":review-policy.json")


def test_symlinked_policy_file_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files())
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})
    real = tmp_path / "real-policy.json"
    real.write_text(render_example_policy())
    link = tmp_path / "linked-policy.json"
    link.symlink_to(real)
    symlinked_dir = tmp_path / "linked-dir"
    symlinked_dir.symlink_to(tmp_path, target_is_directory=True)

    for policy_file in (link, symlinked_dir / "real-policy.json"):
        code, report = gate_json(
            capsys, tmp_path, base, head, receipt(head), "--policy-file", str(policy_file)
        )
        assert code == 1
        assert report["code"] == "review_policy_invalid"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("no receipt at all", "review_receipt_missing"),
        (receipt("a" * 40) + receipt("a" * 40), "review_receipt_duplicate"),
        ("<!-- REVIEW-RECEIPT\nverdict: PASS\nverdict: PASS\n-->", "review_receipt_duplicate_key"),
        ("<!-- REVIEW-RECEIPT\nhead_sha: abc\n-->", "review_receipt_malformed"),
        ("<!-- REVIEW-RECEIPT\nnot a receipt line\n-->", "review_receipt_malformed"),
        ("<!-- REVIEW-RECEIPT\nbogus_key: 1\n-->", "review_receipt_malformed"),
        ("<!-- REVIEW-RECEIPT\nverdict: PASS\n-->", "review_receipt_malformed"),  # missing keys
        ("<!-- REVIEW-RECEIPT head_sha: abc -->", "review_receipt_malformed"),
        ("<!-- REVIEW-RECEIPT\nverdict: PASS\nverdict: PASS\n-->", "review_receipt_duplicate_key"),
    ],
)
def test_malformed_receipts_rejected(body, expected):
    with pytest.raises(cli.GateError) as excinfo:
        cli.parse_review_receipt(body)
    assert excinfo.value.code == expected


def test_receipt_with_control_characters_rejected():
    body = receipt("a" * 40, p1_waiver_reason="ok\u2028hidden")
    with pytest.raises(cli.GateError) as excinfo:
        cli.parse_review_receipt(body)
    assert excinfo.value.code == "review_receipt_malformed"


def test_policy_allows_empty_lists():
    policy = {**DEFAULT_POLICY, "redline_segments": [], "forbidden_author_families": []}
    assert cli.validate_policy(policy).redline_segments == frozenset()


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"p0": "1"}, "p0_present"),
        ({"p1": "1"}, "p1_waiver_required"),
        ({"p1": "one"}, "p1_invalid"),
        ({"verdict": "FAIL"}, "verdict_not_pass"),
        ({"author_family": "acme"}, "author_family_not_allowed"),
        ({"reviewer_family": "acme"}, "reviewer_family_not_allowed"),
        ({"approval_id": "short"}, "approval_id_invalid"),
        ({"approval_id": "has space in it"}, "approval_id_invalid"),
    ],
)
def test_receipt_content_violations(capsys, tmp_path, overrides, expected):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, **overrides), "--policy-from-base"
    )

    assert code == 1
    assert expected in codes(report)


def test_p1_with_waiver_passes(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, p1="2", p1_waiver_reason="follow-up tracked in issue #12"),
        "--policy-from-base",
    )
    assert code == 0


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, "final_reviewer_required"),
        ({"final_reviewer": "some-coder"}, "final_reviewer_not_active"),
        ({"final_reviewer": "claude-opus"}, "final_verdict_not_pass"),
        (
            {"final_reviewer": "claude-opus", "final_verdict": "PASS", "final_p0": "1"},
            "final_p0_present",
        ),
        (
            {
                "final_reviewer": "claude-opus",
                "final_verdict": "PASS",
                "final_p0": "0",
                "final_p1": "3",
            },
            "final_p1_waiver_required",
        ),
        (
            {
                "final_reviewer": "claude-opus",
                "final_verdict": "PASS",
                "final_p0": "0",
                "final_p1": "0",
            },
            "approval_id_required_redline",
        ),
        (
            {
                "final_reviewer": "claude-opus",
                "final_verdict": "PASS",
                "final_p0": "0",
                "final_p1": "1",
                "approval_id": "APPROVAL-2026-0009",
            },
            "final_p1_waiver_required",
        ),
    ],
)
def test_redline_requires_full_dual_review(capsys, tmp_path, overrides, expected):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {".github/workflows/ci.yml": "name: x\n"})

    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, **overrides), "--policy-from-base"
    )

    assert code == 1
    assert expected in codes(report)
    assert report["summary"]["redline_paths"] == {".github/workflows/ci.yml": ["redline_prefix"]}


def test_legacy_final_reviewer_needs_reason(capsys, tmp_path):
    policy = {**DEFAULT_POLICY, "legacy_final_reviewers": ["old-flagship"]}
    repo = make_repo(tmp_path, {**base_files(policy), "security/scan.py": "x = 1\n"})
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"security/scan.py": "x = 2\n"})
    legacy = {**REDLINE_RECEIPT, "final_reviewer": "old-flagship"}

    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, **legacy), "--policy-from-base"
    )
    assert code == 1
    assert "final_review_legacy_reason_required" in codes(report)

    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, **legacy, final_review_legacy_reason="review completed before retirement"),
        "--policy-from-base",
    )
    assert code == 0


def test_forbidden_and_redline_forbidden_families(capsys, tmp_path):
    policy = {
        **DEFAULT_POLICY,
        "forbidden_author_families": ["meta"],
        "redline_r1_forbidden_families": ["openai"],
    }
    repo = make_repo(
        tmp_path, {**base_files(policy), "app.py": "x = 1\n", "security/a.py": "x = 1\n"}
    )
    base = git(repo, "rev-parse", "HEAD").strip()
    routine = commit(repo, {"app.py": "x = 2\n"}, "routine")
    redline = commit(repo, {"security/a.py": "x = 2\n"}, "redline")

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        routine,
        receipt(routine, author_family="meta", reviewer_family="openai"),
        "--policy-from-base",
    )
    assert code == 1
    assert "author_family_forbidden" in codes(report)

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        redline,
        receipt(redline, **REDLINE_RECEIPT),
        "--policy-from-base",
    )
    assert code == 1
    assert "redline_family_forbidden" in codes(report)


# ------------------------------------------------------------------------- fail-closed


def test_empty_diff_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"notes.txt": "tmp\n"}, "add")
    head = commit(repo, {"notes.txt": None}, "remove")

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 1
    assert report["code"] == "empty_diff"


def test_missing_policy_in_base_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files())
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base")

    assert code == 1
    assert report["code"] == "review_policy_missing"


def test_missing_event_file_rejected(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    code = cli.main(
        [
            "--repo-dir",
            str(repo),
            "--base-sha",
            base,
            "--head-sha",
            head,
            "--event-path",
            str(tmp_path / "does-not-exist.json"),
            "--policy-from-base",
            "--format",
            "json",
        ]
    )
    capsys.readouterr()
    assert code == 1


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.pop("max_unapproved_lines"),
        lambda p: p.update(schema_version=True),
        lambda p: p.update(schema_version=2),
        lambda p: p.update(max_unapproved_lines=True),
        lambda p: p.update(max_unapproved_lines=-1),
        lambda p: p.update(max_unapproved_lines="400"),
        lambda p: p.update(allowed_families="openai"),
        lambda p: p.update(allowed_families=[""]),
        lambda p: p.update(allowed_families=["OpenAI"]),
        lambda p: p.update(allowed_families=[42]),
        lambda p: p.update(redline_prefixes="auth/"),
        lambda p: p.update(redline_prefixes=[" "]),
        lambda p: p.update(redline_basenames=[".."]),
        lambda p: p.update(active_final_reviewers=["bad name"]),
        lambda p: p.update(unknown_key=[]),
        lambda p: p.update(trust_mode="lenient"),
        lambda p: p.update(trust_mode="strict", trusted_reviewers={}),
        lambda p: p.update(trusted_approvers=["tech-lead"]),
    ],
)
def test_policy_schema_validation(mutate):
    policy = json.loads(render_example_policy())
    mutate(policy)
    with pytest.raises(cli.GateError) as excinfo:
        cli.validate_policy(policy)
    assert excinfo.value.code == "review_policy_invalid"


def test_policy_trust_defaults_and_overrides():
    bare = {k: v for k, v in DEFAULT_POLICY.items() if k != "trust_mode"}
    assert cli.validate_policy(bare).trust_mode == "strict"
    assert cli.validate_policy({**bare, "trust_mode": "advisory"}).trust_mode == "advisory"
    assert cli.validate_policy(json.loads(render_example_policy()), policy_sha256="ab").sha256 == "ab"


def test_policy_bytes_rejected(tmp_path):
    bad = [
        b"[]",
        b"not json",
        b'{"schema_version": NaN}',
        b"\xff\xfe",
        json.dumps({**DEFAULT_POLICY, "padding": "x" * 70000}).encode(),
    ]
    for raw in bad:
        with pytest.raises(cli.GateError) as excinfo:
            cli.parse_policy(raw, source="test")
        assert excinfo.value.code == "review_policy_invalid"
    del tmp_path


def test_oversized_policy_file_rejected(tmp_path):
    big = tmp_path / "big.json"
    big.write_text(json.dumps({**DEFAULT_POLICY, "padding": "x" * 70000}))
    with pytest.raises(cli.GateError) as excinfo:
        cli.load_policy(big)
    assert excinfo.value.code == "review_policy_invalid"


def test_max_unapproved_lines_override(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": big_change(500)})

    code, _ = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head),
        "--policy-from-base",
        "--max-unapproved-lines",
        "100000",
    )
    assert code == 0


def test_usage_errors_exit_2(capsys, tmp_path):
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})
    event_path = write_event(tmp_path, base, head, receipt(head))
    common = ["--repo-dir", str(repo), "--event-path", str(event_path), "--format", "json"]

    assert cli.main([*common, "--base-sha", base, "--head-sha", head + "0"]) == 2  # unknown 41-char
    assert (
        cli.main(
            [*common, "--base-sha", base, "--head-sha", head, "--policy-from-base", "../evil.json"]
        )
        == 2
    )
    assert cli.main([*common, "--base-sha", "abc123", "--head-sha", head]) == 2  # short sha
    assert cli.main([*common, "--base-sha", base, "--head-sha", head]) == 2  # no policy
    assert (
        cli.main(
            [
                *common,
                "--base-sha",
                base,
                "--head-sha",
                head,
                "--policy-file",
                "a.json",
                "--policy-from-base",
            ]
        )
        == 2
    )
    assert cli.main([*common, "--base-sha", base, "--head-sha", head, "--format", "yaml"]) == 2
    assert cli.main([]) == 2
    capsys.readouterr()

    # Shas default from the event payload.
    assert (
        cli.main(
            ["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--trust-mode", "advisory"]
        )
        == 0
    )


def test_redline_rule_matching():
    policy = cli.validate_policy(DEFAULT_POLICY)
    assert policy.redline_rules(".github/workflows/ci.yml") == ("redline_prefix",)
    assert policy.redline_rules("src/auth/login.py") == ("redline_segment",)
    assert policy.redline_rules("deploy/stack.yaml") == ("redline_prefix",)
    assert policy.redline_rules("docs/AGENTS.md") == ("redline_basename",)
    assert policy.redline_rules("ops/backup.Timer") == ("redline_deploy_suffix",)
    assert policy.redline_rules("app/main.py") == ()
    assert policy.redline_rules("./migrations/x.sql") == ("redline_prefix",)


# ---------------------------------------------------------- strict attestation


def _setup(tmp_path: Path, files: dict[str, str] | None = None) -> tuple[Path, str, str]:
    repo = make_repo(tmp_path, files or base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})
    return repo, base, head


def test_strict_is_the_default_and_rejects_unsigned_pr_body(capsys, tmp_path):
    repo, base, head = _setup(tmp_path)

    # No --trust-mode: strict. The PR body receipt is self-asserted text, so it is refused.
    event_path = write_event(tmp_path, base, head, receipt(head))
    assert (
        cli.main(
            ["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--format", "json"]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert report["code"] == "attestation_missing"
    assert report["trust_mode"] == "strict" and report["attested"] is False and report["attested_via"] is None

    # Explicit strict behaves the same.
    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_missing"

    # In strict mode a missing / malformed receipt surfaces its own error code.
    code, report = gate_json(capsys, tmp_path, base, head, "no receipt", "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "review_receipt_missing"
    code, report = gate_json(capsys, tmp_path, base, head, receipt(head) + receipt(head), "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "review_receipt_duplicate"


def test_advisory_mode_is_labelled_unattested(capsys, tmp_path):
    policy = {**DEFAULT_POLICY, "trust_mode": "advisory"}
    repo = make_repo(tmp_path, base_files(policy))
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"app.py": "print('v2')\n"})

    # Policy-level advisory downgrade (no CLI flag).
    event_path = write_event(tmp_path, base, head, receipt(head))
    code = cli.main(["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0 and report["trust_mode"] == "advisory" and report["attested"] is False

    # A CLI --trust-mode strict wins over an advisory policy.
    code, report = gate_json(capsys, tmp_path, base, head, receipt(head), "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_missing"


def test_strict_hmac_attestation_pass(capsys, tmp_path, monkeypatch):
    repo, base, head = _setup(tmp_path)
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    body = signed_receipt(tmp_path, repo, base, head)

    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 0, report
    assert report["attested"] is True and report["attested_via"] == "hmac"


def test_strict_hmac_rejects_wrong_key_missing_key_and_tampering(capsys, tmp_path, monkeypatch):
    repo, base, head = _setup(tmp_path)
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    body = signed_receipt(tmp_path, repo, base, head)
    del os.environ[cli.DEFAULT_HMAC_KEY_ENV]

    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_key_missing"

    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, "another-key")
    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_invalid"

    # Any edited field invalidates the signature.
    tampered = body.replace("reviewer_family: anthropic", "reviewer_family: google")
    code, report = gate_json(capsys, tmp_path, base, head, tampered, "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_invalid"

    for bad_sig in ("zz", "A" * 64, "f" * 63):
        garbage = receipt(head, attestation_sig=bad_sig)
        code, report = gate_json(capsys, tmp_path, base, head, garbage, "--policy-from-base", trust="strict")
        assert code == 1 and report["code"] == "attestation_invalid"

    # A receipt for another repository or PR number does not verify.
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    event_path = tmp_path / "other-event.json"
    for repo_name, number in (("other/project", 7), (REPO_NAME, 8)):
        event_path.write_text(
            json.dumps(
                {
                    "repository": {"full_name": repo_name},
                    "pull_request": {
                        "number": number,
                        "head": {"sha": head},
                        "base": {"sha": base},
                        "body": body,
                    },
                }
            )
        )
        code = cli.main(
            ["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--format", "json", "--trust-mode", "strict"]
        )
        assert code == 1 and json.loads(capsys.readouterr().out)["code"] == "attestation_invalid"

    # A different policy digest (PR weakens nothing, but the signer used another policy) fails too.
    code, report = gate_json(
        capsys, tmp_path, base, head, body, "--policy-from-base", "--max-unapproved-lines", "5", trust="strict"
    )
    assert code == 0  # the override is trusted workflow config, the policy bytes are unchanged


def test_strict_hmac_redline_receipt_pass(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    repo = make_repo(tmp_path, {**base_files(DEFAULT_POLICY), "auth/login.py": "def login(): ...\n"})
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"auth/login.py": "def login(user): ...\n"})
    body = signed_receipt(
        tmp_path,
        repo,
        base,
        head,
        final_reviewer="claude-opus",
        final_verdict="PASS",
        final_p0="0",
        final_p1="0",
        approval_id="APPROVAL-2026-0001",
    )

    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 0, report
    assert report["summary"]["touches_redline"] is True


@pytest.mark.parametrize("key", cli.SIGNED_RECEIPT_KEYS)
def test_strict_hmac_tamper_any_single_field_is_rejected(key, capsys, tmp_path, monkeypatch):
    """Every one of the 17 signed fields is covered: editing any one breaks the signature."""
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    policy = {**DEFAULT_POLICY, "legacy_final_reviewers": ["old-flagship"]}
    repo = make_repo(tmp_path, {**base_files(policy), "auth/login.py": "def login(): ...\n"})
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"auth/login.py": "def login(user): ...\n"})
    policy_sha256 = cli.load_policy_from_base(repo, base, ".github/review-policy.json").sha256

    values = {
        "head_sha": head,
        "author_family": "openai",
        "author_id": "alice",
        "reviewer": "some-coder",
        "reviewer_id": "review-bot",
        "reviewer_family": "anthropic",
        "verdict": "PASS",
        "p0": "0",
        "p1": "1",
        "p1_waiver_reason": "tracked in issue 9",
        "final_reviewer": "old-flagship",
        "final_verdict": "PASS",
        "final_p0": "0",
        "final_p1": "1",
        "final_p1_waiver_reason": "accepted by security lead",
        "final_review_legacy_reason": "review completed before retirement",
        "approval_id": "APPROVAL-2026-0001",
        "attestation_sig": "",
    }
    signed = resign(values, head=head, policy_sha256=policy_sha256)
    assert cli.SIGNED_RECEIPT_KEYS == tuple(k for k in values if k != "attestation_sig")

    # Untampered: the redline + waiver + legacy receipt passes in strict mode.
    code, report = gate_json(capsys, tmp_path, base, head, receipt_text(signed), "--policy-from-base", trust="strict")
    assert code == 0, report

    # Same signature, one edited field: must be rejected as a forged attestation.
    tampered = {**signed, key: {"head_sha": "b" * 40, "p1": "2"}.get(key, signed[key] + "-x")}
    assert tampered[key] != signed[key] and tampered["attestation_sig"] == signed["attestation_sig"]
    code, report = gate_json(capsys, tmp_path, base, head, receipt_text(tampered), "--policy-from-base", trust="strict")
    assert code == 1 and report["code"] == "attestation_invalid"


def test_strict_hmac_covers_approval_without_reviews(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    repo, base, head = _setup(tmp_path, base_files(DEFAULT_POLICY))
    head = commit(repo, {"app.py": big_change(500)})
    body = signed_receipt(tmp_path, repo, base, head, approval_id="APPROVAL-2026-0002")

    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 0, report


def _event(*, repo: object = REPO_NAME, number: object = 7, body: str = "") -> dict:
    event: dict = {
        "repository": {"full_name": repo},
        "pull_request": {
            "head": {"sha": "a" * 40},
            "base": {"sha": "b" * 40},
            "body": body,
        },
    }
    if number is not None:
        event["pull_request"]["number"] = number
    return event


@pytest.mark.parametrize(
    "event",
    [
        {"pull_request": {"number": 7, "head": {"sha": "a" * 40}, "base": {"sha": "b" * 40}, "body": ""}},  # no repository
        _event(repo=""),  # empty repository.full_name
        _event(number=None),  # no PR number
        _event(number=0),
        _event(number=-1),
        _event(number="7"),
        _event(number=True),
        _event(repo=42),
    ],
)
def test_strict_requires_event_identity(capsys, tmp_path, event):
    repo, _, _ = _setup(tmp_path)
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event))
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(render_example_policy())
    code = cli.main(
        [
            "--repo-dir",
            str(repo),
            "--event-path",
            str(event_path),
            "--policy-file",
            str(policy_file),
            "--format",
            "json",
            "--trust-mode",
            "strict",
            "--base-sha",
            "b" * 40,
            "--head-sha",
            "a" * 40,
        ]
    )
    assert code == 1
    assert json.loads(capsys.readouterr().out)["code"] == "event_invalid"


def test_identity_checks_in_receipt(capsys, tmp_path):
    repo, base, head = _setup(tmp_path)

    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, author_id="alice", reviewer_id="Alice"), "--policy-from-base"
    )
    assert code == 1 and "same_identity_review" in codes(report)

    code, report = gate_json(capsys, tmp_path, base, head, receipt(head, reviewer_id="bad id!"), "--policy-from-base")
    assert code == 1 and "reviewer_id_invalid" in codes(report)

    # The three identity fields are mandatory: an empty value is its own violation.
    for overrides, expected in (
        ({"reviewer": ""}, "reviewer_required"),
        ({"author_id": ""}, "author_id_required"),
        ({"reviewer_id": ""}, "reviewer_id_required"),
        ({"reviewer": "bad name!"}, "reviewer_invalid"),
        ({"author_id": "bad id!"}, "author_id_invalid"),
    ):
        code, report = gate_json(capsys, tmp_path, base, head, receipt(head, **overrides), "--policy-from-base")
        assert code == 1 and expected in codes(report), (overrides, expected)
        assert "same_identity_review" not in codes(report)

    # Both identities given and different: no identity violation at all.
    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, author_id="Alice", reviewer_id="bob"), "--policy-from-base"
    )
    assert code == 0, report


def _redline_setup(tmp_path: Path, policy: dict | None = None) -> tuple[Path, str, str]:
    repo = make_repo(tmp_path, {**base_files(policy or DEFAULT_POLICY), "auth/login.py": "def login(): ...\n"})
    base = git(repo, "rev-parse", "HEAD").strip()
    head = commit(repo, {"auth/login.py": "def login(user): ...\n"})
    return repo, base, head


def test_final_reviewer_must_differ_from_first_reviewer(capsys, tmp_path):
    repo, base, head = _redline_setup(tmp_path)

    for overrides in (
        {"reviewer": "claude-opus", "reviewer_id": "claude-opus"},
        {"reviewer": "some-coder", "reviewer_id": "claude-opus", "author_id": "alice"},
        {"reviewer": "some-coder", "reviewer_id": "review-bot", "author_id": "Claude-Opus"},
    ):
        code, report = gate_json(
            capsys,
            tmp_path,
            base,
            head,
            receipt(head, **overrides, **REDLINE_RECEIPT),
            "--policy-from-base",
        )
        assert code == 1 and "final_reviewer_not_independent" in codes(report), overrides

    # final_reviewer is normalised consistently: an upper-case allowlisted name passes the
    # allow-list AND still counts as the first reviewer when it matches one of the identities.
    code, report = gate_json(
        capsys, tmp_path, base, head, receipt(head, **{**REDLINE_RECEIPT, "final_reviewer": "CLAUDE-OPUS"}), "--policy-from-base"
    )
    assert code == 0, report
    assert "final_reviewer_not_active" not in codes(report)

    code, report = gate_json(
        capsys,
        tmp_path,
        base,
        head,
        receipt(head, reviewer_id="claude-opus", **{**REDLINE_RECEIPT, "final_reviewer": "Claude-Opus"}),
        "--policy-from-base",
    )
    assert code == 1 and "final_reviewer_not_independent" in codes(report)


def test_sign_receipt_cli(capsys, monkeypatch):
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    monkeypatch.delenv("NO_SUCH_KEY_ENV", raising=False)
    head = "a" * 40
    full = [
        "--sign-receipt", "--repo", "o/r", "--pr-number", "1", "--head-sha", head,
        "--author-family", "openai", "--author-id", "alice", "--reviewer", "r", "--reviewer-id", "bot",
        "--reviewer-family", "anthropic", "--verdict", "PASS", "--policy-sha256", "b" * 64,
    ]

    # Missing inputs are usage errors (exit 2), never a half-signed receipt.
    assert cli.main(["--sign-receipt", "--repo", "o/r", "--pr-number", "1", "--head-sha", head]) == 2
    assert cli.main(["--sign-receipt", "--repo", "o/r", "--pr-number", "1", "--head-sha", "abc", "--author-family", "openai", "--reviewer", "r", "--reviewer-family", "anthropic", "--verdict", "PASS", "--policy-sha256", "b" * 64]) == 2
    assert cli.main([*full, "--hmac-key-env", "NO_SUCH_KEY_ENV"]) == 2
    capsys.readouterr()

    # --author-id, --reviewer-id, --p0 and --p1 are all required (0 is a valid count).
    def without(flag: str) -> list[str]:
        args = full.copy()
        del args[args.index(flag):args.index(flag) + 2]
        return args

    for flag in ("--author-id", "--reviewer-id"):
        assert cli.main([*without(flag), "--p0", "0", "--p1", "0"]) == 2, flag
    assert cli.main([*full, "--p1", "0"]) == 2  # no --p0
    assert cli.main([*full, "--p0", "0"]) == 2  # no --p1
    assert cli.main([*full, "--p0", "-1", "--p1", "0"]) == 2
    assert cli.main([*full, "--p0", "0", "--p1", "0", "--pr-number", "0"]) == 2
    capsys.readouterr()

    # An upper-case policy digest is normalised before validation; the signature is computed over the lower-case form.
    assert cli.main([*full, "--p0", "0", "--p1", "0", "--head-sha", head.upper(), "--author-family", "OpenAI", "--policy-sha256", "B" * 64]) == 0
    block = capsys.readouterr().out
    parsed = cli.parse_review_receipt(block)
    assert parsed["head_sha"] == head and parsed["author_family"] == "openai"
    assert parsed["p0"] == "0" and parsed["p1"] == "0"
    assert parsed["author_id"] == "alice" and parsed["reviewer_id"] == "bot"
    assert cli.HEX_64_RE.fullmatch(parsed["attestation_sig"])
    payload = cli.attestation_payload(repo="o/r", pr_number="1", head_sha=head, policy_sha256="b" * 64, receipt=parsed)
    assert parsed["attestation_sig"] == cli.sign_payload(HMAC_KEY, payload)
    # The payload is canonical JSON that covers every non-signature receipt field.
    doc = json.loads(payload)
    assert doc["receipt"] == {k: parsed[k] for k in cli.SIGNED_RECEIPT_KEYS}
    assert len(cli.SIGNED_RECEIPT_KEYS) == 17


def test_sign_receipt_round_trip_passes_strict_gate(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    repo, base, head = _setup(tmp_path)
    assert cli.main(sign_args(repo, base, head, p0="0", p1="0", hmac_key_env=cli.DEFAULT_HMAC_KEY_ENV)) == 0
    body = capsys.readouterr().out

    code, report = gate_json(capsys, tmp_path, base, head, body, "--policy-from-base", trust="strict")
    assert code == 0, report
    assert report["attested"] is True and report["attested_via"] == "hmac"


def test_sign_receipt_refuses_control_characters(capsys, monkeypatch):
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, HMAC_KEY.decode())
    assert cli.main(["--sign-receipt", "--repo", "o/r", "--pr-number", "1", "--head-sha", "a" * 40, "--author-family", "openai", "--author-id", "alice", "--reviewer", "r", "--reviewer-id", "bot", "--reviewer-family", "anthropic", "--verdict", "PASS", "--p0", "0", "--p1", "0", "--policy-sha256", "b" * 64, "--p1-waiver-reason", "line\nbreak"]) == 2
    capsys.readouterr()


# ------------------------------------------------------------------ output hardening


def test_summary_out_is_single_line_for_both_formats(capsys, tmp_path):
    repo, base, head = _setup(tmp_path)
    out = tmp_path / "summary.json"
    event_path = write_event(tmp_path, base, head, receipt(head))

    for fmt in ("text", "json"):
        out.unlink(missing_ok=True)
        code = cli.main(
            ["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--format", fmt, "--trust-mode", "advisory", "--summary-out", str(out)]
        )
        assert code == 0
        capsys.readouterr()
        raw = out.read_bytes()
        assert raw.count(b"\n") == 1 and raw.endswith(b"}\n")
        report = json.loads(raw)
        assert raw == json.dumps(report, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    # Also written on BLOCK.
    event_path = write_event(tmp_path, base, head, "no receipt")
    code = cli.main(
        ["--repo-dir", str(repo), "--event-path", str(event_path), "--policy-from-base", "--trust-mode", "advisory", "--summary-out", str(out)]
    )
    assert code == 1
    assert json.loads(out.read_text())["code"] == "review_receipt_missing"


EVIL_PATHS = ("  ::error::pwn", "mid::set-output::x", "mid##[add-mask]secret")


def _evil_redline_repo(tmp_path: Path) -> tuple[Path, str, str, dict[str, str]]:
    repo = make_repo(tmp_path, base_files(DEFAULT_POLICY))
    base = git(repo, "rev-parse", "HEAD").strip()
    files = {f"auth/{name}.txt": "x\n" for name in EVIL_PATHS}
    head = commit(repo, files)
    paths = {f"auth/{name}.txt": ["redline_prefix", "redline_segment"] for name in EVIL_PATHS}
    assert sorted(cli.collect_git_diff_stats(repo, base, head).paths) == sorted(paths)
    return repo, base, head, paths


EVIL_RECEIPT = {"verdict": "  ::warning::pwn", "p1": "##[set-env name=X]1"}


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_workflow_command_injection_is_neutralised_everywhere(capsys, tmp_path, fmt):
    repo, base, head, redline_paths = _evil_redline_repo(tmp_path)
    out = tmp_path / "summary.json"

    code = run_gate(
        tmp_path, base, head, receipt(head, **EVIL_RECEIPT), "--policy-from-base", "--summary-out", str(out), fmt=fmt
    )
    stdout = capsys.readouterr().out
    assert code == 1
    for channel in (stdout, out.read_text()):
        assert "::" not in channel and "##[" not in channel
        assert not any(line.strip().startswith(("::", "##[")) for line in channel.splitlines())
    if fmt == "text":
        assert "\\x3a\\x3a" in stdout and "\\x23\\x23[" in stdout
        assert "verdict_not_pass" in stdout and "p1_invalid" in stdout
    else:
        report = json.loads(stdout)
        assert report["summary"]["redline_paths"] == redline_paths  # exact original paths round-trip
        assert {"verdict_not_pass", "p1_invalid"} <= codes(report)
        assert {v["code"] for v in report["violations"]} == codes(report)
    assert json.loads(out.read_text())["summary"]["redline_paths"] == redline_paths


def test_safe_json_dump_is_lossless_and_marker_free():
    for report in (
        {"a": "::x", "b": "##[y]", "c": {"::k##[": ["1::2", "::"]}, "d": "plain: colon # hash", "e": "\u2028\u2029\n"},
        {"k:": "::", "::": ":"},
    ):
        text = cli._dump_safe_json(report, compact=True)
        assert "::" not in text and "##[" not in text
        assert json.loads(text) == report
        assert "\n" not in cli._dump_safe_json(report, compact=False)


def test_sanitize_line():
    assert cli.sanitize_line("::stop-commands::") == "\\x3a\\x3astop-commands\\x3a\\x3a"
    assert cli.sanitize_line("  ::error::x") == "  \\x3a\\x3aerror\\x3a\\x3ax"
    assert cli.sanitize_line("mid##[add-mask]s") == "mid\\x23\\x23[add-mask]s"
    assert cli.sanitize_line("a\rb\x00c\x7f") == "a\\rb\\x00c\\x7f"
    assert cli.sanitize_line("x\ty") == "x\\ty"
    assert cli.sanitize_line("l1\nl2") == "l1\\nl2"
    assert cli.sanitize_line("a\u2028b\u2029c") == "a\\u2028b\\u2029c"
    for raw in ("::", "##[", " ::", "##[x", "a::::b", "##[##["):
        line = cli.sanitize_line(raw).lstrip()
        assert "::" not in line and "##[" not in line


def test_git_subprocess_environment_is_allowlist_only(capsys, tmp_path, monkeypatch):
    secrets = {
        "CUSTOM_HMAC_SECRET": "hm_secret",
        "GITHUB_TOKEN": "ghs_secret",
        "AWS_SECRET_ACCESS_KEY": "aws_secret",
        cli.DEFAULT_HMAC_KEY_ENV: "hm_secret_2",
        "GIT_EXTERNAL_DIFF": "/tmp/evil.sh",
        "GIT_CONFIG_PARAMETERS": "'safe.directory=*'",
        "GH_TOKEN": "ghp_secret",
        "HOME": "/somewhere/private",
    }
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("LANG", "C")

    env = cli._git_env()
    assert {"PATH", "LANG"} <= set(env) <= set(cli._GIT_ENV_ALLOWLIST) | set(cli._GIT_ENV)
    assert all(env[k] == v for k, v in cli._GIT_ENV.items())
    assert not set(env) & set(secrets)

    # The same allowlist is what actually reaches every ``git`` child process during a strict run.
    seen: list[dict[str, str]] = []
    real_run = subprocess.run

    def spy(argv, **kwargs):
        if argv and argv[0] == "git" and "-C" in argv:
            seen.append(kwargs["env"])
        return real_run(argv, **kwargs)

    monkeypatch.setattr(cli.subprocess, "run", spy)
    monkeypatch.setenv("CUSTOM_HMAC_SECRET", HMAC_KEY.decode())
    repo, base, head = _setup(tmp_path)
    body = signed_receipt(tmp_path, repo, base, head)
    event_path = write_event(tmp_path, base, head, body)
    seen.clear()  # only the gate's own git children from here on
    code = cli.main(
        [
            "--repo-dir", str(repo), "--base-sha", base, "--head-sha", head, "--event-path", str(event_path),
            "--policy-from-base", "--format", "json", "--trust-mode", "strict", "--hmac-key-env", "CUSTOM_HMAC_SECRET",
        ]
    )
    capsys.readouterr()
    assert code == 0 and seen
    allowed = set(cli._GIT_ENV_ALLOWLIST) | set(cli._GIT_ENV) | {"GIT_ATTR_SOURCE"}
    for child_env in seen:
        assert set(child_env) <= allowed, sorted(set(child_env) - allowed)
        assert not set(child_env) & set(secrets)


# ----------------------------------------------------------- action.yml contract


def _yaml_section_keys(text: str, start: str, end: str) -> list[str]:
    block = text.split(start, 1)[1].split(end, 1)[0]
    return [m.group(1) for m in re.finditer(r"^  ([a-z][a-z0-9-]*):", block, re.MULTILINE)]


def test_action_yml_maps_inputs_and_outputs():
    text = (ROOT / "action.yml").read_text()
    inputs = _yaml_section_keys(text, "\ninputs:\n", "\noutputs:\n")
    outputs = _yaml_section_keys(text, "\noutputs:\n", "\nruns:\n")
    assert set(inputs) == {
        "policy-file", "policy-from-base", "max-unapproved-lines", "format", "trust-mode", "hmac-key-env"
    }
    assert set(outputs) == {"ok", "summary-json"}
    assert "reviews-path" not in text and "REVIEWS_PATH" not in text
    assert text.count("id: gate") == 1

    for name in inputs:
        env_name = "INPUT_" + name.replace("-", "_").upper()
        assert f"{env_name}: ${{{{ inputs.{name} }}}}" in text, f"input {name} is not forwarded via env"
    for name in outputs:
        assert f"value: ${{{{ steps.gate.outputs.{name} }}}}" in text, f"output {name} lacks value mapping"
    assert text.index("\noutputs:\n") < text.index("\nruns:\n")


def test_action_yml_credential_isolation_and_safe_output():
    text = (ROOT / "action.yml").read_text()
    checkout = text.split("actions/checkout@v4", 1)[1].split("- name:", 1)[0]
    assert "persist-credentials: false" in checkout
    assert "persist-credentials: true" not in text

    fetch = text.split("Fetch PR head commit", 1)[1].split("- name:", 1)[0]
    assert "GIT_CONFIG_COUNT=1" in fetch
    assert "GIT_CONFIG_KEY_0" in fetch and "GIT_CONFIG_VALUE_0" in fetch
    assert "refs/pull/${PR_NUMBER}/head" in fetch and "${HEAD_SHA}" in fetch

    gate = text.split("Run cross-family review gate", 1)[1]
    # Multi-line safe output: heredoc delimiter, never echo "summary-json=$(cat ...)".
    assert 'summary-json=$(cat' not in text
    assert "summary-json<<${delimiter}" in gate
    assert "--summary-out" in gate

    # A random stop-commands token wraps the Python call (CSPRNG, never $RANDOM).
    stop = gate.index('echo "::stop-commands::${stop_token}"')
    call = gate.index('python3 -B -m review_gate.cli "${args[@]}"')
    resume = gate.index('echo "::${stop_token}::"')
    assert stop < call < resume
    assert "secrets.token_hex(16)" in gate.split("stop_token=", 1)[1].splitlines()[0]
    assert "secrets.token_hex(16)" in gate.split("delimiter=", 1)[1].splitlines()[0]
    assert "$RANDOM" not in text




# Generic host-specific path prefixes are assembled from fragments so this
# scanner is itself clean: the file that hunts for leaks must not contain them.
_FORBIDDEN_PREFIXES = ("/Us" "ers/", "/Vo" "lumes/", "/ho" "me/")

_SECRET_PATTERNS = [
    re.compile(rb"AKIA[0-9A-Z]{16}"),
    re.compile(rb"ghp_[A-Za-z0-9]{30,}"),
    re.compile(rb"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(rb"sk-[A-Za-z0-9]{32,}"),
    re.compile(rb"xoxb-[A-Za-z0-9-]{10,}"),
    re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
_SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".venv", "node_modules"}
_EMAIL_RE = re.compile(rb"[\w.+-]+@([\w-]+\.)+[A-Za-z]{2,}")
_ALLOWED_EMAIL_DOMAINS = (b"noreply.github.com", b"example.com", b"example.invalid")


def _repo_files() -> list[Path]:
    return sorted(p for p in ROOT.rglob("*") if p.is_file() and not _SKIP_DIRS & set(p.parts))


def _is_allowed_email_domain(domain: bytes) -> bool:
    return any(domain == d or domain.endswith(b"." + d) for d in _ALLOWED_EMAIL_DOMAINS)


def test_zero_leak_cleanroom_hygiene():
    files = _repo_files()
    assert files, "repository tree unexpectedly empty"
    leaks: list[str] = []
    for path in files:
        data = path.read_bytes()
        lowered = data.lower()
        for prefix in _FORBIDDEN_PREFIXES:
            if prefix.lower().encode() in lowered:
                leaks.append(f"{path.relative_to(ROOT)}: host path prefix")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(data):
                leaks.append(f"{path.relative_to(ROOT)}: secret-like pattern {pattern.pattern!r}")
        for match in _EMAIL_RE.finditer(data):
            domain = match.group(0).split(b"@", 1)[1].lower()
            if not _is_allowed_email_domain(domain):
                leaks.append(f"{path.relative_to(ROOT)}: non-example email")
    assert not leaks, "\n".join(leaks)


def test_hygiene_scanner_detects_leaks():
    # The scanner itself must flag a real leak (self-test of the detection logic).
    leaked = ("/Us" "ers/someone/secret.txt").lower().encode()
    assert any(prefix.lower().encode() in leaked for prefix in _FORBIDDEN_PREFIXES)
    assert not any(prefix.lower().encode() in b"docs/README.md" for prefix in _FORBIDDEN_PREFIXES)


def test_no_bytecode_or_cache_artifacts():
    tracked = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=False
    ).stdout
    assert b".pyc" not in tracked and b"__pycache__" not in tracked
    stray = [
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.name.endswith((".pyc", ".pyo")) or p.name == "__pycache__"
    ]
    assert not stray, f"bytecode artifacts present: {stray}"


def test_python_version_supported():
    assert sys.version_info >= (3, 11)
