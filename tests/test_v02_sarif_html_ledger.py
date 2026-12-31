"""Offline artifact contracts, including failure paths and concurrent writers."""

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import test_review_gate as fixtures
from review_gate import __version__, cli, ledger, sarif
from review_gate.html_report import render_html

ROOT = Path(__file__).resolve().parents[1]
KEY_ENV = "TEST_LEDGER_KEY"
KEY_ARGS = ["--ledger-hmac-key-env", KEY_ENV]


def audit(**changes):
    return {
        "ok": False,
        "trust_mode": "strict",
        "attested": False,
        "repo": "example/project",
        "pr_number": 7,
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "policy_sha256": "c" * 64,
        "author_family": "openai",
        "reviewer_family": "anthropic",
        "final_reviewer": "human",
        "approval_id": "review-123",
        "threshold": 400,
        "changed_lines": 3,
        "files": (cli.FileChange("auth/example.py", 2, 1),),
        "redline_paths": {"auth/example.py": ["redline_prefix"]},
        "findings": [{"code": "attestation_missing", "message": "Missing signature"}],
        **changes,
    }


def scan(**changes):
    return json.loads(sarif.render_sarif(audit(**changes)))["runs"][0]


def test_pass_has_no_results():
    data = json.loads(sarif.render_sarif(audit(ok=True, findings=[])))
    assert data["version"] == "2.1.0" and data["$schema"].endswith("sarif-2.1.0.json")
    run = data["runs"][0]
    assert run["results"] == []
    driver = run["tool"]["driver"]
    assert driver["rules"] == [] and driver["name"] == cli.TOOL_NAME
    assert driver["version"] == __version__ == "0.2.0"
    assert driver["informationUri"].startswith("https://github.com/")


@pytest.mark.parametrize("mode,level", [("strict", "error"), ("advisory", "note")])
def test_all_rules_are_stable_and_declared_once(mode, level):
    findings = [{"code": code, "message": "check {1}"} for code in sarif.RULES]
    run = scan(findings=findings + findings, trust_mode=mode)
    rules = run["tool"]["driver"]["rules"]
    ids = {r["id"] for r in rules}
    assert len(ids) == len(rules) == len(findings)
    assert all(re.fullmatch("CFRG0[0-9]{2}", rid) and rid != "CFRG000" for rid in ids)
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] == level
    assert len(run["results"]) == 2 * len(findings)
    for result in run["results"]:
        assert result["ruleId"] in ids and result["level"] == level
        assert result["message"]["text"] == "check {{1}}"
    assert scan()["results"][0]["ruleId"] == "CFRG010"


@pytest.mark.parametrize(
    "path",
    [
        "/abs/file",
        "..",
        ".",
        "a/../../b",
        "./../b",
        r"a\..\b",
        "C:/a",
        "//host/x",
        "file:thing",
        "https://example.invalid",
        "\0",
        "",
    ],
)
def test_no_unsafe_locations(path):
    assert "locations" not in scan(redline_paths={path: []})["results"][0]


@pytest.mark.parametrize(
    "path,uri",
    [
        ("./auth//a b#", "auth/a%20b%23"),
        (r"auth\check.py", "auth/check.py"),
        ("a?%2e%2e", "a%3F%252e%252e"),
        ("审", "%E5%AE%A1"),
        ("a\udcff", "a%FF"),
    ],
)
def test_relative_uri_encoding(path, uri):
    loc = scan(redline_paths={path: []})["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == uri


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        '"><img src=x onerror=alert(1)>',
        "</style>",
        "'&<>\"",
    ],
)
@pytest.mark.parametrize(
    "field",
    [
        "title",
        "repo",
        "reviewer",
        "author_family",
        "reviewer_family",
        "final_reviewer",
        "p1_waiver_reason",
        "final_p1_waiver_reason",
        "approval_id",
        "path",
        "failure",
    ],
)
def test_report_only_inserts_escaped_text(payload, field):
    data = audit()
    if field == "path":
        data["files"] = [cli.FileChange(payload, 1, 2)]
    elif field == "failure":
        data["findings"][0]["message"] = payload
    else:
        data[field] = payload
    page = render_html(data)
    assert html.escape(payload, quote=True) in page
    assert payload not in page.replace("</style></head>", "")
    assert (
        "<script" not in page
        and "<link" not in page
        and "http" not in page.replace("http-equiv", "")
    )


def test_report_counts_rename_once():
    page = render_html(
        audit(files=[cli.FileChange("auth/example.py", 2, 1, True), cli.FileChange("app.py", 2, 1)])
    )
    for phrase in [
        "+2 / −1",
        "Dual",
        "rename source",
        "app.py",
        "BLOCK",
        "Unverified",
        "Redline hits",
        "Remediation checklist",
        "Missing signature",
        "review-123",
    ]:
        assert phrase in page
    assert page.count("<svg") == 2


@pytest.fixture
def gate(tmp_path):
    repo = fixtures.make_repo(tmp_path, fixtures.base_files(fixtures.DEFAULT_POLICY))
    base = fixtures.git(repo, "rev-parse", "HEAD").strip()
    head = fixtures.commit(repo, {"auth/new.py": "change\n", "docs/readme": "documentation\n"})
    event = fixtures.write_event(tmp_path, base, head, fixtures.receipt(head))
    return repo, base, head, event


def gate_args(gate, tmp_path):
    repo, _, _, event = gate
    return [
        "--repo-dir",
        str(repo),
        "--event-path",
        str(event),
        "--policy-from-base",
        "--sarif-out",
        str(tmp_path / "out.sarif"),
        "--html-report",
        str(tmp_path / "out.html"),
        "--append-ledger",
        str(tmp_path / "log"),
        "--format",
        "json",
    ]


@pytest.mark.parametrize(
    "case", ["pass", "missing", "unsigned", "same_family", "malformed", "bad_event"]
)
def test_gate_artifacts(gate, tmp_path, monkeypatch, capsys, case):
    repo, base, head, event = gate
    args = gate_args(gate, tmp_path)
    data = json.loads(event.read_text())
    if case == "pass":
        monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, fixtures.HMAC_KEY.decode())
        body = fixtures.signed_receipt(tmp_path, repo, base, head, **fixtures.REDLINE_RECEIPT)
    elif case == "same_family":
        args += ["--trust-mode", "advisory"]
        body = fixtures.receipt(head, reviewer_family="openai")
    elif case == "malformed":
        body = "<!-- REVIEW-RECEIPT\n<script>alert(1)</script>\n-->"
    elif case == "missing":
        body = ""
    else:
        body = data["pull_request"]["body"]
    data["pull_request"].update(body=body, title="Review <change>")
    event.write_text("{" if case == "bad_event" else json.dumps(data))
    passed = case == "pass"
    assert cli.main(args) == (0 if passed else 1)
    report = json.loads(capsys.readouterr().out)
    run = json.loads((tmp_path / "out.sarif").read_text())["runs"][0]
    page = (tmp_path / "out.html").read_text()
    entry = json.loads((tmp_path / "log").read_text())
    assert entry["ok"] is report["ok"] is passed
    assert entry["reasons"] == [r["properties"]["code"] for r in run["results"]]
    assert ("PASS" if passed else "BLOCK") in page
    assert "<script>" not in page
    if case != "bad_event":
        assert entry["changed_lines"] == 2 and entry["redline_hits"] == 1
        assert entry["head_sha"] == head and entry["base_sha"] == base
        assert (
            entry["policy_sha256"]
            == hashlib.sha256((repo / ".github/review-policy.json").read_bytes()).hexdigest()
        )
        assert "Review &lt;change&gt;" in page and "docs/readme" in page
    if passed:
        assert "Verified" in page and not run["results"]
        assert entry["approval_id"] == fixtures.REDLINE_RECEIPT["approval_id"]
        assert cli.parse_review_receipt(body)["attestation_sig"] not in page
    else:
        assert entry["reasons"][0] == report["code"]
        assert all(result["ruleId"] != "CFRG099" for result in run["results"])
        if case != "bad_event":
            assert (
                run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == "auth/new.py"
            )


@pytest.mark.parametrize("name", ["out.sarif", "out.html", "log", "log.lock"])
def test_symlink_output_fails_even_on_pass(gate, tmp_path, monkeypatch, capsys, name):
    repo, base, head, event = gate
    monkeypatch.setenv(cli.DEFAULT_HMAC_KEY_ENV, fixtures.HMAC_KEY.decode())
    body = fixtures.signed_receipt(tmp_path, repo, base, head, **fixtures.REDLINE_RECEIPT)
    event.write_text(fixtures.write_event(tmp_path, base, head, body).read_text())
    target = tmp_path / "protected"
    target.write_text("original")
    (tmp_path / name).symlink_to(target)
    assert cli.main(gate_args(gate, tmp_path)) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] and "cannot write" in captured.err
    assert target.read_text() == "original" and (tmp_path / name).is_symlink()


def test_atomic_failure_does_not_destroy_original(tmp_path, monkeypatch):
    target = tmp_path / "report"
    target.write_text("old")

    def fail(source, destination):
        assert Path(source).read_text() == "new" and destination == target
        raise OSError

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        cli._atomic_write(target, "new")
    assert list(tmp_path.iterdir()) == [target] and target.read_text() == "old"


@pytest.fixture
def chain(tmp_path):
    path = tmp_path / "receipts.jsonl"
    for n in range(1, 4):
        ledger.append_ledger(path, audit(pr_number=n))
    return path


def test_independent_hash_check(chain):
    previous = "0" * 64
    for n, line in enumerate(chain.read_bytes().splitlines(), 1):
        row = json.loads(line)
        assert row["seq"] == row["pr_number"] == n
        assert row["prev_hash"] == previous and row["schema_version"] == 1
        assert row["recorded_at_utc"].endswith("Z")
        previous = row.pop("entry_hash")
        assert (
            previous
            == hashlib.sha256(
                json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
        )
    assert ledger.verify_ledger(chain) == (3, previous)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a, b, c: a + c,
        lambda a, b, c: b + a + c,
        lambda a, b, c: a + b,
        lambda a, b, c: a + b + c[:-1],
        lambda a, b, c: a + b + c[:-40],
        lambda a, b, c: a + b + b + c,
        lambda a, b, c: a + b.replace(b"false", b"true") + c,
        lambda a, b, c: a + b.replace(b'"seq":2', b'"seq":2,"seq":2') + c,
        lambda a, b, c: a + b.replace(b'"seq":2', b'"seq":4') + c,
        lambda a, b, c: a + b.replace(b"strict", b"stricT") + c,
        lambda a, b, c: a + b.replace(b'"prev_hash":"', b'"prev_hash":"0') + c,
        lambda a, b, c: a + b.replace(b'"entry_hash":"', b'"entry_hash":"0') + c,
        lambda a, b, c: a + b + b" " + c,
        lambda a, b, c: a + b + c + b"\n",
        lambda a, b, c: a + b + c + b"\xff",
        lambda a, b, c: b"",
        lambda a, b, c: b"[]\n",
    ],
)
def test_refuse_tampering_and_append(chain, mutate):
    changed = mutate(*chain.read_bytes().splitlines(keepends=True))
    chain.write_bytes(changed)
    assert cli.main(["--verify-ledger", str(chain)]) == 1
    with pytest.raises(ValueError):
        ledger.append_ledger(chain, audit())
    assert chain.read_bytes() == changed


@pytest.mark.parametrize("problem", ["missing", "empty", "symlink", "lock", "directory", "broken"])
def test_invalid_ledger_files(tmp_path, problem, capsys):
    path = tmp_path / "file"
    if problem == "empty":
        path.touch()
    elif problem == "directory":
        path.mkdir()
    elif problem in ("symlink", "broken"):
        if problem == "symlink":
            ledger.append_ledger(tmp_path / "target", audit())
        path.symlink_to(tmp_path / "target")
    elif problem == "lock":
        (tmp_path / "file.lock").symlink_to(tmp_path / "target")
    assert cli.main(["--verify-ledger", str(path)]) == 1
    assert "ledger verification failed" in capsys.readouterr().err


def test_concurrent_append(tmp_path):
    path = tmp_path / "file"
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda n: ledger.append_ledger(path, audit(pr_number=n)), range(1, 19)))
    assert ledger.verify_ledger(path)[0] == 18
    assert sorted(json.loads(line)["pr_number"] for line in path.read_bytes().splitlines()) == list(
        range(1, 19)
    )


def test_signed_gate_cli(gate, tmp_path, monkeypatch):
    key = secrets.token_hex()
    monkeypatch.setenv(KEY_ENV, key)
    assert cli.main(gate_args(gate, tmp_path) + KEY_ARGS) == 1
    path = tmp_path / "log"
    args = ["--verify-ledger", str(path), "--require-hmac", *KEY_ARGS]
    assert cli.main(args) == 0
    row = json.loads(path.read_text())
    sig = row.pop("entry_sig")
    row.pop("entry_hash")
    payload = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
    assert sig == hmac.digest(key.encode(), payload, "sha256").hex()
    assert cli.main(args[:2]) == 1
    assert cli.main(args[:3]) == 1
    monkeypatch.setenv(KEY_ENV, secrets.token_hex())
    assert cli.main(args) == 1
    monkeypatch.delenv(KEY_ENV)
    assert cli.main(args) == 1
    monkeypatch.setenv(KEY_ENV, key)
    path.write_text(path.read_text().replace(sig, "0" * 64))
    assert cli.main(args) == 1


def test_no_unsigned_downgrade(chain, monkeypatch):
    monkeypatch.setenv(KEY_ENV, secrets.token_hex())
    assert cli.main(["--verify-ledger", str(chain), "--require-hmac", *KEY_ARGS]) == 1
    assert cli.main(["--verify-ledger", str(chain), "--append-ledger", str(chain)]) == 2


def test_missing_key_still_writes_reports(gate, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(KEY_ENV, raising=False)
    assert cli.main(gate_args(gate, tmp_path) + KEY_ARGS) == 1
    assert "unset" in capsys.readouterr().err and not (tmp_path / "log").exists()
    assert (tmp_path / "out.html").is_file() and (tmp_path / "out.sarif").is_file()


def test_signed_round_trip(gate, tmp_path):
    repo, base, head, event = gate
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src"),
        cli.DEFAULT_HMAC_KEY_ENV: fixtures.HMAC_KEY.decode(),
        KEY_ENV: secrets.token_hex(),
    }

    def invoke(args, expected):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "review_gate.cli", *args, *KEY_ARGS],
            env=env,
            capture_output=True,
            text=True,
        )
        print((result.stdout + result.stderr).strip())
        print("exit", result.returncode)
        assert result.returncode == expected

    body = fixtures.signed_receipt(
        tmp_path,
        repo,
        base,
        head,
        author_id="author-bot",
        reviewer="reviewer-bot",
        **(fixtures.REDLINE_RECEIPT | {"final_reviewer": "human-security-lead"}),
    )
    data = json.loads(event.read_text())
    log = tmp_path / "receipts.jsonl"
    for name, receipt, code in [
        ("pass", body, 0),
        ("block", body.replace("anthropic", "openai"), 1),
    ]:
        data["pull_request"].update(title="Review access checks for new accounts", body=receipt)
        event.write_text(json.dumps(data))
        scan_file = tmp_path / f"{name}.sarif"
        page = tmp_path / f"{name}.html"
        invoke(
            [
                "--repo-dir",
                str(repo),
                "--event-path",
                str(event),
                "--policy-from-base",
                "--sarif-out",
                str(scan_file),
                "--html-report",
                str(page),
                "--append-ledger",
                str(log),
            ],
            code,
        )
        results = json.loads(scan_file.read_text())["runs"][0]["results"]
        assert len(results) == code and name.upper() in page.read_text()
        if code:
            assert results[0]["ruleId"] == "CFRG011"
        print(scan_file.name, page.name, "checked")
    assert [json.loads(line)["ok"] for line in log.read_bytes().splitlines()] == [True, False]
    invoke(["--verify-ledger", str(log), "--require-hmac"], 0)
    bad = tmp_path / "tampered.jsonl"
    bad.write_bytes(log.read_bytes().replace(b"openai", b"openax", 1))
    invoke(["--verify-ledger", str(bad), "--require-hmac"], 1)


def test_action_report_contract_and_block_outputs(gate, tmp_path):
    repo, base, head, event = gate
    source = (ROOT / "action.yml").read_text()
    for name in ("sarif-out", "html-report"):
        assert f'  "{name}":' in source and "inputs." + name in source
    for name in ("sarif-file", "html-report-file"):
        assert f'  "{name}":' in source and "steps.gate.outputs." + name in source
    script = textwrap.dedent(source.rsplit("run: |", 1)[1])
    env = dict(
        os.environ,
        PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
        PYTHONPATH=str(ROOT / "src"),
        GITHUB_WORKSPACE=str(repo),
        GITHUB_EVENT_PATH=str(event),
        GITHUB_OUTPUT=str(tmp_path / "outputs"),
        BASE_SHA=base,
        HEAD_SHA=head,
        SUMMARY_FILE=str(tmp_path / "summary"),
        INPUT_POLICY_FROM_BASE=".github/review-policy.json",
        INPUT_FORMAT="text",
        INPUT_TRUST_MODE="strict",
        INPUT_HMAC_KEY_ENV=cli.DEFAULT_HMAC_KEY_ENV,
        INPUT_SARIF_OUT="out scan.sarif",
        INPUT_HTML_REPORT="out page.html",
    )
    proc = subprocess.run(["bash", "-e", "-c", script], env=env, cwd=tmp_path, capture_output=True)
    assert proc.returncode == 1 and b"attestation_missing" in proc.stdout
    outputs = (tmp_path / "outputs").read_text().splitlines()
    assert "ok=false" in outputs and "sarif-file=out scan.sarif" in outputs
    assert "html-report-file=out page.html" in outputs
    assert "BLOCK" in (tmp_path / "out page.html").read_text()
    assert json.loads((tmp_path / "out scan.sarif").read_text())["runs"][0]["results"]
