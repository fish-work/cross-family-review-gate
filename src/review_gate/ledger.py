"""Canonical JSONL receipt ledger. The sibling lock also checkpoints the last hash."""

import hashlib
import hmac
import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64
TEXT_FIELDS = {
    "recorded_at_utc",
    "repo",
    "base_sha",
    "head_sha",
    "policy_sha256",
    "trust_mode",
    "author_family",
    "reviewer_family",
    "final_reviewer",
    "approval_id",
}
FIELDS = TEXT_FIELDS | {
    "schema_version",
    "seq",
    "prev_hash",
    "pr_number",
    "ok",
    "changed_lines",
    "redline_hits",
    "reasons",
}


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _unique(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _validate(row: dict, seq: int, prev: str) -> None:
    if set(row) != FIELDS or any(not isinstance(row[k], str) for k in TEXT_FIELDS):
        raise ValueError("invalid ledger fields")
    if type(row["schema_version"]) is not int or row["schema_version"] != 1:
        raise ValueError("invalid schema version")
    if type(row["seq"]) is not int or row["seq"] != seq or row["prev_hash"] != prev:
        raise ValueError("sequence or previous hash mismatch")
    if type(row["ok"]) is not bool or row["trust_mode"] not in ("strict", "advisory"):
        raise ValueError("invalid decision")
    reasons = row["reasons"]
    if not isinstance(reasons, list) or any(not isinstance(r, str) or not r for r in reasons):
        raise ValueError("invalid reasons")
    if bool(reasons) == row["ok"]:
        raise ValueError("reasons inconsistent with decision")
    for name in ("pr_number", "changed_lines", "redline_hits"):
        value = row[name]
        minimum = 1 if name == "pr_number" else 0
        if value is not None and (type(value) is not int or value < minimum):
            raise ValueError(f"invalid {name}")
    for name, length in (("head_sha", 40), ("base_sha", 40), ("policy_sha256", 64)):
        if row[name] and not re.fullmatch(rf"[0-9a-f]{{{length}}}", row[name]):
            raise ValueError(f"invalid {name}")
    stamp = row["recorded_at_utc"]
    if not stamp.endswith("Z") or datetime.fromisoformat(stamp).tzinfo != UTC:
        raise ValueError("invalid UTC timestamp")


def _seal(row: dict, key: bytes | None) -> dict:
    payload = _canonical(row)
    entry = dict(row, entry_hash=hashlib.sha256(payload).hexdigest())
    if key is not None:
        entry["entry_sig"] = hmac.digest(key, payload, "sha256").hex()
    return entry


def _check_line(line: bytes, seq: int, prev: str, key: bytes | None) -> str:
    row = json.loads(line.decode("ascii"), object_pairs_hook=_unique)
    if not isinstance(row, dict):
        raise ValueError("expected an object")
    row.pop("entry_hash", None)
    if "entry_sig" in row and key is None:
        raise ValueError("signed ledger requires --ledger-hmac-key-env")
    row.pop("entry_sig", None)
    _validate(row, seq, prev)
    expected = _seal(row, key)
    # Compare the entire wire record, including whitespace, signature and final LF.
    if not hmac.compare_digest(line, _canonical(expected) + b"\n"):
        raise ValueError("noncanonical entry, hash or HMAC mismatch")
    return expected["entry_hash"]


def _open_regular(path: Path, flags: int) -> int:
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        raise ValueError("ledger and lock must be regular files without hard links")
    return fd


@contextmanager
def _locked(path: Path, *, append: bool):
    try:
        import fcntl
    except ImportError as exc:
        raise ValueError("ledger requires POSIX file locking") from exc
    lock_path = path.with_name(path.name + ".lock")
    with os.fdopen(_open_regular(lock_path, os.O_RDWR | os.O_CREAT), "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if append else fcntl.LOCK_SH)
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT if append else os.O_RDONLY
        with os.fdopen(_open_regular(path, flags), "a+b" if append else "rb") as log:
            log.seek(0)
            yield log, lock


def _scan(log, lock, key: bytes | None) -> tuple[int, str]:
    count, tip = 0, GENESIS
    for count, line in enumerate(log, 1):
        try:
            tip = _check_line(line, count, tip, key)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"ledger line {count}: {exc}") from exc
    checkpoint = lock.read(128)
    if checkpoint and checkpoint != f"{count} {tip}\n".encode("ascii"):
        raise ValueError("ledger tip differs from lock checkpoint")
    return count, tip


def verify_ledger(path: Path, key: bytes | None = None) -> tuple[int, str]:
    with _locked(path, append=False) as (log, lock):
        count, tip = _scan(log, lock, key)
        if not count:
            raise ValueError("empty ledger")
        return count, tip


def append_ledger(path: Path, audit: dict, key: bytes | None = None) -> None:
    with _locked(path, append=True) as (log, lock):
        count, tip = _scan(log, lock, key)
        row = {name: audit.get(name, "") for name in TEXT_FIELDS}
        row.update(
            schema_version=1,
            seq=count + 1,
            prev_hash=tip,
            recorded_at_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            pr_number=audit.get("pr_number"),
            ok=audit["ok"],
            changed_lines=audit.get("changed_lines"),
            redline_hits=len(audit["redline_paths"]) if "redline_paths" in audit else None,
            reasons=[v["code"] for v in audit["findings"]],
        )
        _validate(row, count + 1, tip)
        entry = _seal(row, key)
        log.write(_canonical(entry) + b"\n")
        log.flush()
        os.fsync(log.fileno())
        lock.seek(0)
        lock.write(f"{count + 1} {entry['entry_hash']}\n".encode("ascii"))
        lock.flush()
        os.fsync(lock.fileno())
