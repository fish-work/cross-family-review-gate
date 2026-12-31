"""SARIF 2.1.0 for pull request review findings."""

import json
import re
from urllib.parse import quote_from_bytes

from review_gate import __version__

# These numbers are persistent identifiers across scans. Never renumber existing rules.
RULES = {
    "event_invalid": 1,
    "review_policy_missing": 2,
    "review_policy_invalid": 3,
    "git_diff_failed": 4,
    "empty_diff": 5,
    "review_receipt_missing": 6,
    "review_receipt_duplicate": 7,
    "review_receipt_malformed": 8,
    "review_receipt_duplicate_key": 9,
    "attestation_missing": 10,
    "attestation_invalid": 11,
    "attestation_key_missing": 12,
    "head_sha_invalid": 13,
    "head_sha_mismatch": 14,
    "reviewer_required": 15,
    "reviewer_invalid": 16,
    "author_id_required": 17,
    "author_id_invalid": 18,
    "reviewer_id_required": 19,
    "reviewer_id_invalid": 20,
    "same_identity_review": 21,
    "author_family_not_allowed": 22,
    "reviewer_family_not_allowed": 23,
    "same_family_review": 24,
    "author_family_forbidden": 25,
    "redline_family_forbidden": 26,
    "verdict_not_pass": 27,
    "p0_present": 28,
    "p1_invalid": 29,
    "p1_waiver_required": 30,
    "approval_id_invalid": 31,
    "final_reviewer_required": 32,
    "final_review_legacy_reason_required": 33,
    "final_reviewer_not_active": 34,
    "final_reviewer_not_independent": 35,
    "final_verdict_not_pass": 36,
    "final_p0_present": 37,
    "final_p1_invalid": 38,
    "final_p1_waiver_required": 39,
    "approval_id_required_redline": 40,
    "approval_id_required_over_limit": 41,
}


def _uri(path: str) -> str | None:
    path = path.replace("\\", "/")
    parts = [p for p in path.split("/") if p and p != "."]
    if not parts or path.startswith("/") or ".." in parts or ":" in parts[0] or "\0" in path:
        return None
    return quote_from_bytes("/".join(parts).encode("utf-8", "surrogateescape"))


def render_sarif(audit: dict) -> str:
    level = "note" if audit["trust_mode"] == "advisory" else "error"
    rules = {}
    results = []
    locations = []
    paths = audit.get("redline_paths") or [f.path for f in audit.get("files", ())]
    for path in paths:
        if uri := _uri(path):
            locations.append({"physicalLocation": {"artifactLocation": {"uri": uri}}})
            if len(locations) == 10 or not audit.get("redline_paths"):
                break
    for finding in audit["findings"]:
        code = finding["code"]
        rule_id = f"CFRG{RULES.get(code, 99):03}"
        rules[rule_id] = {
            "id": rule_id,
            "shortDescription": {"text": code.replace("_", " ").capitalize()},
            "defaultConfiguration": {"level": level},
        }
        # Escape SARIF message format placeholders in untrusted text.
        message = finding["message"].replace("{", "{{").replace("}", "}}")
        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": re.sub(r"[\ud800-\udfff]", "\ufffd", message)},
            "properties": {"code": code},
        }
        if locations:
            result["locations"] = locations
        results.append(result)
    driver = {
        "name": "cross-family-review-gate",
        "version": __version__,
        "informationUri": "https://github.com/fish-work/cross-family-review-gate",
        "rules": list(rules.values()),
    }
    return (
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": driver}, "results": results}],
            }
        )
        + "\n"
    )
