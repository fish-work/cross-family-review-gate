"""Script-free, printable audit report. All external data is inserted as escaped text."""

from html import escape

from review_gate import __version__

_STYLE = """
*{box-sizing:border-box}
body{margin:0;color:#142349;background:#edf2fa;font:16px/1.5 system-ui,sans-serif;
 overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
main{max-width:1100px;margin:auto;background:white;padding:clamp(18px,5vw,68px)}
header,section,footer{display:flex;align-items:center;justify-content:space-between;gap:1rem}
header{color:#273ab9;border-bottom:3px solid;padding-bottom:12px;flex-wrap:wrap}
section{margin:28px 0}
h1,h2{font-family:Georgia,serif;line-height:1.12;font-weight:normal}
h1{font-size:clamp(30px,4vw,52px);letter-spacing:-.025em;margin:6px 0}
h2{font-size:28px;margin:36px 0 14px;break-after:avoid}
.badge{width:145px;flex:none;border-radius:6px;border:2px solid}
.badge text{font:bold 23px system-ui}
.pass{color:#00674f}.block{color:#ae2938}
.metrics,.roles{display:grid;grid-template-columns:repeat(6,1fr);gap:12px}
.metrics{border-block:1px solid #b7c4dc;padding:18px 0}
dt,small,footer,th{color:#485979;font-size:14px;font-weight:500}
dd{margin:0;font-weight:650;font-size:18px}
figure{background:#edf2fa;border-radius:10px;padding:20px 0;margin:0;break-inside:avoid}
figure svg{width:100%;display:block;color:#273ab9}
.roles{grid-template-columns:repeat(3,1fr);text-align:center;margin:4px 0 0;padding:0 8px;gap:0}
.roles div{padding:0 5px;min-width:0}
.roles dd{font-size:clamp(14px,2vw,22px)}
table{border-collapse:collapse;width:100%;text-align:left;table-layout:fixed}
th,td{padding:10px 6px;border-bottom:1px solid #cfdaee;vertical-align:top}
th:first-child{width:44%}th:last-child{width:30%}
td:first-child,code{font:14px/1.55 ui-monospace,monospace;white-space:pre-wrap}
tr{break-inside:avoid}.risk{background:#fff2ec}
ul{padding-left:22px}li{margin-bottom:10px;max-width:75ch}
.todo{list-style-type:"□  ";color:#273ab9}
.notes{display:grid;grid-template-columns:minmax(90px,1fr) 4fr;gap:8px}
.notes dd{font:14px/1.5 ui-monospace,monospace}
footer{margin-top:36px;border-top:1px solid;padding-top:12px}
@media(max-width:800px){.metrics{grid-template-columns:repeat(3,1fr)}}
@media(max-width:520px){section{flex-direction:column-reverse;align-items:start}
.badge{width:112px}.metrics{grid-template-columns:repeat(2,1fr)}
th,td,td:first-child,dt,small{font-size:12px}td,th{padding:8px 2px}}
@media print{body{background:white}main{padding:0}figure,.risk{print-color-adjust:exact}}
"""


def _text(value: object) -> str:
    return escape(str(value), quote=True)


def _remedy(code: str) -> str:
    if code.startswith("attestation_key"):
        return "Configure the receipt verification key in protected CI."
    if code.startswith(("review_policy", "git_", "empty_diff", "event_")):
        return "Check the PR event, trusted base policy and commit history, then rerun the gate."
    if code.startswith("approval"):
        return "Record the approval ID for this change."
    if "waiver" in code or "legacy" in code:
        return "Document the exception in the corresponding receipt field."
    if code.startswith("final_"):
        return "Obtain an independent final PASS from an approved reviewer."
    if "family" in code or "identity" in code or "_id_" in code or "reviewer" in code:
        return "Check allowed families and use distinct author and reviewer accounts."
    if code.startswith(("p0", "p1", "verdict")):
        return "Resolve blocking findings and repeat the review."
    return "Replace the PR receipt with one complete block for the current head commit."


def render_html(audit: dict) -> str:
    ok = audit["ok"]
    status = "PASS" if ok else "BLOCK"
    icon = "M16 25l7 7 14-16" if ok else "M18 17l16 16m0-16L18 33"
    files = audit.get("files", ())
    redlines = audit.get("redline_paths", {})
    tier = "Dual" if redlines else "Standard"
    if "redline_paths" not in audit:
        tier = "Unknown"
    elif not redlines and audit["changed_lines"] > audit["threshold"]:
        tier = "Approval"
    hmac_status = "Verified" if audit["attested"] else "Unverified"
    if audit["trust_mode"] == "advisory":
        hmac_status = "Not required"
    counted = [f for f in files if not f.is_rename_source]
    delta = f"+{sum(f.added for f in counted)} / −{sum(f.deleted for f in counted)}"
    metrics = [
        ("Added / deleted", delta if files else "—"),
        ("Threshold", audit.get("threshold", "—")),
        ("Redline hits", len(redlines) if files else "—"),
        ("Review tier", tier),
        ("Trust mode", audit["trust_mode"]),
        ("Receipt HMAC", hmac_status),
    ]
    strip = "".join(f"<div><dt>{label}</dt><dd>{_text(v)}</dd></div>" for label, v in metrics)
    roles = [
        ("Author family", audit.get("author_family") or "Unknown"),
        ("Reviewer family", audit.get("reviewer_family") or "Unknown"),
        ("Final reviewer", audit.get("final_reviewer") or ("Missing" if redlines else "—")),
    ]
    people = "".join(f"<div><dt>{label}</dt><dd>{_text(v)}</dd></div>" for label, v in roles)
    rows = []
    for change in files:
        rules = redlines.get(change.path, ())
        label = ", ".join(rules) or "Standard"
        if change.is_rename_source:
            label += " (rename source)"
        rows.append(
            f'<tr class="{"risk" if rules else ""}"><td>{_text(change.path)}</td>'
            f"<td>{_text(change.added) if not change.is_rename_source else '—'}</td>"
            f"<td>{_text(change.deleted) if not change.is_rename_source else '—'}</td>"
            f"<td>{_text(label)}</td></tr>"
        )
    findings = audit["findings"]
    reasons = "".join(
        f"<li><code>{_text(f['code'])}</code><br>{_text(f['message'])}</li>" for f in findings
    )
    steps = list(dict.fromkeys(_remedy(f["code"]) for f in findings))
    if findings and audit["trust_mode"] == "strict":
        steps.append("Have the trusted reviewer sign the corrected receipt and rerun the gate.")
    checklist = "".join(f"<li>{step}</li>" for step in steps)
    notes = [
        ("Reviewer", "reviewer"),
        ("Approval ID", "approval_id"),
        ("P1 waiver", "p1_waiver_reason"),
        ("Final waiver", "final_p1_waiver_reason"),
        ("Legacy reason", "final_review_legacy_reason"),
        ("Base", "base_sha"),
        ("Head", "head_sha"),
        ("Policy SHA-256", "policy_sha256"),
    ]
    detail = "".join(
        f"<dt>{label}</dt><dd>{_text(audit[key])}</dd>" for label, key in notes if audit.get(key)
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{status} · Review audit</title><style>{_STYLE}</style></head>
<body><main>
<header><strong>Cross-family review gate</strong>Pull request audit</header>
<section><div><b>{_text(audit.get("repo") or "Repository unknown")} #{_text(audit.get("pr_number") or "—")}</b>
<h1>{_text(audit.get("title") or "Review decision")}</h1></div>
<svg class="badge {status.lower()}" role="img" aria-label="{status}" viewBox="0 0 137 50">
<path d="{icon}" fill="none" stroke="currentColor" stroke-width="4"/>
<text x="45" y="33" fill="currentColor">{status}</text></svg></section>
<dl class="metrics">{strip}</dl>
<h2>Review separation</h2>
<figure><svg viewBox="0 0 900 64" role="img" aria-label="{_text(" → ".join(v for _, v in roles))}">
<g stroke="currentColor" stroke-width="3" fill="none">
<path d="M176 32H422m-11-9 11 9-11 9"/>
<path d="M478 32H722" stroke-dasharray="{"none" if redlines else "8 7"}"/>
<path d="M711 23l11 9-11 9"/>
<circle cx="150" cy="32" r="25"/><circle cx="450" cy="32" r="25"/>
<circle cx="750" cy="32" r="25"/>
<path d="M142 23l-9 9 9 9m16-18 9 9-9 9m-5-22-6 26"/>
<circle cx="447" cy="29" r="10"/><path d="M454 36l10 10M750 15l14 6v11q0 9-14 17-14-8-14-17V21Z"/>
</g></svg><dl class="roles">{people}</dl></figure>
<h2>Failure reasons</h2>
{f'<ul class="block">{reasons}</ul>' if reasons else '<p class="pass">All required checks passed.</p>'}
<h2>Remediation checklist</h2>
{f'<ul class="todo">{checklist}</ul>' if checklist else "<p>No action required.</p>"}
<h2>Changed files</h2>
<table><thead><tr><th>Path</th><th>Added</th><th>Deleted</th><th>Policy</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="4">Diff unavailable</td></tr>'}</tbody></table>
<h2>Receipt and policy</h2>
<dl class="notes">{detail}</dl>
<footer>Cross-family review gate v{__version__}<span>Offline audit</span></footer>
</main></body></html>
"""
