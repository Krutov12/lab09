#!/usr/bin/env python3
"""Склеивает JSON-артефакты SAST/SCA/Trivy/ZAP в один HTML."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"
OUT = ROOT / "unified-report.html"


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc), "path": str(path)}


def find_files(name_part: str):
    if not ARTIFACTS.exists():
        return []
    return sorted(p for p in ARTIFACTS.rglob("*") if name_part in p.name and p.is_file())


def semgrep_rows(data):
    rows = []
    for item in data.get("results", []):
        rows.append(
            f"<tr><td>semgrep</td><td>{item.get('check_id','')}</td>"
            f"<td>{item.get('path','')}</td><td>{item.get('extra',{}).get('message','')}</td></tr>"
        )
    return rows


def checkov_rows(data):
    rows = []
    failed = data.get("results", {}).get("failed_checks", [])
    for item in failed:
        rows.append(
            f"<tr><td>checkov</td><td>{item.get('check_id','')}</td>"
            f"<td>{item.get('file_path','')}</td><td>{item.get('check_name','')}</td></tr>"
        )
    return rows


def trivy_rows(data):
    rows = []
    for result in data.get("Results", []) if isinstance(data, dict) else []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            rows.append(
                f"<tr><td>trivy</td><td>{vuln.get('VulnerabilityID','')}</td>"
                f"<td>{target} {vuln.get('PkgName','')} {vuln.get('InstalledVersion','')}</td>"
                f"<td>{vuln.get('Severity','')} {vuln.get('Title','')}</td></tr>"
            )
    return rows[:80]


def zap_rows(data):
    rows = []
    sites = data.get("site") or []
    alerts = sites[0].get("alerts", []) if sites else []
    for alert in alerts:
        rows.append(
            f"<tr><td>zap</td><td>{alert.get('name','')}</td>"
            f"<td>{alert.get('riskdesc','')}</td><td>CWE {alert.get('cweid','')}</td></tr>"
        )
    return rows


def main():
    rows = []
    notes = []
    mapping = {
        "semgrep": ("semgrep", semgrep_rows),
        "checkov": ("checkov", checkov_rows),
        "trivy": ("trivy", trivy_rows),
        "zap": ("zap", zap_rows),
        "dependency": ("dependency", lambda data: [
            f"<tr><td>dependency-check</td><td colspan='3'>{data.get('error') or 'см. JSON в артефакте'}</td></tr>"
        ]),
    }
    for part, (label, parser) in mapping.items():
        files = find_files(part)
        if not files:
            notes.append(f"<p>нет файла для {label}</p>")
            continue
        notes.append(f"<p>{label}: {files[0]}</p>")
        data = load_json(files[0]) if files[0].suffix == ".json" else {"error": "not json"}
        rows.extend(parser(data))

    html = f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>lab09 unified</title>
<style>
body {{ font-family: sans-serif; margin: 24px; }}
table {{ border-collapse: collapse; width: 100%; }}
td, th {{ border: 1px solid #ccc; padding: 6px; text-align: left; vertical-align: top; }}
</style></head><body>
<h1>lab09 unified report</h1>
{''.join(notes)}
<table><tr><th>Источник</th><th>Находка</th><th>Где</th><th>Комментарий</th></tr>
{''.join(rows) or '<tr><td colspan="4">находок в JSON нет или артефакты не скачались</td></tr>'}
</table>
</body></html>
"""
    OUT.write_text(html, encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
