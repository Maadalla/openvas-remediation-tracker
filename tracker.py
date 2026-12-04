"""Compare two Greenbone vulnerability reports offline. Requires Python 3.10+."""
import argparse
import csv
import html
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True, order=True)
class Key:
    host: str
    port: str
    protocol: str
    oid: str


@dataclass(frozen=True)
class Finding:
    key: Key
    name: str
    cvss: float


def rows(path, required):
    """Accept UTF-8 CSV with or without the Excel byte-order mark."""
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source, strict=True)
        headers = reader.fieldnames or []
        if len(set(headers)) != len(headers):
            raise ValueError(f"{path}: duplicate column names")
        missing = sorted(required.difference(headers))
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(missing)}")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path}:{reader.line_num}: row length differs from header")
            yield reader.line_num, {key: value.strip() for key, value in row.items()}


def load_report(path):
    findings = {}
    required = {"IP", "Port", "Port Protocol", "NVT OID", "NVT Name", "CVSS"}
    for line, row in rows(path, required):
        where = f"{path}:{line}"
        if not all(row[field] for field in ("IP", "NVT OID", "NVT Name")):
            raise ValueError(f"{where}: missing host, test ID or name")
        try:
            score = float(row["CVSS"])
        except ValueError:
            raise ValueError(f"{where}: invalid CVSS score") from None
        if not math.isfinite(score) or not 0 <= score <= 10:
            raise ValueError(f"{where}: CVSS must be between 0 and 10")
        key = Key(row["IP"].lower(), row["Port"], row["Port Protocol"].lower(), row["NVT OID"])
        item = Finding(key, row["NVT Name"], score)
        previous = findings.get(key)
        if previous is None or (score, item.name) > (previous.cvss, previous.name):
            findings[key] = item
    return findings


def load_assets(path):
    assets = {}
    for line, row in rows(path, {"IP", "Criticality"}):
        host = row["IP"].lower()
        level = row["Criticality"].lower()
        if not host or host in assets or level not in {"low", "medium", "high"}:
            raise ValueError(f"{path}:{line}: invalid or duplicate asset")
        assets[host] = level
    return assets


def priority(score, criticality):
    if score >= 9 or (score >= 7 and criticality == "high"):
        return "P1"
    if score >= 7 or (score >= 4 and criticality == "high"):
        return "P2"
    return "P3"


def compare(before, after, assets):
    results = []
    for key in sorted(before.keys() | after.keys()):
        current = after.get(key)
        previous = before.get(key)
        finding = current or previous
        criticality = assets.get(key.host, "unknown")
        state = "Absent on follow-up" if current is None else "New" if previous is None else "Persistent"
        results.append({
            **asdict(key), "name": finding.name, "status": state, "asset_criticality": criticality,
            "baseline_cvss": previous.cvss if previous else None,
            "current_cvss": current.cvss if current else None,
            "priority": priority(current.cvss, criticality) if current else None,
        })
    return sorted(results, key=lambda row: (row["priority"] or "Z", -(row["current_cvss"] or 0)))


def html_report(results):
    columns = {"priority": "Queue", "host": "Host", "port": "Port", "protocol": "Protocol",
               "name": "Finding", "asset_criticality": "Asset criticality", "baseline_cvss": "Before",
               "current_cvss": "After", "status": "Status"}
    head = "".join(f'<th scope="col">{name}</th>' for name in columns.values())
    body = []
    for row in results:
        cells = [html.escape(str(row[k])) if row[k] is not None else "—" for k in columns]
        body.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    states = ["New", "Persistent", "Absent on follow-up"]
    counts = " · ".join(f"{state}: {sum(r['status'] == state for r in results)}" for state in states)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability review</title><style>
body{{font:16px/1.5 system-ui;color:#182740;margin:4vw}}main{{max-width:1200px;margin:auto}}
table{{border-collapse:collapse;width:100%}}td,th{{padding:.65em;text-align:left;border-bottom:1px solid #ccd7dc}}
th{{background:#e8f0f2}}section{{overflow-x:auto}}h1{{font-size:2rem}}</style>
<main><h1>Vulnerability review</h1><p>{counts}</p>
<section><table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></section>
<p>For findings absent on follow-up, confirm scan coverage and patch evidence before closing the ticket.</p></main></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("followup", type=Path)
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--format", choices=["json", "html"], default="json")
    args = parser.parse_args()
    try:
        results = compare(load_report(args.baseline), load_report(args.followup), load_assets(args.assets))
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    print(html_report(results) if args.format == "html" else json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
