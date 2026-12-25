"""Validate and merge domain-only community scam reports into the public feed."""
from __future__ import annotations

import json
import os
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from scam_intel import REPORT_MARKER, normalize_domain


def parse_report(body: str) -> list[str]:
    if REPORT_MARKER not in str(body or ""):
        return []
    try:
        section = str(body).split("## Reported domains", 1)[1].split("\n## ", 1)[0]
    except IndexError:
        return []
    domains = set()
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("- "):
            continue
        domain = normalize_domain(line[2:].strip())
        if domain:
            try:
                ipaddress.ip_address(domain)
                continue
            except ValueError:
                pass
            domains.add(domain)
        if len(domains) >= 10:
            break
    return sorted(domains)


def update_feed(path: Path, domains: list[str], timestamp: str) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {"version": 1, "updated_at": None, "reports": []}
    if not isinstance(data, dict) or int(data.get("version", 0)) != 1:
        data = {"version": 1, "updated_at": None, "reports": []}

    rows = {}
    for item in data.get("reports", [])[:50_000]:
        if not isinstance(item, dict) or item.get("status", "unverified") != "unverified":
            continue
        domain = normalize_domain(item.get("domain", ""))
        if domain:
            try:
                ipaddress.ip_address(domain)
                continue
            except ValueError:
                pass
            rows[domain] = {
                "domain": domain,
                "status": "unverified",
                "reports": min(1_000_000, max(1, int(item.get("reports", 1) or 1))),
                "first_reported": str(item.get("first_reported", timestamp))[:40],
                "last_reported": str(item.get("last_reported", timestamp))[:40],
            }

    changed = 0
    for domain in domains:
        existing = rows.get(domain)
        if existing:
            existing["reports"] = min(1_000_000, existing["reports"] + 1)
            existing["last_reported"] = timestamp
        else:
            rows[domain] = {
                "domain": domain,
                "status": "unverified",
                "reports": 1,
                "first_reported": timestamp,
                "last_reported": timestamp,
            }
        changed += 1

    data = {
        "version": 1,
        "updated_at": timestamp,
        "reports": sorted(rows.values(), key=lambda value: value["domain"]),
    }
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(path)
    return changed


def main() -> int:
    body = os.environ.get("REPORT_BODY", "")
    domains = parse_report(body)
    if not domains:
        print("This is not a valid NetZero Mail community scam report; no feed change made.")
        return 0
    timestamp = datetime.now(timezone.utc).isoformat()
    path = Path("threat_intel") / "community_reports.json"
    changed = update_feed(path, domains, timestamp)
    print(f"Stored {changed} domain-only community report(s) as unverified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
