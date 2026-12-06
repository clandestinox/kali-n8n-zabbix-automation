#!/usr/bin/env python3
import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import requests

from inventory import resolve_host_context


N8N_WEBHOOK_URL = "http://172.40.10.14:5678/webhook/zabbix-ai-remediation"
REMOTE_HOST = "172.40.10.23"
REMOTE_USER = "root"
REMOTE_PASSWORD = "Eqlhlpg4"
REMOTE_COMPOSE_DIR = "/root/proyectos/support/restored_project"
REMOTE_DB_CONTAINER = "restored_project-zabbix-db-1"


SEVERITY_LABELS = {
    "0": "not_classified",
    "1": "information",
    "2": "warning",
    "3": "average",
    "4": "high",
    "5": "disaster",
}


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def run_local(cmd, timeout=120):
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def run_remote(script, timeout=240):
    cmd = [
        "sshpass",
        "-p",
        REMOTE_PASSWORD,
        "ssh",
        "-p",
        "22",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        f"{REMOTE_USER}@{REMOTE_HOST}",
        "bash -s",
    ]
    proc = subprocess.run(cmd, input=script, text=True, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"remote command failed ({proc.returncode})\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def fetch_open_problems():
    sql = r"""
set -euo pipefail
cd /root/proyectos/support/restored_project
docker exec -i restored_project-zabbix-db-1 psql -U zabbix -d zabbix -AtF $'\t' -c "
select distinct on (p.eventid)
  p.eventid::text,
  p.clock::text,
  p.severity::text,
  e.name,
  coalesce(t.description, e.name, '') as description,
  coalesce(nullif(h.host, ''), nullif(h.name, ''), '') as host,
  coalesce(nullif(h.name, ''), nullif(h.host, ''), '') as host_name,
  e.objectid::text as triggerid
from problem p
join events e on e.eventid = p.eventid
join triggers t on t.triggerid = e.objectid
left join functions f on f.triggerid = t.triggerid
left join items i on i.itemid = f.itemid
left join hosts h on h.hostid = i.hostid
where p.r_eventid is null
order by p.eventid, coalesce(h.host, h.name);"
"""
    output = run_remote(sql, timeout=240)
    rows = []
    for raw in output.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        parts = raw.split("\t")
        while len(parts) < 8:
            parts.append("")
        rows.append(
            {
                "event_id": parts[0],
                "clock": parts[1],
                "severity": parts[2],
                "event_name": parts[3],
                "description": parts[4],
                "host": parts[5],
                "host_name": parts[6],
                "triggerid": parts[7],
            }
        )
    return rows


def classify_issue(incident):
    text = f"{incident.get('event_name', '')} {incident.get('description', '')}".lower()
    if any(token in text for token in ["disk", "filesystem", "space", "/var", "/tmp"]):
        return "disk"
    if any(token in text for token in ["memory", "oom", "swap"]):
        return "memory"
    if any(token in text for token in ["cpu", "load", "high load"]):
        return "cpu"
    if any(token in text for token in ["service", "daemon", "systemd", "nginx", "apache", "mysql", "postgres", "redis"]):
        return "service"
    if any(token in text for token in ["certificate", "tls", "ssl", "https"]):
        return "certificate"
    return "general"


def severity_label(value):
    return SEVERITY_LABELS.get(str(value), str(value))


def build_payload(row):
    incident = {
        "event_id": f"backfill-{row['event_id']}",
        "id": f"backfill-{row['event_id']}",
        "source": "zabbix",
        "replay": True,
        "status": "PROBLEM",
        "event_name": row.get("event_name") or "Zabbix problem",
        "description": row.get("description") or row.get("event_name") or "Zabbix problem",
        "severity": severity_label(row.get("severity")),
        "zabbix_severity": row.get("severity"),
        "triggerid": row.get("triggerid"),
        "original_event_id": row.get("event_id"),
        "original_clock": row.get("clock"),
        "host": row.get("host") or row.get("host_name") or "",
        "host_ip": row.get("host") or "",
        "host_name": row.get("host_name") or row.get("host") or "",
        "issue_class": classify_issue(row),
    }
    resolved = resolve_host_context(incident)
    resolved.setdefault("event_id", incident["event_id"])
    resolved.setdefault("status", "PROBLEM")
    resolved.setdefault("source", "zabbix-backfill")
    resolved["replay"] = True
    resolved["original_event_id"] = row.get("event_id")
    resolved["original_clock"] = row.get("clock")
    resolved["triggerid"] = row.get("triggerid")
    resolved["zabbix_severity"] = row.get("severity")
    resolved["severity"] = severity_label(row.get("severity"))
    resolved["issue_class"] = classify_issue(resolved)
    return resolved


def send_to_n8n(incident):
    response = requests.post(N8N_WEBHOOK_URL, json=incident, timeout=180)
    response.raise_for_status()
    try:
        body = response.json()
    except ValueError:
        body = {"raw": response.text}
    return {"status_code": response.status_code, "body": body}


def main():
    parser = argparse.ArgumentParser(description="Backfill open Zabbix problems into the remediation workflow")
    parser.add_argument("--limit", type=int, default=0, help="Process only the first N open problems")
    parser.add_argument("--dry-run", action="store_true", help="Print payloads without sending them")
    args = parser.parse_args()

    rows = fetch_open_problems()
    if args.limit > 0:
        rows = rows[: args.limit]

    results = []
    for row in rows:
        incident = build_payload(row)
        entry = {
            "event_id": row.get("event_id"),
            "host": incident.get("host") or incident.get("host_name"),
            "event_name": incident.get("event_name"),
            "severity": incident.get("severity"),
            "hostgroup": incident.get("hostgroup"),
            "replay": True,
        }
        if args.dry_run:
            entry["payload"] = incident
            entry["sent"] = False
        else:
            try:
                response = send_to_n8n(incident)
                entry["sent"] = True
                entry["response"] = response
            except Exception as exc:
                entry["sent"] = False
                entry["error"] = str(exc)
        results.append(entry)
        print(json.dumps(entry, ensure_ascii=False), flush=True)

    summary = {
        "ok": all(item.get("sent") for item in results) if results else True,
        "count": len(results),
        "dry_run": args.dry_run,
        "generated_at": now_iso(),
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
