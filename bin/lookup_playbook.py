#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

INDEX_PATH = "/automation/state/playbook_index.json"
from inventory import resolve_host_context


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalize_text(value):
    if value is None:
        return ""
    text = str(value).strip().lower()
    text = re.sub(r"\b\d+\b", "#", text)
    text = re.sub(r"[^a-z0-9._ -]+", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def load_payload():
    if len(sys.argv) > 1 and sys.argv[1]:
        raw = base64.b64decode(sys.argv[1]).decode("utf-8")
    else:
        raw = sys.stdin.read()
    return json.loads(raw or "{}")


def load_index():
    if not os.path.exists(INDEX_PATH):
        return {}
    with open(INDEX_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


def main():
    payload = load_payload()
    incident = resolve_host_context(payload.get("incident", payload))

    title = incident.get("event_name") or incident.get("title") or "unknown-event"
    hostgroup = incident.get("hostgroup") or incident.get("service_group") or "default"
    severity = incident.get("severity") or incident.get("priority") or "unknown"
    issue_class = incident.get("issue_class") or "general"
    description = incident.get("description") or incident.get("message") or ""

    signature_basis = " | ".join(
        [
            normalize_text(title),
            normalize_text(hostgroup),
            normalize_text(severity),
            normalize_text(issue_class),
            normalize_text(description)[:240],
        ]
    )
    signature = hashlib.sha256(signature_basis.encode("utf-8")).hexdigest()[:16]

    index = load_index()
    existing = index.get(signature)
    reused = False
    playbook_path = ""

    if existing:
        candidate = existing.get("playbook_path", "")
        if candidate and os.path.exists(candidate):
            reused = True
            playbook_path = candidate
            existing["reuse_count"] = int(existing.get("reuse_count", 0)) + 1
            existing["last_reused_at"] = now_iso()
            existing["last_seen_host"] = incident.get("host") or incident.get("host_ip") or ""
            index[signature] = existing
            with open(INDEX_PATH, "w", encoding="utf-8") as handle:
                json.dump(index, handle, indent=2, ensure_ascii=False)

    result = {
        "incident": incident,
        "signature": signature,
        "signature_basis": signature_basis,
        "reused": reused,
        "playbook_path": playbook_path,
        "catalog_entry": existing or {},
        "checked_at": now_iso(),
    }
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
