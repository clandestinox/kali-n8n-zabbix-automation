#!/usr/bin/env python3
import base64
import json
import os
import sys

import requests


def load_payload():
    if len(sys.argv) > 1 and sys.argv[1]:
        raw = base64.b64decode(sys.argv[1]).decode("utf-8")
    else:
        raw = sys.stdin.read()
    return json.loads(raw or "{}")


def main():
    payload = load_payload()
    token = payload.get("telegram_token") or os.environ.get("TELEGRAM_TOKEN")
    chat_id = payload.get("telegram_chat_id") or os.environ.get("TELEGRAM_CHAT_ID")
    report_path = payload.get("report_path")
    incident = payload.get("incident", {})
    status = payload.get("status", "unknown")
    reused = payload.get("reused", False)
    target_host = payload.get("target_host") or incident.get("host") or incident.get("host_ip") or "unknown"

    if not token or not chat_id:
        raise SystemExit("Telegram token or chat id not configured")

    caption = "\n".join(
        [
            "Remediation report",
            f"Event: {incident.get('event_name') or incident.get('title') or 'unknown'}",
            f"Host: {target_host}",
            f"Status: {status}",
            f"Reused playbook: {'yes' if reused else 'no'}",
        ]
    )
    base_url = f"https://api.telegram.org/bot{token}"

    if report_path and os.path.exists(report_path):
        with open(report_path, "rb") as handle:
            response = requests.post(
                f"{base_url}/sendDocument",
                data={"chat_id": chat_id, "caption": caption},
                files={"document": (os.path.basename(report_path), handle, "text/markdown")},
                timeout=60,
            )
    else:
        response = requests.post(
            f"{base_url}/sendMessage",
            data={"chat_id": chat_id, "text": caption},
            timeout=60,
        )

    response.raise_for_status()
    print(json.dumps({"ok": True, "telegram_status": response.json()}, ensure_ascii=False))


if __name__ == "__main__":
    main()
