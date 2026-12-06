#!/usr/bin/env python3
import base64
import json
import os
import re
import sys
from datetime import datetime, timezone

INDEX_PATH = "/automation/state/playbook_index.json"
PLAYBOOK_DIR = "/automation/playbooks/generated"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def slugify(value):
    value = re.sub(r"[^a-zA-Z0-9._-]+", "-", value or "incident")
    return value.strip("-").lower() or "incident"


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


def save_index(index):
    with open(INDEX_PATH, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2, ensure_ascii=False)


def fallback_playbook(issue_class, incident):
    if issue_class == "disk":
        return """- name: Safe disk-space remediation
  hosts: all
  gather_facts: false
  become: true
  tasks:
    - name: Capture disk usage before cleanup
      ansible.builtin.command: df -h /var
      register: disk_before
      changed_when: false

    - name: Remove stale files from /var/tmp older than 7 days
      ansible.builtin.shell: find /var/tmp -type f -mtime +7 -delete
      register: cleanup_vartmp
      changed_when: cleanup_vartmp.rc == 0

    - name: Remove stale rotated logs older than 14 days
      ansible.builtin.shell: >
        find /var/log -type f \\( -name '*.gz' -o -name '*.1' -o -name '*.old' \\)
        -mtime +14 -delete
      register: cleanup_logs
      changed_when: cleanup_logs.rc == 0

    - name: Vacuum journal when systemd journal is available
      ansible.builtin.shell: |
        if command -v journalctl >/dev/null 2>&1; then
          journalctl --vacuum-time=7d
        fi
      register: journal_cleanup
      changed_when: false

    - name: Capture disk usage after cleanup
      ansible.builtin.command: df -h /var
      register: disk_after
      changed_when: false

    - name: Summarize disk remediation
      ansible.builtin.debug:
        msg:
          - "Before: {{ disk_before.stdout }}"
          - "After: {{ disk_after.stdout }}"
"""

    if issue_class == "service":
        return """- name: Safe service recovery
  hosts: all
  gather_facts: false
  become: true
  tasks:
    - name: Collect failing services
      ansible.builtin.shell: systemctl --failed --no-legend || true
      register: failed_services
      changed_when: false

    - name: Show failed services
      ansible.builtin.debug:
        msg: "{{ failed_services.stdout_lines }}"
"""

    text = f"{incident.get('event_name', '')} {incident.get('description', '')}".lower()
    if "zabbix agent" in text or "zabbix-agent" in text or "agent is not available" in text:
        return """- name: Safe Zabbix agent recovery
  hosts: all
  gather_facts: false
  become: true
  tasks:
    - name: Detect installed Zabbix agent unit
      ansible.builtin.shell: |
        for unit in zabbix-agent zabbix-agent2 zabbix-server; do
          systemctl list-unit-files "$unit.service" >/dev/null 2>&1 && echo "$unit" && exit 0
        done
        exit 1
      register: zabbix_unit
      changed_when: false
      failed_when: false

    - name: Enable and restart Zabbix agent when present
      ansible.builtin.shell: |
        set -e
        unit="{{ zabbix_unit.stdout | trim }}"
        if [ -z "$unit" ]; then
          echo "No Zabbix agent unit found"
          exit 0
        fi
        systemctl enable "$unit.service" >/dev/null 2>&1 || true
        systemctl restart "$unit.service"
        systemctl is-active "$unit.service"
      register: zabbix_restart
      changed_when: true
      failed_when: false

    - name: Show Zabbix agent recovery status
      ansible.builtin.debug:
        msg:
          - "Detected unit: {{ zabbix_unit.stdout | trim | default('none') }}"
          - "Result: {{ zabbix_restart.stdout | default('no output') }}"
"""

    return """- name: Safe diagnostics workflow
  hosts: all
  gather_facts: false
  become: true
  tasks:
    - name: Collect uname
      ansible.builtin.command: uname -a
      register: uname_out
      changed_when: false

    - name: Collect uptime
      ansible.builtin.command: uptime
      register: uptime_out
      changed_when: false

    - name: Show diagnostic summary
      ansible.builtin.debug:
        msg:
          - "{{ uname_out.stdout }}"
          - "{{ uptime_out.stdout }}"
"""


def should_fallback(playbook_yaml):
    invalid_markers = [
        "ansible.builtinDBG",
        "community.general.",
        "stats.filesystem",
        "ansible.builtin.mail",
    ]
    return any(marker in playbook_yaml for marker in invalid_markers)


def main():
    payload = load_payload()
    incident = payload.get("incident", {})
    ai_result = payload.get("ai_result", {})
    signature = payload.get("signature") or "unspecified"
    title = ai_result.get("title") or incident.get("event_name") or incident.get("title") or signature
    playbook_yaml = ai_result.get("playbook_yaml", "").strip()
    if playbook_yaml.startswith("```"):
        lines = playbook_yaml.splitlines()
        if lines:
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        playbook_yaml = "\n".join(lines).strip()
    if playbook_yaml.lower().startswith("yaml\n"):
        playbook_yaml = playbook_yaml[5:].lstrip()
    if incident.get("issue_class") in {"disk", "service", "memory", "cpu", "certificate"}:
        playbook_yaml = fallback_playbook(incident.get("issue_class"), incident)
    elif should_fallback(playbook_yaml):
        playbook_yaml = fallback_playbook(incident.get("issue_class"), incident)
    elif not playbook_yaml:
        playbook_yaml = fallback_playbook(incident.get("issue_class") or "general", incident)
    if playbook_yaml.startswith("---"):
        playbook_yaml = playbook_yaml[3:].lstrip()

    if not playbook_yaml:
        raise SystemExit("Missing ai_result.playbook_yaml")

    filename = f"{slugify(title)}-{signature}.yml"
    playbook_path = os.path.join(PLAYBOOK_DIR, filename)

    header = [
        "---",
        f"# title: {title}",
        f"# signature: {signature}",
        f"# created_at: {now_iso()}",
        f"# source_hostgroup: {incident.get('hostgroup', '')}",
        "",
    ]
    content = "\n".join(header) + playbook_yaml + ("\n" if not playbook_yaml.endswith("\n") else "")

    os.makedirs(PLAYBOOK_DIR, exist_ok=True)
    with open(playbook_path, "w", encoding="utf-8") as handle:
        handle.write(content)

    index = load_index()
    index[signature] = {
        "signature": signature,
        "title": title,
        "playbook_path": playbook_path,
        "created_at": now_iso(),
        "last_used_at": now_iso(),
        "reuse_count": int(index.get(signature, {}).get("reuse_count", 0)),
        "success_count": int(index.get(signature, {}).get("success_count", 0)),
        "hostgroup": incident.get("hostgroup", ""),
        "severity": incident.get("severity", ""),
        "issue_class": incident.get("issue_class", ""),
        "summary": ai_result.get("summary", ""),
        "validation": ai_result.get("validation", []),
        "tags": ai_result.get("tags", []),
    }
    save_index(index)

    result = {
        "incident": incident,
        "signature": signature,
        "reused": False,
        "playbook_path": playbook_path,
        "ai_result": ai_result,
        "stored_at": now_iso(),
    }
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
