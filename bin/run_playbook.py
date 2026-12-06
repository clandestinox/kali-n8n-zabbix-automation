#!/usr/bin/env python3
import base64
import json
import os
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from inventory import resolve_host_context

RUNTIME_DIR = "/automation/runtime"
REPORT_DIR = "/automation/reports"
INDEX_PATH = "/automation/state/playbook_index.json"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_payload():
    if len(sys.argv) > 1 and sys.argv[1]:
        raw = base64.b64decode(sys.argv[1]).decode("utf-8")
    else:
        raw = sys.stdin.read()
    return json.loads(raw or "{}")


def sanitize_name(value):
    value = re.sub(r"[^a-zA-Z0-9._-]+", "-", value or "run")
    return value.strip("-").lower() or "run"


def parse_host(incident):
    host = incident.get("ansible_host") or incident.get("host_ip") or incident.get("host") or ""
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return host
    match = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", incident.get("description", "") or "")
    return match.group(1) if match else host


def resolve_local_hostnames():
    names = {"localhost", "127.0.0.1", socket.gethostname()}
    try:
        names.add(socket.gethostbyname(socket.gethostname()))
    except Exception:
        pass
    try:
        names.add(socket.getfqdn())
    except Exception:
        pass
    names.add("172.40.10.14")
    return names


def write_inventory(exec_id, incident, target_host, ssh_user, ssh_password, ssh_port):
    inventory_path = os.path.join(RUNTIME_DIR, f"{exec_id}-inventory.ini")
    local_hosts = resolve_local_hostnames()
    host_ctx = incident.get("inventory_host", {}) if isinstance(incident, dict) else {}
    connection_mode = (incident.get("connection_mode") if isinstance(incident, dict) else "") or host_ctx.get("connection_mode") or ""
    one_attempt = bool((incident.get("one_attempt") if isinstance(incident, dict) else False) or host_ctx.get("one_attempt", False))

    if not target_host:
        raise ValueError("No target host found in incident payload")

    if connection_mode == "winrm" or str(host_ctx.get("platform", "")).lower() == "windows":
        lines = [
            "[targets]",
            (
                "target "
                f"ansible_host={target_host} "
                "ansible_connection=winrm "
                f"ansible_user={host_ctx.get('ansible_user') or ssh_user or 'root'} "
                f"ansible_password={host_ctx.get('ansible_password') or ssh_password or ''} "
                f"ansible_port={host_ctx.get('ansible_port') or ssh_port or 5985} "
                f"ansible_winrm_transport={host_ctx.get('ansible_winrm_transport') or host_ctx.get('winrm_transport') or 'ntlm'} "
                f"ansible_winrm_scheme={host_ctx.get('ansible_winrm_scheme') or host_ctx.get('winrm_scheme') or 'http'} "
                f"ansible_winrm_server_cert_validation={host_ctx.get('ansible_winrm_server_cert_validation') or host_ctx.get('winrm_server_cert_validation') or 'ignore'}"
            ),
        ]
    elif target_host in local_hosts:
        lines = ["[targets]", f"target ansible_connection=local"]
    else:
        lines = [
            "[targets]",
            f"target ansible_host={target_host} ansible_user={ssh_user or 'root'} ansible_port={ssh_port or 22}",
        ]
        if ssh_password:
            lines[-1] += f" ansible_password={ssh_password}"
    if one_attempt:
        lines.append("# execution_policy=one_attempt")
    with open(inventory_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return inventory_path


def write_vars(exec_id, incident):
    vars_path = os.path.join(RUNTIME_DIR, f"{exec_id}-vars.json")
    with open(vars_path, "w", encoding="utf-8") as handle:
        json.dump({"incident": incident}, handle, indent=2, ensure_ascii=False)
    return vars_path


def update_index(signature, success):
    if not signature or not os.path.exists(INDEX_PATH):
        return
    with open(INDEX_PATH, "r", encoding="utf-8") as handle:
        index = json.load(handle)
    if signature not in index:
        return
    index[signature]["last_used_at"] = now_iso()
    index[signature]["last_status"] = "success" if success else "failed"
    if success:
        index[signature]["success_count"] = int(index[signature].get("success_count", 0)) + 1
    with open(INDEX_PATH, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2, ensure_ascii=False)


def write_report(exec_id, incident, command, rc, stdout, stderr, playbook_path, inventory_path, reused, failure_reason=""):
    report_path = os.path.join(REPORT_DIR, f"{exec_id}.md")
    lines = [
        f"# Remediation Report {exec_id}",
        "",
        f"- Timestamp: {now_iso()}",
        f"- Host: {incident.get('host') or incident.get('host_ip') or 'unknown'}",
        f"- Event: {incident.get('event_name') or incident.get('title') or 'unknown'}",
        f"- Severity: {incident.get('severity') or incident.get('priority') or 'unknown'}",
        f"- Reused playbook: {'yes' if reused else 'no'}",
        f"- Playbook: `{playbook_path}`",
        f"- Inventory: `{inventory_path}`",
        f"- Return code: `{rc}`",
    ]
    if failure_reason:
        lines.append(f"- Failure reason: `{failure_reason}`")
    lines.extend(
        [
            "",
            "## Command",
            "",
            "```bash",
            command,
            "```",
            "",
            "## Stdout",
            "",
            "```text",
            stdout.strip() or "(empty)",
            "```",
            "",
            "## Stderr",
            "",
            "```text",
            stderr.strip() or "(empty)",
            "```",
        ]
    )
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return report_path


def main():
    payload = load_payload()
    incident = resolve_host_context(payload.get("incident", {}))
    playbook_path = payload.get("playbook_path", "")
    signature = payload.get("signature", "")
    reused = bool(payload.get("reused"))

    os.makedirs(RUNTIME_DIR, exist_ok=True)
    os.makedirs(REPORT_DIR, exist_ok=True)

    exec_id = sanitize_name(f"{incident.get('event_id', 'event')}-{signature}-{int(datetime.now().timestamp())}")
    target_host = parse_host(incident)
    ssh_user = incident.get("ssh_user") or incident.get("ansible_user") or os.environ.get("DEFAULT_ANSIBLE_USER", "root")
    ssh_password = incident.get("ssh_password") or incident.get("ansible_password") or os.environ.get("DEFAULT_ANSIBLE_PASSWORD", "")
    ssh_port = incident.get("ssh_port") or incident.get("ansible_port") or os.environ.get("DEFAULT_ANSIBLE_PORT", "22")
    one_attempt = bool(incident.get("one_attempt") or incident.get("inventory_host", {}).get("one_attempt"))

    if not playbook_path or not os.path.exists(playbook_path):
        raise SystemExit("Playbook path does not exist")

    failure_reason = ""
    try:
        inventory_path = write_inventory(exec_id, incident, target_host, ssh_user, ssh_password, ssh_port)
    except ValueError as exc:
        inventory_path = os.path.join(RUNTIME_DIR, f"{exec_id}-inventory.ini")
        rc = 99
        stdout = ""
        stderr = str(exc)
        failure_reason = "missing_target_host"
        report_path = write_report(exec_id, incident, "ansible-playbook", rc, stdout, stderr, playbook_path, inventory_path, reused, failure_reason)
        print(
            json.dumps(
                {
                    "incident": incident,
                    "signature": signature,
                    "reused": reused,
                    "playbook_path": playbook_path,
                    "status": "failed",
                    "failure_reason": failure_reason,
                    "return_code": rc,
                    "report_path": report_path,
                },
                ensure_ascii=False,
            )
        )
        return

    vars_path = write_vars(exec_id, incident)
    forks = "1" if one_attempt else "5"
    command = f"ANSIBLE_HOST_KEY_CHECKING=False ansible-playbook -f {forks} -i {inventory_path} {playbook_path} -e @{vars_path}"
    proc = subprocess.run(command, shell=True, text=True, capture_output=True)
    report_path = write_report(
        exec_id,
        incident,
        command,
        proc.returncode,
        proc.stdout,
        proc.stderr,
        playbook_path,
        inventory_path,
        reused,
    )
    success = proc.returncode == 0
    update_index(signature, success)
    print(
        json.dumps(
        {
            "incident": incident,
            "signature": signature,
            "reused": reused,
            "playbook_path": playbook_path,
            "status": "success" if success else "failed",
            "return_code": proc.returncode,
            "report_path": report_path,
            "stdout": proc.stdout[-4000:],
            "stderr": proc.stderr[-4000:],
            "target_host": target_host,
            "inventory_path": inventory_path,
            "one_attempt": one_attempt,
        },
        ensure_ascii=False,
    )
    )


if __name__ == "__main__":
    main()
