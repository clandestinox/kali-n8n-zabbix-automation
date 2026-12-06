#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import requests

try:
    import winrm
except Exception:  # pragma: no cover - optional dependency on non-Windows hosts
    winrm = None

from inventory import host_entries, resolve_host_context


BASE_DIR = Path(__file__).resolve().parents[1]
HOST_INVENTORY = BASE_DIR / "config" / "host_inventory.json"

ZABBIX_API_URL = os.environ.get("ZABBIX_API_URL", "http://172.40.10.23:8081/api_jsonrpc.php")
ZABBIX_USER = os.environ.get("ZABBIX_USER", "Admin")
ZABBIX_PASS = os.environ.get("ZABBIX_PASS", "zabbix")
ZABBIX_SERVER_IP = os.environ.get("ZABBIX_SERVER_IP", "172.40.10.23")
ZABBIX_SERVER_CONTAINER = os.environ.get("ZABBIX_SERVER_CONTAINER", "restored_project-zabbix-server-1")
ZABBIX_AGENT_PORT = int(os.environ.get("ZABBIX_AGENT_PORT", "10050"))
REMOTE_CONTROL_HOST = os.environ.get("REMOTE_CONTROL_HOST", "172.40.10.23")
REMOTE_CONTROL_USER = os.environ.get("REMOTE_CONTROL_USER", "root")
REMOTE_CONTROL_PASSWORD = os.environ.get("REMOTE_CONTROL_PASSWORD", "Eqlhlpg4")


def run(cmd, timeout=120, input_text=None):
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def zabbix_api(method, params, auth=None):
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    headers = {"Content-Type": "application/json-rpc"}
    if auth:
        headers["Authorization"] = f"Bearer {auth}"
    response = requests.post(ZABBIX_API_URL, json=payload, headers=headers, timeout=60)
    response.raise_for_status()
    data = response.json()
    if "error" in data:
        raise RuntimeError(f"zabbix_api_error:{data['error']}")
    return data


def login():
    return zabbix_api("user.login", {"username": ZABBIX_USER, "password": ZABBIX_PASS})["result"]


def ensure_hostgroup(auth, name):
    existing = zabbix_api(
        "hostgroup.get",
        {"output": ["groupid", "name"], "filter": {"name": [name]}},
        auth,
    )["result"]
    if existing:
        return existing[0]["groupid"]
    created = zabbix_api("hostgroup.create", {"name": name}, auth)["result"]
    return created["groupids"][0]


def resolve_template_ids(auth, platform):
    candidate_names = []
    if platform == "windows":
        candidate_names = [
            "Windows by Zabbix agent",
            "Windows by Zabbix agent active",
            "Template OS Windows by Zabbix agent",
            "Template OS Windows by Zabbix agent active",
        ]
    else:
        candidate_names = [
            "Linux by Zabbix agent",
            "Linux by Zabbix agent active",
            "Template OS Linux by Zabbix agent",
            "Template OS Linux by Zabbix agent active",
        ]

    for name in candidate_names:
        resp = zabbix_api(
            "template.get",
            {"output": ["templateid", "host"], "filter": {"host": [name]}},
            auth,
        )["result"]
        if resp:
            return [resp[0]["templateid"]]
    return []


def get_host(auth, name):
    resp = zabbix_api(
        "host.get",
        {
            "output": ["hostid", "host", "name", "status"],
            "selectInterfaces": ["interfaceid", "ip", "dns", "port", "useip", "type"],
            "filter": {"host": [name]},
        },
        auth,
    )["result"]
    return resp[0] if resp else None


def upsert_host(auth, host_ctx):
    host_name = host_ctx.get("name") or host_ctx.get("host") or host_ctx.get("ip")
    host_ip = host_ctx.get("ip") or host_ctx.get("host_ip") or host_ctx.get("ansible_host")
    platform = str(host_ctx.get("platform", "linux")).lower()
    group_name = host_ctx.get("group") or host_ctx.get("hostgroup") or "support"
    zabbix_agent_port = int(host_ctx.get("zabbix_agent_port") or ZABBIX_AGENT_PORT)
    template_ids = resolve_template_ids(auth, platform)
    groupid = ensure_hostgroup(auth, group_name)
    existing = get_host(auth, host_name)
    host_payload = {
        "host": host_name,
        "name": host_name,
        "status": 0,
        "groups": [{"groupid": groupid}],
    }
    if template_ids:
        host_payload["templates"] = [{"templateid": tid} for tid in template_ids]

    if existing:
        host_payload["hostid"] = existing["hostid"]
        result = zabbix_api("host.update", host_payload, auth)["result"]
        action = "updated"
    else:
        host_payload["interfaces"] = [
            {
                "type": 1,
                "main": 1,
                "useip": 1,
                "ip": host_ip,
                "dns": "",
                "port": str(zabbix_agent_port),
            }
        ]
        result = zabbix_api("host.create", host_payload, auth)["result"]
        action = "created"

    return {
        "action": action,
        "host": host_name,
        "host_ip": host_ip,
        "hostid": (result.get("hostids") or [existing["hostid"] if existing else None])[0],
        "group": group_name,
        "platform": platform,
        "templates": template_ids,
        "port": zabbix_agent_port,
    }


def verify_from_zabbix_server(host_ip, port=10050):
    cmd = [
        "sshpass",
        "-p",
        REMOTE_CONTROL_PASSWORD,
        "ssh",
        "-p",
        "22",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        f"{REMOTE_CONTROL_USER}@{REMOTE_CONTROL_HOST}",
        (
            "docker exec "
            f"{ZABBIX_SERVER_CONTAINER} "
            f"zabbix_get -s {host_ip} -p {port} -k agent.ping"
        ),
    ]
    result = run(cmd, timeout=180)
    return {
        "ok": result["returncode"] == 0 and "1" in (result["stdout"] or "").strip(),
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }


def linux_repoint(host_ctx):
    host = host_ctx.get("ip") or host_ctx.get("host_ip") or host_ctx.get("ansible_host")
    port = int(host_ctx.get("ssh_port") or host_ctx.get("ansible_port") or 22)
    user = host_ctx.get("ssh_user") or "root"
    password = host_ctx.get("ssh_password") or ""
    if not host or not password:
        return {"returncode": 1, "stdout": "", "stderr": "missing ssh credentials"}

    remote_script = f"""
set -euo pipefail
if systemctl list-unit-files | grep -q '^zabbix-agent2\\.service'; then
  CONF=/etc/zabbix/zabbix_agent2.conf
  SERVICE=zabbix-agent2
elif systemctl list-unit-files | grep -q '^zabbix-agent\\.service'; then
  CONF=/etc/zabbix/zabbix_agentd.conf
  SERVICE=zabbix-agent
else
  if [ -f /etc/zabbix/zabbix_agent2.conf ]; then
    CONF=/etc/zabbix/zabbix_agent2.conf
    SERVICE=zabbix-agent2
  elif [ -f /etc/zabbix/zabbix_agentd.conf ]; then
    CONF=/etc/zabbix/zabbix_agentd.conf
    SERVICE=zabbix-agent
  else
    echo "zabbix agent service/config not found"
    exit 2
  fi
fi

touch "$CONF"
set_value() {{
  key="$1"
  value="$2"
  if grep -qE "^[#[:space:]]*${{key}}=" "$CONF"; then
    sed -i -E "s#^[#[:space:]]*${{key}}=.*#${{key}}=${{value}}#" "$CONF"
  elif grep -qE "^${{key}}=" "$CONF"; then
    sed -i -E "s#^${{key}}=.*#${{key}}=${{value}}#" "$CONF"
  else
    printf '%s=%s\\n' "$key" "$value" >> "$CONF"
  fi
}}

set_value Server {ZABBIX_SERVER_IP}
set_value ServerActive {ZABBIX_SERVER_IP}
set_value Hostname "$(hostname -f 2>/dev/null || hostname)"
set_value HostnameItem system.hostname
set_value RefreshActiveChecks 120

systemctl enable "$SERVICE" >/dev/null 2>&1 || true
systemctl restart "$SERVICE"
systemctl is-active "$SERVICE"
"""
    cmd = [
        "sshpass",
        "-p",
        password,
        "ssh",
        "-p",
        str(port),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=15",
        f"{user}@{host}",
        "bash -s",
    ]
    return run(cmd, timeout=600, input_text=remote_script)


def windows_repoint(host_ctx):
    if winrm is None:
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": "pywinrm not installed in this environment",
        }

    host = host_ctx.get("ip") or host_ctx.get("ansible_host")
    user = host_ctx.get("winrm_user") or host_ctx.get("ansible_user")
    password = host_ctx.get("winrm_password") or host_ctx.get("ansible_password")
    port = int(host_ctx.get("winrm_port") or host_ctx.get("ansible_port") or 5985)
    scheme = host_ctx.get("winrm_scheme") or "http"
    transport = host_ctx.get("winrm_transport") or "ntlm"
    validation = host_ctx.get("winrm_server_cert_validation") or "ignore"
    if not host or not user or not password:
        return {"returncode": 1, "stdout": "", "stderr": "missing winrm credentials"}

    target = f"{scheme}://{host}:{port}/wsman"
    session = winrm.Session(
        target,
        auth=(user, password),
        transport=transport,
        server_cert_validation=validation,
        read_timeout_sec=240,
        operation_timeout_sec=120,
    )
    script = f"""
$ErrorActionPreference = 'Stop'
$server = '{ZABBIX_SERVER_IP}'
$port = {int(host_ctx.get('zabbix_agent_port') or ZABBIX_AGENT_PORT)}
$service = $null
try {{
  $service = Get-Service -Name 'Zabbix Agent 2' -ErrorAction SilentlyContinue
}} catch {{}}
if (-not $service) {{
  try {{
    $service = Get-Service -Name 'Zabbix Agent' -ErrorAction SilentlyContinue
  }} catch {{}}
}}
if (-not $service) {{
  $service = Get-Service | Where-Object {{ $_.Name -match '^Zabbix Agent' -or $_.DisplayName -match '^Zabbix Agent' }} | Select-Object -First 1
}}
if (-not $service) {{
  throw 'Zabbix service not found'
}}

if ($service.Name -match '2$') {{
  $candidatePaths = @(
    'C:\\Program Files\\Zabbix Agent 2\\zabbix_agent2.conf',
    'C:\\Program Files\\Zabbix Agent 2\\conf\\zabbix_agent2.conf'
  )
}} else {{
  $candidatePaths = @(
    'C:\\Program Files\\Zabbix Agent\\zabbix_agentd.conf',
    'C:\\Program Files\\Zabbix Agent\\conf\\zabbix_agentd.conf'
  )
}}
$config = $null
foreach ($path in $candidatePaths) {{
  if (Test-Path $path) {{ $config = $path; break }}
}}
if (-not $config) {{
  throw 'Zabbix agent configuration file not found'
}}
$lines = Get-Content -Path $config -ErrorAction Stop
$replacements = @{{
  'Server' = $server
  'ServerActive' = $server
  'Hostname' = '{host_ctx.get('name') or host}'
  'ListenPort' = $port
  'HostnameItem' = 'system.hostname'
}}
foreach ($key in $replacements.Keys) {{
  $pattern = '^[#\\s]*' + [regex]::Escape($key) + '='
  $value = $replacements[$key]
  if ($lines -match $pattern) {{
    $lines = $lines | ForEach-Object {{
      if ($_ -match $pattern) {{
        '{0}={1}' -f $key, $value
      }} else {{
        $_
      }}
    }}
  }} else {{
    $lines += ('{0}={1}' -f $key, $value)
  }}
}}
Set-Content -Path $config -Value $lines -Encoding ASCII
Restart-Service -Name $service.Name -Force
Start-Sleep -Seconds 5
$status = (Get-Service -Name $service.Name).Status.ToString()
[PSCustomObject]@{{ config = $config; service = $service.Name; status = $status }} | ConvertTo-Json -Compress
"""
    result = session.run_ps(script)
    stdout = result.std_out.decode("utf-8", errors="ignore")
    stderr = result.std_err.decode("utf-8", errors="ignore")
    return {
        "returncode": 0 if result.status_code == 0 else result.status_code,
        "stdout": stdout,
        "stderr": stderr,
    }


def main():
    parser = argparse.ArgumentParser(description="Sync inventory hosts to Zabbix and repoint agents")
    parser.add_argument("--only", help="Comma-separated list of host IPs or names to process")
    parser.add_argument("--start-after", dest="start_after", help="Skip hosts until after this host/IP is encountered")
    parser.add_argument("--dry-run", action="store_true", help="Only create/update hosts in Zabbix, skip repoint/verify")
    args = parser.parse_args()

    only = None
    if args.only:
        only = {item.strip() for item in args.only.split(",") if item.strip()}

    start_after_seen = args.start_after is None
    auth = login()
    results = []
    for entry in host_entries():
        candidate_names = {
            str(entry.get("ip") or "").strip(),
            str(entry.get("name") or "").strip(),
        }
        candidate_names.update({str(alias).strip() for alias in entry.get("aliases", []) or []})
        if not start_after_seen:
            if args.start_after in candidate_names:
                start_after_seen = True
            continue
        if only and not (candidate_names & only):
            continue
        if not entry.get("ip"):
            results.append({"host": entry.get("name"), "skip": True, "reason": "missing_ip"})
            print(json.dumps(results[-1], ensure_ascii=False), flush=True)
            continue
        host_ctx = resolve_host_context(entry)
        platform = str(host_ctx.get("platform", "linux")).lower()
        host_result = {
            "host": host_ctx.get("ip"),
            "name": host_ctx.get("name"),
            "platform": platform,
            "group": host_ctx.get("group") or host_ctx.get("hostgroup"),
            "one_attempt": bool(host_ctx.get("one_attempt")),
        }
        try:
            zbx = upsert_host(auth, host_ctx)
            host_result["zabbix"] = zbx
        except Exception as exc:
            host_result["zabbix"] = {"ok": False, "error": str(exc)}
            results.append(host_result)
            print(json.dumps(host_result, ensure_ascii=False), flush=True)
            continue

        if args.dry_run:
            host_result["dry_run"] = True
            results.append(host_result)
            print(json.dumps(host_result, ensure_ascii=False), flush=True)
            continue

        if platform == "windows":
            repoint = windows_repoint(host_ctx)
        else:
            repoint = linux_repoint(host_ctx)
        host_result["repoint"] = repoint

        verification = verify_from_zabbix_server(host_ctx.get("ip"), int(host_ctx.get("zabbix_agent_port") or ZABBIX_AGENT_PORT))
        host_result["verification"] = verification
        host_result["ok"] = (
            host_result["zabbix"].get("hostid") is not None
            and repoint.get("returncode") == 0
            and verification.get("ok")
        )
        results.append(host_result)
        print(json.dumps(host_result, ensure_ascii=False), flush=True)

    summary = {
        "ok": all(item.get("ok", False) for item in results if not item.get("skip")),
        "count": len(results),
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
