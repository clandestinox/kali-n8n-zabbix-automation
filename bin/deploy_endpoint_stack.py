#!/usr/bin/env python3
import json
import os
import shutil
import subprocess
import sys
import argparse
from pathlib import Path

from inventory import host_entries, resolve_host_context


BASE_DIR = Path(__file__).resolve().parents[1]
REPORT_DIR = BASE_DIR / "state" / "deploy_reports"
REMOTE_TMP = "/tmp/unifix_endpoint_deploy"
CLAMAV_DEBIAN = BASE_DIR.parent / "work" / "clamav_deploy" / "clamav_realtime_setup.sh"
CLAMAV_RHEL = BASE_DIR.parent / "work" / "clamav_deploy" / "clamav_realtime_watch_rhel.sh"


def run(cmd, timeout=None, **kwargs):
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, **kwargs)
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": (exc.stderr or "") + "\nTIMEOUT",
            "timed_out": True,
        }


def detect_os(host, port, user, password):
    probe = run(
        [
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
            "ConnectTimeout=12",
            f"{user}@{host}",
            "source /etc/os-release >/dev/null 2>&1; printf '%s|%s|%s' \"$ID\" \"$VERSION_ID\" \"$ID_LIKE\"",
        ],
        timeout=120,
    )
    if probe["returncode"] != 0:
        return None, probe
    parts = probe["stdout"].strip().split("|")
    while len(parts) < 3:
        parts.append("")
    return {"id": parts[0], "version": parts[1], "like": parts[2]}, probe


def choose_clamav_script(os_info):
    if not os_info:
        return None
    os_id = (os_info.get("id") or "").lower()
    os_like = (os_info.get("like") or "").lower()
    if any(token in os_id or token in os_like for token in ("rhel", "centos", "rocky", "almalinux", "ol", "fedora")):
        return CLAMAV_RHEL
    return CLAMAV_DEBIAN


def remote_exec(host, port, user, password, script):
    return run(
        [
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
        ],
        input=script,
        timeout=1200,
    )


def sync_and_run_script(host, port, user, password, local_script, remote_name, env=""):
    remote_dir = f"{REMOTE_TMP}/{remote_name}"
    mkdir = remote_exec(host, port, user, password, f"mkdir -p {REMOTE_TMP}")
    if mkdir["returncode"] != 0:
        return mkdir
    scp = run(
        [
            "sshpass",
            "-p",
            password,
            "scp",
            "-P",
            str(port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            str(local_script),
            f"{user}@{host}:{remote_dir}",
        ],
        timeout=600,
    )
    if scp["returncode"] != 0:
        return scp
    chmod = remote_exec(host, port, user, password, f"chmod 755 {remote_dir}")
    if chmod["returncode"] != 0:
        return chmod
    if env:
        return remote_exec(host, port, user, password, f"{env} {remote_dir}")
    return remote_exec(host, port, user, password, f"{remote_dir}")


def install_zabbix(host_ctx, os_info):
    host = host_ctx.get("ip") or host_ctx.get("host_ip") or host_ctx.get("ansible_host")
    port = int(host_ctx.get("ssh_port") or host_ctx.get("ansible_port") or 22)
    user = host_ctx.get("ssh_user") or "root"
    password = host_ctx.get("ssh_password") or ""

    if not host or not password:
        return {"ok": False, "step": "zabbix", "host": host, "reason": "missing host or password"}

    os_id = (os_info or {}).get("id", "").lower()
    os_like = (os_info or {}).get("like", "").lower()
    os_version = (os_info or {}).get("version", "").split(".")[0]
    commands = []

    if any(token in os_id or token in os_like for token in ("debian", "ubuntu")):
        release_pkg = "ubuntu" if "ubuntu" in os_id or "ubuntu" in os_like else "debian"
        if release_pkg == "debian":
            release_url = f"https://repo.zabbix.com/zabbix/7.4/release/debian/pool/main/z/zabbix-release/zabbix-release_latest+debian{os_version}_all.deb"
        else:
            release_url = f"https://repo.zabbix.com/zabbix/7.4/release/ubuntu/pool/main/z/zabbix-release/zabbix-release_latest+ubuntu{os_version}_all.deb"
        commands = [
            "export DEBIAN_FRONTEND=noninteractive",
            "mkdir -p /etc/zabbix/zabbix_agentd.conf.d /etc/zabbix/zabbix_agent2.conf.d",
            "if [ -d /etc/apt ]; then find /etc/apt -type f \\( -name '*.list' -o -name '*.sources' \\) -exec sed -i '/bullseye-backports/s/^/# disabled by deploy script /' {} + 2>/dev/null || true; fi",
            "apt-get update -y || true",
            "apt-get -y install wget ca-certificates || true",
            f"tmp_pkg=/tmp/zabbix-release-{release_pkg}.deb",
            f"wget -qO \"$tmp_pkg\" \"{release_url}\" || true",
            "if [ -s \"$tmp_pkg\" ]; then dpkg -i \"$tmp_pkg\" || apt-get -y -f install; fi",
            "apt-get update -y || true",
            "if dpkg -s zabbix-agent >/dev/null 2>&1; then apt-get -y purge zabbix-agent || true; fi",
            "apt-get -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef -y install zabbix-agent2 || apt-get -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef -y install zabbix-agent",
        ]
    elif any(token in os_id or token in os_like for token in ("rhel", "centos", "rocky", "almalinux", "fedora", "ol")):
        major = os_version or "9"
        major = major.split(".")[0]
        release_url = f"https://repo.zabbix.com/zabbix/7.4/release/rhel/{major}/noarch/zabbix-release-latest.el{major}.noarch.rpm"
        commands = [
            "dnf -y install wget ca-certificates || true",
            "mkdir -p /etc/zabbix/zabbix_agentd.conf.d /etc/zabbix/zabbix_agent2.conf.d",
            f"rpm -Uvh --quiet {release_url} || true",
            "dnf clean all || true",
            "dnf -y install zabbix-agent2 || dnf -y install zabbix-agent",
        ]
    else:
        return {"ok": False, "step": "zabbix", "host": host, "reason": f"unsupported_os:{os_id}"}

    remote_script = "\n".join(
        [
            "set -euo pipefail",
            *commands,
            r"""
if systemctl list-unit-files | grep -q '^zabbix-agent2\.service'; then
  CONF=/etc/zabbix/zabbix_agent2.conf
  SERVICE=zabbix-agent2
elif systemctl list-unit-files | grep -q '^zabbix-agent\.service'; then
  CONF=/etc/zabbix/zabbix_agentd.conf
  SERVICE=zabbix-agent
else
  if [ -f /etc/zabbix/zabbix_agent2.conf ]; then
    CONF=/etc/zabbix/zabbix_agent2.conf
    SERVICE=zabbix-agent2
  else
    CONF=/etc/zabbix/zabbix_agentd.conf
    SERVICE=zabbix-agent
  fi
fi

touch "$CONF"
set_value() {
  key="$1"
  value="$2"
  if grep -qE "^[#[:space:]]*${key}=" "$CONF"; then
    sed -i -E "s#^[#[:space:]]*${key}=.*#${key}=${value}#" "$CONF"
  elif grep -qE "^${key}=" "$CONF"; then
    sed -i -E "s#^${key}=.*#${key}=${value}#" "$CONF"
  else
    printf '%s=%s\n' "$key" "$value" >> "$CONF"
  fi
}

set_value Server 172.40.10.23
set_value ServerActive 172.40.10.23
set_value Hostname "$(hostname -f 2>/dev/null || hostname)"
set_value HostnameItem system.hostname
set_value RefreshActiveChecks 120

systemctl enable "$SERVICE" >/dev/null 2>&1 || true
systemctl restart "$SERVICE"
systemctl is-active "$SERVICE"
""",
        ]
    )
    result = remote_exec(host, port, user, password, remote_script)
    return {
        "ok": result["returncode"] == 0,
        "step": "zabbix",
        "host": host,
        "service": "zabbix-agent2|zabbix-agent",
        "os": os_info,
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }


def install_clamav(host_ctx, os_info):
    host = host_ctx.get("ip") or host_ctx.get("host_ip") or host_ctx.get("ansible_host")
    port = int(host_ctx.get("ssh_port") or host_ctx.get("ansible_port") or 22)
    user = host_ctx.get("ssh_user") or "root"
    password = host_ctx.get("ssh_password") or ""
    if not host or not password:
        return {"ok": False, "step": "clamav", "host": host, "reason": "missing host or password"}

    script = choose_clamav_script(os_info)
    if not script or not script.exists():
        return {"ok": False, "step": "clamav", "host": host, "reason": "missing clamav script"}

    role = "core" if host_ctx.get("role") == "core" else "generic"
    result = sync_and_run_script(
        host,
        port,
        user,
        password,
        script,
        script.name,
        env=f"HOST_ROLE={role}",
    )
    return {
        "ok": result["returncode"] == 0,
        "step": "clamav",
        "host": host,
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }


def main():
    parser = argparse.ArgumentParser(description="Deploy Zabbix agent and ClamAV across inventory hosts")
    parser.add_argument("--only", help="Comma-separated list of host IPs or names to process")
    parser.add_argument("--start-after", dest="start_after", help="Skip hosts until after this host/IP is encountered")
    args = parser.parse_args()

    only = None
    if args.only:
        only = {item.strip() for item in args.only.split(",") if item.strip()}

    start_after_seen = args.start_after is None
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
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
        if entry.get("platform") in {"freebsd", "windows"}:
            results.append({
                "host": entry.get("ip") or entry.get("name"),
                "skip": True,
                "reason": f"unsupported_platform:{entry.get('platform')}",
            })
            print(json.dumps(results[-1], ensure_ascii=False), flush=True)
            continue
        if not entry.get("ip"):
            results.append({
                "host": entry.get("name"),
                "skip": True,
                "reason": "missing_ip",
            })
            print(json.dumps(results[-1], ensure_ascii=False), flush=True)
            continue

        host_ctx = resolve_host_context(entry)
        print(json.dumps({"host": host_ctx["ip"], "stage": "probe", "name": host_ctx.get("name")}, ensure_ascii=False), flush=True)
        os_info, probe = detect_os(host_ctx["ip"], int(host_ctx["ssh_port"]), host_ctx["ssh_user"], host_ctx["ssh_password"])
        host_result = {
            "host": host_ctx["ip"],
            "name": host_ctx["name"],
            "os_probe": probe,
            "os": os_info,
        }
        if not os_info:
            host_result.update({"zabbix": {"ok": False, "reason": "os_probe_failed"}, "clamav": {"ok": False, "reason": "os_probe_failed"}})
            results.append(host_result)
            print(json.dumps(host_result, ensure_ascii=False), flush=True)
            continue

        print(json.dumps({"host": host_ctx["ip"], "stage": "zabbix"}, ensure_ascii=False), flush=True)
        zabbix_result = install_zabbix(host_ctx, os_info)
        print(json.dumps({"host": host_ctx["ip"], "stage": "clamav"}, ensure_ascii=False), flush=True)
        clamav_result = install_clamav(host_ctx, os_info)
        host_result["zabbix"] = zabbix_result
        host_result["clamav"] = clamav_result
        results.append(host_result)
        print(json.dumps(host_result, ensure_ascii=False), flush=True)

    report_path = REPORT_DIR / f"endpoint-stack-{int(__import__('time').time())}.json"
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2, ensure_ascii=False)
    print(json.dumps({"ok": True, "report_path": str(report_path), "results": results}, ensure_ascii=False))


if __name__ == "__main__":
    main()
