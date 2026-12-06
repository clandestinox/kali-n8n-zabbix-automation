#!/usr/bin/env python3
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from inventory import host_by_candidate, host_entries


DEFAULT_TOP_N = 5
PFTOP_CMD = "pftop -b -d 1 -o bytes -w 220 {top_n}"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def parse_int_like(value):
    text = str(value or "").strip()
    if not text:
        return 0
    match = re.match(r"^([0-9.]+)([KMGTP]?)$", text, re.IGNORECASE)
    if not match:
        digits = re.sub(r"[^0-9.]", "", text)
        return int(float(digits)) if digits else 0
    number = float(match.group(1))
    suffix = (match.group(2) or "").upper()
    multipliers = {
        "": 1,
        "K": 1024,
        "M": 1024**2,
        "G": 1024**3,
        "T": 1024**4,
        "P": 1024**5,
    }
    return int(number * multipliers.get(suffix, 1))


def normalize_host(host):
    return {
        "name": host.get("name") or host.get("host") or host.get("hostname") or host.get("ip") or "",
        "ip": host.get("ip") or host.get("host_ip") or host.get("address") or "",
        "ssh_user": host.get("ssh_user") or "root",
        "ssh_password": host.get("ssh_password") or "",
        "ssh_port": int(host.get("ssh_port") or 22),
        "platform": host.get("platform") or "",
        "role": host.get("role") or host.get("group") or "",
    }


def resolve_firewalls(payload):
    requested = payload.get("firewalls") or payload.get("firewall") or payload.get("hosts") or []
    resolved = []

    if requested:
        for candidate in requested:
            if isinstance(candidate, dict):
                host = candidate
            else:
                host = host_by_candidate(candidate)
            if host:
                resolved.append(normalize_host(host))
    else:
        for host in host_entries():
            if str(host.get("group") or "").lower() == "firewall":
                resolved.append(normalize_host(host))

    seen = set()
    unique = []
    for host in resolved:
        key = (host["ip"], host["ssh_port"], host["ssh_user"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(host)
    return unique


def run_pftop(host, top_n):
    command = PFTOP_CMD.format(top_n=int(top_n))
    ssh_cmd = [
        "sshpass",
        "-p",
        host["ssh_password"],
        "ssh",
        "-tt",
        "-p",
        str(host["ssh_port"]),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=10",
        f"{host['ssh_user']}@{host['ip']}",
        command,
    ]
    proc = subprocess.run(ssh_cmd, text=True, capture_output=True, timeout=45)
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode, output


def parse_pftop_output(output):
    rows = []
    capture = False
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("PR "):
            capture = True
            continue
        if not capture:
            continue
        if line.startswith("pfTop:") or line.startswith("Connection to ") or line.startswith("** WARNING"):
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        protocol, direction = parts[0], parts[1]
        src = parts[2]
        dest = parts[3]
        state = parts[4]
        age = parts[5]
        exp = parts[6]
        pkts_raw = parts[7]
        bytes_raw = parts[8]
        rows.append(
            {
                "protocol": protocol,
                "direction": direction,
                "src": src,
                "dest": dest,
                "state": state,
                "age": age,
                "exp": exp,
                "pkts": pkts_raw,
                "pkts_value": parse_int_like(pkts_raw),
                "bytes": bytes_raw,
                "bytes_value": parse_int_like(bytes_raw),
            }
        )
    return rows


def collect_firewall(host, top_n):
    started_at = now_iso()
    try:
        code, output = run_pftop(host, top_n)
        if code != 0:
            return {
                "ok": False,
                "firewall": host["name"],
                "host": host["ip"],
                "top_n": top_n,
                "started_at": started_at,
                "finished_at": now_iso(),
                "error": f"pftop_exit_{code}",
                "raw": output[:4000],
                "rows": [],
            }
        rows = parse_pftop_output(output)
        return {
            "ok": True,
            "firewall": host["name"],
            "host": host["ip"],
            "top_n": top_n,
            "started_at": started_at,
            "finished_at": now_iso(),
            "rows": rows[:top_n],
            "row_count": len(rows),
        }
    except Exception as exc:
        return {
            "ok": False,
            "firewall": host["name"],
            "host": host["ip"],
            "top_n": top_n,
            "started_at": started_at,
            "finished_at": now_iso(),
            "error": str(exc),
            "rows": [],
        }


def main():
    payload = {}
    raw = sys.stdin.read().strip()
    if raw:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {}

    top_n = int(payload.get("top_n") or payload.get("limit") or DEFAULT_TOP_N)
    if top_n <= 0:
        top_n = DEFAULT_TOP_N

    firewalls = resolve_firewalls(payload)
    with ThreadPoolExecutor(max_workers=max(1, len(firewalls))) as executor:
        futures = {executor.submit(collect_firewall, host, top_n): host for host in firewalls}
        per_firewall = []
        for future in as_completed(futures):
            per_firewall.append(future.result())

    all_rows = []
    for entry in per_firewall:
        if not entry.get("ok"):
            continue
        for row in entry.get("rows", []):
            row = dict(row)
            row["firewall"] = entry["firewall"]
            row["firewall_ip"] = entry["host"]
            all_rows.append(row)

    all_rows.sort(key=lambda item: item.get("bytes_value", 0), reverse=True)
    global_top = all_rows[:top_n]
    summary = {
        "firewalls_total": len(firewalls),
        "firewalls_ok": sum(1 for item in per_firewall if item.get("ok")),
        "rows_total": len(all_rows),
        "top_n": top_n,
    }
    result = {
        "ok": True,
        "generated_at": now_iso(),
        "summary": summary,
        "per_firewall": per_firewall,
        "top5": global_top,
        "grafana_table": global_top,
    }
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
