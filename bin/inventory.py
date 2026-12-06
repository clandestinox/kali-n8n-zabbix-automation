#!/usr/bin/env python3
import json
import os
import re
from pathlib import Path


LOCAL_INVENTORY = Path(__file__).resolve().parents[1] / "config" / "host_inventory.json"
REMOTE_INVENTORY = Path("/automation/config/host_inventory.json")


def _candidate_paths():
    for path in (REMOTE_INVENTORY, LOCAL_INVENTORY):
        if path.exists():
            yield path


def load_inventory():
    for path in _candidate_paths():
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    return {"defaults": {}, "groups": {}, "hosts": []}


def _normalize(value):
    return re.sub(r"\s+", "", str(value or "").strip().lower())


def _hostname_tokens(value):
    normalized = _normalize(value)
    if not normalized:
        return set()
    tokens = {normalized}
    for item in re.split(r"[\s,;|/]+", normalized):
        if item:
            tokens.add(item)
    return tokens


def host_entries():
    inv = load_inventory()
    return inv.get("hosts", [])


def host_by_candidate(candidate):
    candidate = str(candidate or "").strip()
    if not candidate:
        return None
    normalized = _normalize(candidate)
    for host in host_entries():
        names = {
            _normalize(host.get("name")),
            _normalize(host.get("ip")),
            _normalize(host.get("host")),
            _normalize(host.get("hostname")),
        }
        names.update(_hostname_tokens(host.get("name")))
        names.update(_hostname_tokens(host.get("ip")))
        for alias in host.get("aliases", []) or []:
            names.add(_normalize(alias))
            names.update(_hostname_tokens(alias))
        if normalized in names:
            return host
    return None


def resolve_host_context(incident):
    inv = load_inventory()
    defaults = inv.get("defaults", {})
    resolved = dict(incident or {})

    candidates = [
        resolved.get("host_ip"),
        resolved.get("ansible_host"),
        resolved.get("host"),
        resolved.get("agent", {}).get("ip"),
        resolved.get("agent", {}).get("name"),
        resolved.get("name"),
    ]
    host_entry = None
    for candidate in candidates:
        host_entry = host_by_candidate(candidate)
        if host_entry:
            break

    group_name = (
        resolved.get("hostgroup")
        or resolved.get("service_group")
        or (host_entry or {}).get("group")
        or "default"
    )
    group_entry = inv.get("groups", {}).get(group_name, {})

    merged = {
        **resolved,
        "hostgroup": group_name,
        "service_group": resolved.get("service_group") or group_name,
        "inventory_source": "host_inventory.json" if host_entry else "defaults",
        "inventory_host": host_entry or {},
    }

    merged.setdefault("ssh_user", (host_entry or {}).get("ssh_user") or defaults.get("ssh_user") or "root")
    merged.setdefault("ssh_password", (host_entry or {}).get("ssh_password") or defaults.get("ssh_password") or "")
    merged.setdefault("ssh_port", (host_entry or {}).get("ssh_port") or defaults.get("ssh_port") or 22)
    merged.setdefault("ansible_user", (host_entry or {}).get("ansible_user") or merged["ssh_user"])
    merged.setdefault("ansible_password", (host_entry or {}).get("ansible_password") or merged["ssh_password"])
    merged.setdefault("ansible_port", (host_entry or {}).get("ansible_port") or merged["ssh_port"])
    merged.setdefault("zabbix_server", defaults.get("zabbix_server", "172.40.10.23"))
    merged.setdefault("zabbix_agent_port", defaults.get("zabbix_agent_port", 10050))
    merged.setdefault("wazuh_manager", defaults.get("wazuh_manager", "172.40.10.22"))
    merged.setdefault("clamav_enabled", defaults.get("clamav_enabled", True))
    merged.setdefault("wazuh_enabled", defaults.get("wazuh_enabled", True))
    merged.setdefault("tags", list(dict.fromkeys((host_entry or {}).get("services", []) + group_entry.get("tags", []))))
    merged.setdefault("role", (host_entry or {}).get("role") or group_entry.get("role") or "generic")
    merged.setdefault(
        "connection_mode",
        (host_entry or {}).get("connection_mode")
        or ("winrm" if str((host_entry or {}).get("platform", "")).lower() == "windows" else "ssh"),
    )
    merged.setdefault("one_attempt", bool((host_entry or {}).get("one_attempt", False)))
    merged.setdefault("winrm_user", (host_entry or {}).get("winrm_user") or merged.get("ansible_user"))
    merged.setdefault("winrm_password", (host_entry or {}).get("winrm_password") or merged.get("ansible_password"))
    merged.setdefault("winrm_port", (host_entry or {}).get("winrm_port") or 5985)
    merged.setdefault("winrm_scheme", (host_entry or {}).get("winrm_scheme") or "http")
    merged.setdefault("winrm_transport", (host_entry or {}).get("winrm_transport") or "ntlm")
    merged.setdefault("winrm_server_cert_validation", (host_entry or {}).get("winrm_server_cert_validation") or "ignore")

    if host_entry:
        merged["host"] = host_entry.get("name") or merged.get("host")
        merged["host_ip"] = host_entry.get("ip") or merged.get("host_ip")
        merged["ansible_host"] = host_entry.get("ip") or merged.get("ansible_host")
        merged["target_host"] = host_entry.get("ip") or merged.get("target_host")
        merged["host_aliases"] = host_entry.get("aliases", [])
        merged["host_status"] = host_entry.get("status", {})
        merged["connection_mode"] = host_entry.get("connection_mode") or merged["connection_mode"]
        merged["one_attempt"] = bool(host_entry.get("one_attempt", merged["one_attempt"]))
        if merged["connection_mode"] == "winrm":
            merged["ansible_connection"] = "winrm"
            merged["ansible_user"] = host_entry.get("ansible_user") or host_entry.get("winrm_user") or merged["ansible_user"]
            merged["ansible_password"] = host_entry.get("ansible_password") or host_entry.get("winrm_password") or merged["ansible_password"]
            merged["ansible_port"] = host_entry.get("ansible_port") or host_entry.get("winrm_port") or merged["ansible_port"]
            merged["ansible_winrm_transport"] = host_entry.get("ansible_winrm_transport") or host_entry.get("winrm_transport") or merged["winrm_transport"]
            merged["ansible_winrm_scheme"] = host_entry.get("ansible_winrm_scheme") or host_entry.get("winrm_scheme") or merged["winrm_scheme"]
            merged["ansible_winrm_server_cert_validation"] = host_entry.get("ansible_winrm_server_cert_validation") or host_entry.get("winrm_server_cert_validation") or merged["winrm_server_cert_validation"]

    return merged
