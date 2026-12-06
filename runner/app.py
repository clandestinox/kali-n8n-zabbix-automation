#!/usr/bin/env python3
import json
import os
import subprocess
from datetime import datetime, timezone, timedelta
import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
NOTIFICATION_INDEX = "/automation/state/incident_notifications.json"
ENV_PATHS = ("/automation/config/automation.env",)
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_OPENROUTER_MODEL_POOL = [
    "nvidia/nemotron-3-super-120b-a12b:free",
    "openai/gpt-oss-120b:free",
    "deepseek/deepseek-v4-flash:free",
    "poolside/laguna-m.1:free",
    "z-ai/glm-4.5-air:free",
    "google/gemma-4-31b-it:free",
    "openrouter/free",
]
MODEL_POOLS = {
    "analysis": [
        "nvidia/nemotron-3-super-120b-a12b:free",
        "openai/gpt-oss-120b:free",
        "z-ai/glm-4.5-air:free",
        "deepseek/deepseek-v4-flash:free",
        "google/gemma-4-31b-it:free",
        "openrouter/free",
    ],
    "disk": [
        "deepseek/deepseek-v4-flash:free",
        "nvidia/nemotron-3-super-120b-a12b:free",
        "openai/gpt-oss-120b:free",
        "poolside/laguna-m.1:free",
        "z-ai/glm-4.5-air:free",
        "openrouter/free",
    ],
    "memory": [
        "openai/gpt-oss-120b:free",
        "nvidia/nemotron-3-super-120b-a12b:free",
        "z-ai/glm-4.5-air:free",
        "deepseek/deepseek-v4-flash:free",
        "google/gemma-4-31b-it:free",
        "openrouter/free",
    ],
    "cpu": [
        "openai/gpt-oss-120b:free",
        "nvidia/nemotron-3-super-120b-a12b:free",
        "deepseek/deepseek-v4-flash:free",
        "z-ai/glm-4.5-air:free",
        "google/gemma-4-31b-it:free",
        "openrouter/free",
    ],
    "service": [
        "poolside/laguna-m.1:free",
        "nvidia/nemotron-3-super-120b-a12b:free",
        "openai/gpt-oss-120b:free",
        "deepseek/deepseek-v4-flash:free",
        "z-ai/glm-4.5-air:free",
        "openrouter/free",
    ],
    "certificate": [
        "google/gemma-4-31b-it:free",
        "openai/gpt-oss-120b:free",
        "nvidia/nemotron-3-super-120b-a12b:free",
        "z-ai/glm-4.5-air:free",
        "openrouter/free",
    ],
    "general": DEFAULT_OPENROUTER_MODEL_POOL,
}


def load_env_file():
    for path in ENV_PATHS:
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if not key:
                    continue
                current = os.environ.get(key)
                if current is None or current == "":
                    os.environ[key] = value
        break


load_env_file()


def parse_model_pool(value):
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def fallback_analysis(incident, warning="OPENROUTER_API_KEY not configured; returning safe heuristic analysis"):
    return {
        "ok": False,
        "fallback": True,
        "warning": warning,
        "model": "fallback-no-key",
        "ai_result": {
            "title": incident.get("event_name", "Wazuh incident"),
            "summary": "OpenRouter is not configured yet. Using a safe heuristic analysis until the free router key is provided.",
            "rationale": [
                "No OpenRouter API key is currently loaded in the runner.",
                "The incident is being handled with a conservative fallback so notifications still carry actionable context.",
                "When the pool is enabled, the runner will try the most suitable free model first and fall back automatically.",
            ],
            "risks": [
                "Potential service availability impact",
                "Potential brute-force account compromise",
            ],
            "recommended_procedure": [
                "Validate the source IP and the affected service",
                "Apply containment if the source is outside the allowed geographies",
                "Review logs and confirm service health",
            ],
            "urgent": bool(incident.get("urgent")),
            "risk_level": "medium",
            "tags": [incident.get("issue_class", "general"), "fallback-no-key"],
        },
    }, 200


def fallback_remediation(incident, warning="OPENROUTER_API_KEY not configured; using safe remediation template"):
    return {
        "ok": False,
        "fallback": True,
        "warning": warning,
        "model": "fallback-no-key",
        "ai_result": {
            "title": incident.get("event_name", "Automated remediation"),
            "summary": "OpenRouter is not configured yet. The runner is using a safe remediation template.",
            "decision_rationale": [
                "The incident could not be routed through OpenRouter because the API key is not loaded.",
                "A safe, idempotent fallback plan is returned so the workflow can continue and preserve operability.",
                "When enabled, the runner will query the best matching free model and reuse stored playbooks when possible.",
            ],
            "playbook_yaml": "",
            "validation": [],
            "tags": [incident.get("issue_class", "general"), "fallback-no-key"],
            "risk_level": "medium",
        },
    }, 200


def model_pool_for(incident, purpose="analysis"):
    issue_class = (incident.get("issue_class") or "general").strip().lower()
    env_specific = parse_model_pool(os.environ.get(f"OPENROUTER_MODEL_POOL_{purpose.upper()}"))
    env_class = parse_model_pool(os.environ.get(f"OPENROUTER_MODEL_POOL_{issue_class.upper()}"))
    env_default = parse_model_pool(os.environ.get("OPENROUTER_MODEL_POOL"))
    candidates = env_specific or env_class or env_default or MODEL_POOLS.get(issue_class) or MODEL_POOLS["general"]
    seen = set()
    ordered = []
    for model in candidates:
        if model and model not in seen:
            seen.add(model)
            ordered.append(model)
    return ordered or list(DEFAULT_OPENROUTER_MODEL_POOL)


def issue_class_for(incident):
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


def build_model_prompt(schema_name, incident, include_playbook=False):
    base_schema = {
        "title": "",
        "summary": "",
        "rationale": [""],
        "risks": [""],
        "recommended_procedure": [""],
        "urgent": True,
        "risk_level": "low|medium|high",
        "tags": [""],
    }
    if include_playbook:
        base_schema = {
            "title": "",
            "summary": "",
            "decision_rationale": [""],
            "playbook_yaml": "",
            "validation": [""],
            "tags": [""],
            "risk_level": "low|medium|high",
        }
    return (
        "Eres un analista senior de ciberseguridad y SRE. Analiza el incidente y responde SOLO JSON valido sin texto adicional. "
        f"Usa exactamente esta estructura: {json.dumps(base_schema, ensure_ascii=False)}. "
        "Reglas: devuelve razonamiento conciso y util, explica por qué se recomienda la accion, "
        "mantén recomendaciones seguras e idempotentes, y evita acciones destructivas. "
        "Si el evento es de fuerza bruta, aclara el posible bloqueo por geolocalizacion y el impacto. "
        f"Incidente: {json.dumps(incident, ensure_ascii=False)}"
    )


def parse_json_message(message, incident, include_playbook=False):
    try:
        parsed = json.loads(message)
    except json.JSONDecodeError:
        parsed = {
            "title": incident.get("event_name", "Wazuh incident"),
            "summary": message[:5000] or "OpenRouter response was not valid JSON.",
            "rationale": [
                "OpenRouter returned a non-JSON response.",
                "The workflow fell back to a conservative summary to preserve continuity.",
            ],
            "risks": ["Potential service impact", "Potential brute-force compromise"],
            "recommended_procedure": [
                "Validate the source IP and the affected service",
                "Apply containment if the source is outside the allowed geographies",
                "Review logs and confirm service health",
            ],
            "urgent": bool(incident.get("urgent")),
            "risk_level": "medium",
            "tags": [incident.get("issue_class", "general"), "openrouter-fallback"],
        }
        if include_playbook:
            parsed = {
                "title": incident.get("event_name", "Automated remediation"),
                "summary": message[:5000] or "OpenRouter response was not valid JSON.",
                "decision_rationale": [
                    "OpenRouter returned a non-JSON response.",
                    "The workflow fell back to a safe remediation template.",
                ],
                "playbook_yaml": "",
                "validation": [],
                "tags": [incident.get("issue_class", "general"), "openrouter-fallback"],
                "risk_level": "medium",
            }
    return parsed


def analyze_with_openrouter(incident, purpose="analysis"):
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        return fallback_analysis(incident)
    candidates = model_pool_for(incident, purpose=purpose)
    prompt = build_model_prompt("analysis", incident, include_playbook=False)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": os.environ.get("OPENROUTER_HTTP_REFERER", "http://172.40.10.14"),
        "X-OpenRouter-Title": os.environ.get("OPENROUTER_APP_NAME", "Wazuh Incident AI Notification"),
    }
    last_error = None
    for model in candidates:
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": "Responde solo en JSON valido y no incluyas texto adicional."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
        try:
            response = requests.post(OPENROUTER_URL, json=payload, headers=headers, timeout=180)
            if response.status_code in {429, 500, 502, 503, 504}:
                last_error = f"{model}:http_{response.status_code}"
                continue
            response.raise_for_status()
            data = response.json()
            message = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content") or "{}"
            ai_result = parse_json_message(message, incident, include_playbook=False)
            return {
                "ok": True,
                "model": data.get("model", model),
                "candidate_models": candidates,
                "ai_result": ai_result,
            }, 200
        except Exception as exc:
            last_error = f"{model}:{exc}"
            continue
    fallback = fallback_analysis(incident, warning=f"OpenRouter failed for all candidates: {last_error}")
    fallback[0]["candidate_models"] = candidates
    return fallback


def classify_issue(incident):
    return issue_class_for(incident)


def call_script(script_name, payload):
    script_path = f"/automation/bin/{script_name}"
    proc = subprocess.run(
        ["python3", script_path],
        input=json.dumps(payload, ensure_ascii=False),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        return {
            "ok": False,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "return_code": proc.returncode,
        }, 500
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        data = {"raw": proc.stdout}
    return {"ok": True, "data": data}, 200


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_notification_index():
    if not os.path.exists(NOTIFICATION_INDEX):
        return {}
    with open(NOTIFICATION_INDEX, "r", encoding="utf-8") as handle:
        try:
            return json.load(handle)
        except json.JSONDecodeError:
            return {}


def save_notification_index(index):
    os.makedirs(os.path.dirname(NOTIFICATION_INDEX), exist_ok=True)
    with open(NOTIFICATION_INDEX, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2, ensure_ascii=False)


def notification_signature(incident):
    fields = [
        str(incident.get("event_id") or incident.get("id") or ""),
        str(incident.get("rule", {}).get("id") or incident.get("rule_id") or ""),
        str(incident.get("srcip") or incident.get("data", {}).get("srcip") or ""),
        str(incident.get("agent", {}).get("name") or incident.get("host") or incident.get("host_ip") or ""),
        str(incident.get("description") or incident.get("event_name") or ""),
    ]
    return "|".join(fields).strip("|")


def should_suppress_notification(signature, urgent=False, window_minutes=30):
    if not signature:
        return False
    index = load_notification_index()
    entry = index.get(signature)
    if not entry:
        return False
    last = entry.get("last_notified_at")
    if not last:
        return False
    try:
        last_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
    except Exception:
        return False
    age = datetime.now(timezone.utc) - last_dt
    window = timedelta(minutes=window_minutes if not urgent else max(10, window_minutes // 2))
    return age < window


def update_notification_index(signature, incident, status="sent"):
    if not signature:
        return
    index = load_notification_index()
    entry = index.get(signature, {})
    entry.update(
        {
            "signature": signature,
            "title": incident.get("event_name") or incident.get("title") or "Wazuh incident",
            "host": incident.get("host") or incident.get("host_ip") or incident.get("agent", {}).get("name") or "",
            "last_notified_at": now_iso(),
            "status": status,
            "count": int(entry.get("count", 0)) + 1,
        }
    )
    index[signature] = entry
    save_notification_index(index)


def render_notification_report(incident, ai_result, urgent=False):
    title = ai_result.get("title") or incident.get("event_name") or incident.get("title") or "Wazuh incident"
    summary = ai_result.get("summary") or incident.get("description") or "No summary available."
    risks = ai_result.get("risks") or ai_result.get("validation") or []
    procedure = ai_result.get("recommended_procedure") or ai_result.get("procedure") or []
    rationale = ai_result.get("rationale") or ai_result.get("decision_rationale") or []
    risk_level = (ai_result.get("risk_level") or incident.get("severity") or "medium").upper()
    urgency = "URGENTE" if urgent or str(ai_result.get("urgent", "")).lower() in {"1", "true", "yes"} else "NORMAL"
    host = incident.get("host") or incident.get("host_ip") or incident.get("agent", {}).get("name") or "unknown"
    source_ip = incident.get("srcip") or incident.get("data", {}).get("srcip") or ""
    rule = incident.get("rule", {})
    rule_id = rule.get("id") or incident.get("rule_id") or "unknown"
    rule_desc = rule.get("description") or incident.get("description") or "unknown"
    tags = ", ".join(ai_result.get("tags", [])) if isinstance(ai_result.get("tags"), list) else str(ai_result.get("tags", "") or "")
    risks_html = "".join(f"<li>{r}</li>" for r in risks) if risks else "<li>No especificado</li>"
    proc_html = "".join(f"<li>{p}</li>" for p in procedure) if procedure else "<li>Validar el incidente y aplicar contención si el origen no es permitido.</li>"
    rationale_html = "".join(f"<li>{r}</li>" for r in rationale) if rationale else "<li>No especificado</li>"
    html = f"""<!doctype html><html><head><meta charset='utf-8'><title>{title}</title></head>
<body style="font-family:Arial,Helvetica,sans-serif;background:#f6f8fc;color:#111827;padding:24px;">
<div style="max-width:920px;margin:0 auto;background:#ffffff;border:1px solid #d1d5db;border-radius:14px;padding:24px;">
<div style="display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap;">
<div><div style="font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#6b7280;">Wazuh Notification</div><h1 style="margin:6px 0 0;font-size:28px;">{title}</h1></div>
<div style="padding:8px 12px;border-radius:999px;background:{'#b91c1c' if urgency == 'URGENTE' else '#0f766e'};color:#fff;font-weight:700;">{urgency} | {risk_level}</div>
</div>
<table style="width:100%;margin-top:20px;border-collapse:collapse;">
<tr><td style="padding:8px 0;color:#6b7280;width:140px;">Host</td><td>{host}</td></tr>
<tr><td style="padding:8px 0;color:#6b7280;">Rule</td><td>{rule_id} - {rule_desc}</td></tr>
<tr><td style="padding:8px 0;color:#6b7280;">Source IP</td><td>{source_ip or 'N/A'}</td></tr>
</table>
<div style="margin-top:18px;padding:16px;border:1px solid #e5e7eb;border-radius:12px;background:#fafafa;"><strong>Resumen</strong><p style="margin:8px 0 0;line-height:1.6;">{summary}</p></div>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-top:18px;">
<div style="padding:16px;border:1px solid #e5e7eb;border-radius:12px;"><strong>Riesgos</strong><ul style="margin:10px 0 0 18px;line-height:1.6;">{risks_html}</ul></div>
<div style="padding:16px;border:1px solid #e5e7eb;border-radius:12px;"><strong>Procedimiento</strong><ol style="margin:10px 0 0 18px;line-height:1.6;">{proc_html}</ol></div>
</div>
<div style="margin-top:18px;padding:16px;border:1px solid #e5e7eb;border-radius:12px;background:#ffffff;"><strong>Razonamiento</strong><ul style="margin:10px 0 0 18px;line-height:1.6;">{rationale_html}</ul></div>
<div style="margin-top:18px;padding:16px;border:1px solid #e5e7eb;border-radius:12px;background:#f8fafc;"><strong>Etiquetas</strong><div style="margin-top:8px;">{tags or 'Sin etiquetas'}</div></div>
</div></body></html>"""
    markdown = [
        f"# {title}",
        "",
        f"- Urgency: {urgency}",
        f"- Risk: {risk_level}",
        f"- Host: {host}",
        f"- Rule: {rule_id} - {rule_desc}",
        f"- Source IP: {source_ip or 'N/A'}",
        "",
        "## Summary",
        "",
        summary,
        "",
        "## Risks",
        "",
    ]
    markdown.extend([f"- {item}" for item in risks] if risks else ["- No especificado"])
    markdown.extend(["", "## Procedure", ""])
    markdown.extend([f"1. {item}" for item in procedure] if procedure else ["1. Validar el incidente y aplicar contención si el origen no es permitido."])
    markdown.extend(["", "## Rationale", ""])
    markdown.extend([f"- {item}" for item in rationale] if rationale else ["- No especificado"])
    markdown.extend(["", "## Tags", "", tags or "Sin etiquetas"])
    return html, "\n".join(markdown) + "\n"


@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "automation-runner"})


@app.post("/lookup")
def lookup():
    data, status = call_script("lookup_playbook.py", request.get_json(force=True, silent=True) or {})
    return jsonify(data), status


@app.post("/store")
def store():
    data, status = call_script("store_playbook.py", request.get_json(force=True, silent=True) or {})
    return jsonify(data), status


@app.post("/run")
def run():
    data, status = call_script("run_playbook.py", request.get_json(force=True, silent=True) or {})
    return jsonify(data), status


@app.post("/analyze")
def analyze():
    payload = request.get_json(force=True, silent=True) or {}
    incident = payload.get("incident", payload)
    data, status = analyze_with_openrouter(incident, purpose="analysis")
    return jsonify(data), status


@app.post("/plan")
def plan():
    payload = request.get_json(force=True, silent=True) or {}
    incident = payload.get("incident", payload)
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        data, status = fallback_remediation(incident)
        return jsonify(data), status

    candidates = model_pool_for(incident, purpose="remediation")
    prompt = build_model_prompt("remediation", incident, include_playbook=True)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": os.environ.get("OPENROUTER_HTTP_REFERER", "http://172.40.10.14"),
        "X-OpenRouter-Title": os.environ.get("OPENROUTER_APP_NAME", "Wazuh Incident AI Notification"),
    }
    last_error = None
    for model in candidates:
        request_payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": "Responde solo en JSON valido y no incluyas texto adicional."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
        try:
            response = requests.post(OPENROUTER_URL, json=request_payload, headers=headers, timeout=180)
            if response.status_code in {429, 500, 502, 503, 504}:
                last_error = f"{model}:http_{response.status_code}"
                continue
            response.raise_for_status()
            data = response.json()
            message = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content") or "{}"
            ai_result = parse_json_message(message, incident, include_playbook=True)
            return jsonify(
                {
                    "ok": True,
                    "model": data.get("model", model),
                    "candidate_models": candidates,
                    "ai_result": ai_result,
                }
            ), 200
        except Exception as exc:
            last_error = f"{model}:{exc}"
            continue

    data, status = fallback_remediation(incident, warning=f"OpenRouter failed for all candidates: {last_error}")
    data["candidate_models"] = candidates
    return jsonify(data), status


@app.post("/telegram")
def telegram():
    payload = request.get_json(force=True, silent=True) or {}
    payload.setdefault("telegram_token", os.environ.get("TELEGRAM_TOKEN"))
    payload.setdefault("telegram_chat_id", os.environ.get("TELEGRAM_CHAT_ID"))
    data, status = call_script("send_telegram_report.py", payload)
    return jsonify(data), status


@app.post("/notify")
def notify():
    payload = request.get_json(force=True, silent=True) or {}
    incident = payload.get("incident", {})
    ai_result = payload.get("ai_result", {})
    urgent = bool(payload.get("urgent") or str(ai_result.get("urgent", "")).lower() in {"1", "true", "yes"})
    signature = payload.get("signature") or notification_signature(incident)

    if should_suppress_notification(signature, urgent=urgent):
        return jsonify({"ok": True, "suppressed": True, "signature": signature}), 200

    html, markdown = render_notification_report(incident, ai_result, urgent=urgent)
    report_name = f"{signature or incident.get('event_id') or 'incident'}.md"
    report_path = os.path.join("/automation/reports", report_name)
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(markdown)

    email_payload = dict(payload)
    email_payload.setdefault("subject", f"{'URGENTE ' if urgent else ''}Wazuh - {ai_result.get('title') or incident.get('event_name') or 'Incident'}")
    email_payload.setdefault("html", html)
    email_payload.setdefault("smtp_host", os.environ.get("SMTP_HOST", "mail.unifix.cl"))
    email_payload.setdefault("smtp_port", os.environ.get("SMTP_PORT", "587"))
    email_payload.setdefault("smtp_user", os.environ.get("SMTP_USER", "soporte@unifix.cl"))
    email_payload.setdefault("smtp_password", os.environ.get("SMTP_PASSWORD", ""))
    email_payload.setdefault("smtp_from", os.environ.get("SMTP_FROM", email_payload.get("smtp_user", "soporte@unifix.cl")))
    email_payload.setdefault("smtp_to", os.environ.get("SMTP_TO", email_payload.get("smtp_user", "soporte@unifix.cl")))

    email_result, email_status = call_script("send_email_html.py", email_payload)

    telegram_payload = dict(payload)
    telegram_payload.setdefault("report_path", report_path)
    telegram_payload.setdefault("telegram_token", os.environ.get("TELEGRAM_TOKEN"))
    telegram_payload.setdefault("telegram_chat_id", os.environ.get("TELEGRAM_CHAT_ID"))
    telegram_result, telegram_status = call_script("send_telegram_report.py", telegram_payload)

    update_notification_index(signature, incident, status="sent" if email_status == 200 and telegram_status == 200 else "partial")

    return jsonify(
        {
            "ok": email_status == 200 and telegram_status == 200,
            "suppressed": False,
            "signature": signature,
            "email": email_result,
            "telegram": telegram_result,
            "report_path": report_path,
            "urgent": urgent,
        }
    ), 200


@app.route("/firewall-report", methods=["GET", "POST"])
def firewall_report():
    payload = request.get_json(force=True, silent=True) or {}
    if request.method == "GET":
        payload = {
            **payload,
            **request.args.to_dict(flat=True),
        }
    data, status = call_script("collect_firewall_top5.py", payload)
    return jsonify(data), status


@app.route("/firewall-top5", methods=["GET", "POST"])
def firewall_top5():
    return firewall_report()


@app.post("/ingest")
def ingest():
    payload = request.get_json(force=True, silent=True) or {}
    incident = payload.get("incident", payload)
    incident.setdefault("issue_class", classify_issue(incident))
    payload = {"incident": incident}

    lookup, status = call_script("lookup_playbook.py", payload)
    if status != 200:
        return jsonify(lookup), status

    current = lookup["data"]
    if not current.get("reused"):
        incident = current.get("incident", {})
        plan_data, plan_status = analyze_with_openrouter(incident, purpose="remediation")
        plan_result = plan_data.get("ai_result") if isinstance(plan_data, dict) else {}
        if plan_status == 200 and isinstance(plan_result, dict) and plan_result:
            ai_result = plan_result
        elif incident.get("issue_class") in {"disk", "service", "memory", "cpu", "certificate"}:
            ai_result = {
                "title": incident.get("event_name", "Automated remediation"),
                "summary": "Incident matched a known class. Applied the safe remediation template without waiting for LLM generation.",
                "decision_rationale": [
                    "The incident matched a known class with a reusable safe template.",
                    "The workflow preserved deterministic handling to keep remediation idempotent.",
                ],
                "playbook_yaml": "",
                "validation": [],
                "tags": [incident.get("issue_class", "general"), "safe-template"],
                "risk_level": "medium",
            }
        else:
            ai_result = {
                "title": incident.get("event_name", "Automated remediation"),
                "summary": "AI request timed out or failed. Applied the safe remediation template.",
                "decision_rationale": [
                    "OpenRouter was unavailable or returned an invalid response.",
                    "A safe fallback was used to preserve workflow continuity.",
                ],
                "playbook_yaml": "",
                "validation": [],
                "tags": [incident.get("issue_class", "general"), "fallback"],
                "risk_level": "medium",
            }
        store_payload = {
            "incident": incident,
            "signature": current.get("signature"),
            "ai_result": ai_result,
        }
        stored, status = call_script("store_playbook.py", store_payload)
        if status != 200:
            return jsonify(stored), status
        current = stored["data"]

    run_result, status = call_script("run_playbook.py", current)
    if status != 200:
        return jsonify(run_result), status

    telegram_payload = dict(run_result["data"])
    telegram_payload.setdefault("telegram_token", os.environ.get("TELEGRAM_TOKEN"))
    telegram_payload.setdefault("telegram_chat_id", os.environ.get("TELEGRAM_CHAT_ID"))
    telegram_result, telegram_status = call_script("send_telegram_report.py", telegram_payload)

    return (
        jsonify(
            {
                "ok": telegram_status == 200,
                "remediation": run_result["data"],
                "telegram": telegram_result,
                "workflow_mode": "runner-fallback",
            }
        ),
        200 if status == 200 else status,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8090)
