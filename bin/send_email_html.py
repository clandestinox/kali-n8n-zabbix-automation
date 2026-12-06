#!/usr/bin/env python3
import base64
import json
import os
import smtplib
import sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate


def load_payload():
    if len(sys.argv) > 1 and sys.argv[1]:
        raw = base64.b64decode(sys.argv[1]).decode("utf-8")
    else:
        raw = sys.stdin.read()
    return json.loads(raw or "{}")


def get_setting(payload, *keys, default=""):
    for key in keys:
        value = payload.get(key)
        if value not in (None, ""):
            return value
    for key in keys:
        value = os.environ.get(key.upper())
        if value not in (None, ""):
            return value
    return default


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    if isinstance(value, str):
        normalized = value.replace(";", ",").replace("\n", ",")
        return [item.strip() for item in normalized.split(",") if item.strip()]
    return [str(value)]


def render_html(incident, ai_result, urgent=False):
    title = ai_result.get("title") or incident.get("event_name") or incident.get("title") or "Wazuh alert"
    summary = ai_result.get("summary") or incident.get("description") or "No summary provided."
    risks = as_list(ai_result.get("risks") or ai_result.get("validation") or [])
    procedure = as_list(ai_result.get("recommended_procedure") or ai_result.get("procedure") or [])
    tags = as_list(ai_result.get("tags") or [])
    risk_level = (ai_result.get("risk_level") or incident.get("severity") or "medium").upper()
    urgency = "URGENTE" if urgent or str(ai_result.get("urgent", "")).lower() in {"1", "true", "yes"} else "NORMAL"
    host = incident.get("host") or incident.get("host_ip") or incident.get("agent", {}).get("name") or "unknown"
    source_ip = incident.get("srcip") or incident.get("data", {}).get("srcip") or incident.get("srcip_address") or ""
    rule = incident.get("rule", {})
    rule_id = rule.get("id") or incident.get("rule_id") or "unknown"
    rule_desc = rule.get("description") or incident.get("description") or "unknown"
    received_at = incident.get("received_at") or incident.get("timestamp") or ""

    def li(items):
        return "".join(f"<li>{item}</li>" for item in items) if items else "<li>No especificado</li>"

    return f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
</head>
<body style="margin:0;padding:0;background:#0f172a;font-family:Arial,Helvetica,sans-serif;color:#e2e8f0;">
  <div style="max-width:920px;margin:0 auto;padding:24px;">
    <div style="background:linear-gradient(135deg,#111827 0%,#1f2937 100%);border:1px solid #334155;border-radius:16px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.28);">
      <div style="display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap;">
        <div>
          <div style="font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#94a3b8;">Wazuh Security Notice</div>
          <h1 style="margin:8px 0 0;font-size:28px;line-height:1.2;color:#f8fafc;">{title}</h1>
        </div>
        <div style="padding:10px 14px;border-radius:999px;background:{'#7f1d1d' if urgency == 'URGENTE' else '#0f766e'};color:white;font-weight:700;">
          {urgency} | {risk_level}
        </div>
      </div>

      <div style="margin-top:22px;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;">
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:14px;">
          <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Host</div>
          <div style="margin-top:6px;font-size:16px;color:#f8fafc;">{host}</div>
        </div>
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:14px;">
          <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Rule</div>
          <div style="margin-top:6px;font-size:16px;color:#f8fafc;">{rule_id} - {rule_desc}</div>
        </div>
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:14px;">
          <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Source IP</div>
          <div style="margin-top:6px;font-size:16px;color:#f8fafc;">{source_ip or 'N/A'}</div>
        </div>
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:14px;">
          <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Received</div>
          <div style="margin-top:6px;font-size:16px;color:#f8fafc;">{received_at or 'N/A'}</div>
        </div>
      </div>

      <div style="margin-top:22px;background:#0b1220;border:1px solid #334155;border-radius:12px;padding:18px;">
        <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Summary</div>
        <p style="margin:10px 0 0;line-height:1.6;color:#e2e8f0;">{summary}</p>
      </div>

      <div style="margin-top:16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;">
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:18px;">
          <div style="color:#f8fafc;font-size:16px;font-weight:700;">Riesgos</div>
          <ul style="margin:12px 0 0 18px;line-height:1.6;color:#cbd5e1;">{li(risks)}</ul>
        </div>
        <div style="background:#0b1220;border:1px solid #334155;border-radius:12px;padding:18px;">
          <div style="color:#f8fafc;font-size:16px;font-weight:700;">Procedimiento recomendado</div>
          <ol style="margin:12px 0 0 18px;line-height:1.6;color:#cbd5e1;">{''.join(f'<li>{item}</li>' for item in procedure) if procedure else '<li>Revisar el incidente y validar el origen.</li><li>Aplicar contención si el origen no es permitido.</li><li>Verificar disponibilidad del servicio y registrar evidencia.</li>'}</ol>
        </div>
      </div>

      <div style="margin-top:16px;background:#111827;border:1px solid #334155;border-radius:12px;padding:16px;">
        <div style="color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;">Etiquetas</div>
        <div style="margin-top:8px;color:#e2e8f0;">{', '.join(tags) if tags else 'Sin etiquetas'}</div>
      </div>
    </div>
  </div>
</body>
</html>"""


def main():
    payload = load_payload()
    incident = payload.get("incident", {})
    ai_result = payload.get("ai_result", {})
    smtp_host = get_setting(payload, "smtp_host", "SMTP_HOST", default="mail.unifix.cl")
    smtp_port = int(get_setting(payload, "smtp_port", "SMTP_PORT", default="587"))
    smtp_user = get_setting(payload, "smtp_user", "SMTP_USER", default="soporte@unifix.cl")
    smtp_password = get_setting(payload, "smtp_password", "SMTP_PASSWORD", default="")
    smtp_from = get_setting(payload, "smtp_from", "SMTP_FROM", default=smtp_user)
    smtp_to = get_setting(payload, "smtp_to", "SMTP_TO", default=smtp_user)
    smtp_cc = get_setting(payload, "smtp_cc", "SMTP_CC", default="")
    subject = get_setting(payload, "subject", default=ai_result.get("title") or incident.get("event_name") or "Wazuh incident")
    urgent = bool(payload.get("urgent") or str(ai_result.get("urgent", "")).lower() in {"1", "true", "yes"})

    if not smtp_password:
        raise SystemExit("SMTP password not configured")

    html = payload.get("html") or render_html(incident, ai_result, urgent=urgent)
    recipients = as_list(smtp_to) + as_list(smtp_cc)
    recipients = [item for item in dict.fromkeys(recipients) if item]
    if not recipients:
        raise SystemExit("No SMTP recipients configured")

    message = MIMEMultipart("alternative")
    message["From"] = smtp_from
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message.attach(MIMEText(html, "html", "utf-8"))

    with smtplib.SMTP(smtp_host, smtp_port, timeout=60) as client:
        client.ehlo()
        client.starttls()
        client.ehlo()
        if smtp_user:
            client.login(smtp_user, smtp_password)
        client.send_message(message, from_addr=smtp_from, to_addrs=recipients)

    print(json.dumps({"ok": True, "smtp_host": smtp_host, "smtp_to": recipients, "subject": subject}, ensure_ascii=False))


if __name__ == "__main__":
    main()
