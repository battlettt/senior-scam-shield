"""Forward-to-check bot server and offline webhook handlers.

Pure Python standard library only. Nothing forwarded is stored or logged.
The core analysis runs 100% locally via senior_scam_shield.analyze();
this module only translates webhook payloads (Twilio SMS/MMS, inbound email,
WhatsApp/generic JSON) into calm plain-English replies and optional caregiver
alerts.
"""

from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as email_default_policy
import json
import re
import sys
from urllib.parse import parse_qs, urlsplit

from .models import severity_label
from .report import (
    CHANNEL_NAMES,
    CONFIDENCE_MEANING,
    VERDICT_MEANING,
    excerpt,
    render_html,
    render_share_sheet,
    render_text,
)
from .urls import defang_text
from .verdict import LIKELY_SCAM, LOOKS_SAFE, SUSPICIOUS, analyze

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
MAX_SMS_REASONS = 3
MAX_BODY_BYTES = 262144  # 256 KiB
LEADING_HEADER_RE = re.compile(
    r"^\s*(?:from|sender|subject|reply-to|caller id|number)\s*:", re.I
)
HTML_ANCHOR_RE = re.compile(r"<\s*a\b", re.I)


@dataclass
class BotConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    caregiver_webhook_url: str = ""
    caregiver_sms_to: str = ""
    caregiver_contact: str = ""
    caregiver_verdicts: tuple = (LIKELY_SCAM, SUSPICIOUS)
    caregiver_callback: object = None
    caregiver_timeout: float = 5.0
    max_body_bytes: int = MAX_BODY_BYTES


def _clean_sender(value):
    text = (value or "").strip()
    if text.lower().startswith("whatsapp:"):
        text = text[len("whatsapp:"):].strip()
    return text


def _first_present(mapping, keys):
    lowered = {str(k).lower(): v for k, v in (mapping or {}).items()}
    for key in keys:
        val = lowered.get(key.lower())
        if isinstance(val, list):
            val = val[0] if val else ""
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _build_raw_message(body, sender="", subject="", reply_to="", caller_id=""):
    """Assemble header lines + body unless the body already begins with headers."""
    body_text = (body or "").strip()
    if LEADING_HEADER_RE.match(body_text):
        return body_text
    headers = []
    if caller_id:
        headers.append(f"Caller ID: {caller_id}")
    elif sender:
        headers.append(f"From: {sender}")
    if subject:
        headers.append(f"Subject: {subject}")
    if reply_to:
        headers.append(f"Reply-To: {reply_to}")
    if not headers:
        return body_text
    return "\n".join(headers) + "\n\n" + body_text


def _normalize_channel(channel):
    value = (channel or "").strip().lower()
    if value in ("sms", "text", "mms", "whatsapp"):
        return "sms"
    if value in ("email", "mail"):
        return "email"
    if value in ("call", "phone", "voicemail", "transcript"):
        return "call"
    return None


def format_sms_reply(analysis):
    """Calm, plain-English SMS reply with verdict, top reasons, and next step."""
    lines = [
        f"Senior Scam Shield: {analysis.verdict}",
        VERDICT_MEANING[analysis.verdict],
        f"How sure we are: {analysis.confidence}. {CONFIDENCE_MEANING[analysis.confidence]}",
    ]
    if analysis.signals:
        lines.append("")
        lines.append("Top reasons:")
        for idx, signal in enumerate(analysis.signals[:MAX_SMS_REASONS], 1):
            label = severity_label(signal.weight)
            lines.append(f"{idx}. [{label}] {signal.reason}")
    else:
        lines.append("")
        lines.append("We did not find common scam warning signs.")
    if analysis.next_steps:
        lines.append("")
        lines.append(f"Next step: {analysis.next_steps[0]}")
        if len(analysis.next_steps) > 1 and analysis.verdict != LOOKS_SAFE:
            lines.append(f"Also: {analysis.next_steps[1]}")
    if analysis.uncertainty:
        lines.append("")
        lines.append(f"Note: {analysis.uncertainty[-1]}")
    return defang_text("\n".join(lines))


def _xml_escape(text, quote=False):
    escaped = (
        (text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    if quote:
        escaped = escaped.replace('"', "&quot;").replace("'", "&apos;")
    return escaped


def format_twiml_response(reply_text, caregiver_sms_to="", caregiver_text=""):
    """Return valid TwiML XML with one reply message and optional caregiver CC."""
    safe_reply = _xml_escape(defang_text(reply_text))
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<Response>",
        f"<Message>{safe_reply}</Message>",
    ]
    if caregiver_sms_to and caregiver_text:
        safe_to = _xml_escape(caregiver_sms_to.strip(), quote=True)
        safe_cc = _xml_escape(defang_text(caregiver_text))
        parts.append(f'<Message to="{safe_to}">{safe_cc}</Message>')
    parts.append("</Response>")
    return "".join(parts)


def build_caregiver_alert(analysis, channel, forwarded_by="", caregiver_contact=""):
    """Build a defanged caregiver summary when a message is risky."""
    top_reasons = [
        {
            "code": signal.code,
            "severity": severity_label(signal.weight),
            "reason": defang_text(signal.reason),
            "evidence": defang_text(signal.evidence),
        }
        for signal in analysis.signals[:MAX_SMS_REASONS]
    ]
    channel_label = CHANNEL_NAMES.get(analysis.message.channel, "A message")
    summary_lines = [
        f"Caregiver Alert from Senior Scam Shield: {analysis.verdict} ({analysis.confidence} confidence).",
        f"Channel: {channel_label}.",
    ]
    if forwarded_by:
        summary_lines.append(f"Forwarded by: {defang_text(forwarded_by)}")
    if analysis.claimed_brand:
        summary_lines.append(f"Claims to be: {analysis.claimed_brand}")
    if top_reasons:
        summary_lines.append("Top warning: " + top_reasons[0]["reason"])
    if analysis.next_steps:
        summary_lines.append("Suggested action: " + analysis.next_steps[0])
    summary_lines.append(f'Message start: "{excerpt(analysis, limit=120)}"')
    summary_text = defang_text("\n".join(summary_lines))
    return {
        "event": "caregiver_alert",
        "verdict": analysis.verdict,
        "confidence": analysis.confidence,
        "score": analysis.score,
        "channel": channel or analysis.message.channel,
        "claimed_brand": analysis.claimed_brand,
        "forwarded_by": defang_text(forwarded_by),
        "caregiver_contact": defang_text(caregiver_contact),
        "top_reasons": top_reasons,
        "next_steps": [defang_text(step) for step in analysis.next_steps[:3]],
        "summary_text": summary_text,
        "share_sheet": render_share_sheet(analysis),
    }


def _post_json_webhook(url, payload, timeout=5.0):
    """Send caregiver alert JSON over HTTP/HTTPS using stdlib http.client."""
    import http.client

    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("caregiver_webhook_url must use http or https with a host")
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    body = json.dumps(payload).encode("utf-8")
    conn = conn_cls(parts.hostname, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "SeniorScamShield-Bot/0.2",
            },
        )
        response = conn.getresponse()
        response.read()
        return 200 <= response.status < 300
    finally:
        conn.close()


def dispatch_caregiver_alert(config, analysis, channel, forwarded_by=""):
    """Trigger optional caregiver CC callback/webhook on risky verdicts."""
    cfg = config or BotConfig()
    if analysis.verdict not in cfg.caregiver_verdicts:
        return False, None, False, ""
    alert = build_caregiver_alert(
        analysis,
        channel=channel,
        forwarded_by=forwarded_by,
        caregiver_contact=cfg.caregiver_contact or cfg.caregiver_sms_to,
    )
    delivered = False
    error = ""
    if callable(cfg.caregiver_callback):
        try:
            cfg.caregiver_callback(alert)
            delivered = True
        except Exception as exc:
            error = str(exc)
    if cfg.caregiver_webhook_url:
        try:
            ok = _post_json_webhook(cfg.caregiver_webhook_url, alert, timeout=cfg.caregiver_timeout)
            delivered = delivered or ok
            if not ok and not error:
                error = "caregiver webhook returned non-2xx status"
        except Exception as exc:
            error = str(exc)
    return True, alert, delivered, error


def _serialize_analysis(analysis, reply_text, caregiver_info, extra=None):
    triggered, alert, delivered, error = caregiver_info
    data = {
        "verdict": analysis.verdict,
        "confidence": analysis.confidence,
        "score": analysis.score,
        "channel": analysis.message.channel,
        "claimed_brand": analysis.claimed_brand,
        "reply_text": defang_text(reply_text),
        "reasons": [
            {
                "code": signal.code,
                "weight": signal.weight,
                "severity": severity_label(signal.weight),
                "reason": defang_text(signal.reason),
                "explain": defang_text(signal.explain),
                "evidence": defang_text(signal.evidence),
            }
            for signal in analysis.signals
        ],
        "next_steps": [defang_text(step) for step in analysis.next_steps],
        "uncertainty": [defang_text(note) for note in analysis.uncertainty],
        "share_sheet": render_share_sheet(analysis),
        "caregiver_alert_triggered": triggered,
        "caregiver_alert_delivered": delivered,
        "caregiver_alert": alert,
    }
    if error:
        data["caregiver_alert_error"] = error
    if extra:
        data.update(extra)
    return data


def handle_twilio_sms(fields, config=None):
    """Handle Twilio SMS/MMS/WhatsApp webhook fields and return TwiML."""
    cfg = config or BotConfig()
    body = _first_present(fields, ("Body", "body", "text", "message"))
    twilio_from = _first_present(fields, ("From", "from"))
    original_sender = _first_present(fields, ("OriginalFrom", "original_from", "sender"))
    num_media = _first_present(fields, ("NumMedia", "num_media"))
    if not body:
        if num_media and num_media != "0":
            msg = (
                "Senior Scam Shield received an image or attachment without text. "
                "Please copy and paste the words of the message so we can check it."
            )
            return 200, "application/xml; charset=utf-8", format_twiml_response(msg), {
                "verdict": None,
                "caregiver_alert_triggered": False,
            }
        msg = (
            "Senior Scam Shield did not see any message text. "
            "Forward or paste the suspicious text message and we will check it for you."
        )
        return 400, "application/xml; charset=utf-8", format_twiml_response(msg), {
            "verdict": None,
            "caregiver_alert_triggered": False,
        }

    sender = _clean_sender(original_sender or twilio_from)
    raw = _build_raw_message(body, sender=sender)
    analysis = analyze(raw, "sms")
    reply_text = format_sms_reply(analysis)
    caregiver_info = dispatch_caregiver_alert(
        cfg, analysis, channel="sms", forwarded_by=_clean_sender(twilio_from)
    )
    triggered, alert, _delivered, _error = caregiver_info
    caregiver_text = alert["summary_text"] if (triggered and alert) else ""
    twiml = format_twiml_response(
        reply_text,
        caregiver_sms_to=cfg.caregiver_sms_to if triggered else "",
        caregiver_text=caregiver_text,
    )
    meta = _serialize_analysis(analysis, reply_text, caregiver_info)
    return 200, "application/xml; charset=utf-8", twiml, meta


def handle_inbound_email(payload, config=None):
    """Handle SendGrid/Postmark/Mailgun-style inbound email webhooks."""
    cfg = config or BotConfig()
    sender = _first_present(payload, ("from", "From", "sender", "Sender"))
    subject = _first_present(payload, ("subject", "Subject"))
    reply_to = _first_present(payload, ("reply_to", "Reply-To", "reply-to"))
    text_body = _first_present(payload, ("text", "TextBody", "body-plain", "plain", "body"))
    html_body = _first_present(payload, ("html", "HtmlBody", "body-html"))

    if html_body and (not text_body or HTML_ANCHOR_RE.search(html_body)):
        chosen_body = html_body
    else:
        chosen_body = text_body

    if not chosen_body and not subject:
        return 400, {"error": "empty_email", "message": "Provide email text, html, or subject."}

    raw = _build_raw_message(chosen_body, sender=sender, subject=subject, reply_to=reply_to)
    analysis = analyze(raw, "email")
    reply_subject = (
        f"Re: {defang_text(subject)} [{analysis.verdict}]"
        if subject
        else f"Senior Scam Shield: {analysis.verdict}"
    )
    reply_text = render_text(analysis, include_share_sheet=True)
    caregiver_info = dispatch_caregiver_alert(
        cfg, analysis, channel="email", forwarded_by=sender
    )
    response = _serialize_analysis(
        analysis,
        reply_text,
        caregiver_info,
        extra={
            "reply_subject": defang_text(reply_subject),
            "reply_html": render_html(analysis),
        },
    )
    return 200, response


def handle_message_webhook(payload, config=None):
    """Handle WhatsApp or generic JSON/form webhook checks for any channel."""
    cfg = config or BotConfig()
    raw_channel = _first_present(payload, ("channel", "Channel", "source"))
    body = _first_present(payload, ("text", "body", "Body", "message", "transcript"))
    sender = _clean_sender(_first_present(payload, ("from", "From", "sender", "Sender")))
    caller_id = _first_present(payload, ("caller_id", "CallerId", "caller"))
    subject = _first_present(payload, ("subject", "Subject"))
    reply_to = _first_present(payload, ("reply_to", "Reply-To", "reply-to"))

    if not body:
        return 400, {"error": "empty_message", "message": "Provide a text, body, or message field."}

    channel = _normalize_channel(raw_channel)
    raw = _build_raw_message(
        body, sender=sender, subject=subject, reply_to=reply_to, caller_id=caller_id
    )
    analysis = analyze(raw, channel)
    reply_text = (
        render_text(analysis, include_share_sheet=False)
        if analysis.message.channel == "email"
        else format_sms_reply(analysis)
    )
    reported_channel = "whatsapp" if raw_channel.lower() == "whatsapp" else analysis.message.channel
    caregiver_info = dispatch_caregiver_alert(
        cfg, analysis, channel=reported_channel, forwarded_by=sender or caller_id
    )
    response = _serialize_analysis(
        analysis,
        reply_text,
        caregiver_info,
        extra={"requested_channel": raw_channel or "auto"},
    )
    return 200, response


def health_payload():
    return {
        "status": "ok",
        "service": "senior-scam-shield",
        "offline_engine": True,
        "endpoints": [
            "/health",
            "/webhooks/twilio/sms",
            "/webhooks/email",
            "/webhooks/message",
        ],
    }


def parse_request_payload(raw_bytes, content_type):
    """Parse JSON, form-urlencoded, or multipart/form-data request bodies."""
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if not raw_bytes:
        return {}
    if ctype == "application/json":
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed
    if ctype == "multipart/form-data":
        header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
        msg = BytesParser(policy=email_default_policy).parsebytes(header + raw_bytes)
        fields = {}
        if msg.is_multipart():
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name and not part.get_filename():
                    fields[name] = part.get_content()
        return fields
    if ctype == "application/x-www-form-urlencoded" or not ctype:
        decoded = raw_bytes.decode("utf-8", errors="replace")
        if decoded.lstrip().startswith("{"):
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                return parsed
        form = parse_qs(decoded, keep_blank_values=True)
        return {k: v[0] if len(v) == 1 else v for k, v in form.items()}
    return {"text": raw_bytes.decode("utf-8", errors="replace")}


def _make_handler(config):
    from http.server import BaseHTTPRequestHandler

    class ScamShieldBotHandler(BaseHTTPRequestHandler):
        def log_message(self, format_str, *args):
            # Privacy rule: never log forwarded messages, senders, or client IPs.
            return

        def _send_bytes(self, status, content_type, body_bytes):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body_bytes)

        def _send_json(self, status, payload):
            data = json.dumps(payload, indent=2).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", data)

        def _read_body(self):
            length_header = self.headers.get("Content-Length")
            if not length_header:
                return b""
            try:
                length = int(length_header)
            except ValueError:
                raise ValueError("Invalid Content-Length")
            if length < 0 or length > config.max_body_bytes:
                raise ValueError("Payload too large")
            return self.rfile.read(length)

        def do_GET(self):
            path = urlsplit(self.path).path.rstrip("/") or "/"
            if path == "/health":
                self._send_json(200, health_payload())
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            path = urlsplit(self.path).path.rstrip("/") or "/"
            if path not in (
                "/webhooks/twilio/sms",
                "/webhooks/email",
                "/webhooks/message",
                "/webhooks/whatsapp",
            ):
                self._send_json(404, {"error": "not_found"})
                return
            try:
                raw_bytes = self._read_body()
                payload = parse_request_payload(raw_bytes, self.headers.get("Content-Type", ""))
            except ValueError as exc:
                self._send_json(400, {"error": "bad_request", "message": str(exc)})
                return

            if path == "/webhooks/twilio/sms":
                status, content_type, xml_text, _meta = handle_twilio_sms(payload, config)
                self._send_bytes(status, content_type, xml_text.encode("utf-8"))
                return
            if path == "/webhooks/email":
                status, response = handle_inbound_email(payload, config)
                self._send_json(status, response)
                return
            if path == "/webhooks/whatsapp" and "channel" not in {k.lower() for k in payload}:
                payload = dict(payload)
                payload["channel"] = "whatsapp"
            status, response = handle_message_webhook(payload, config)
            self._send_json(status, response)

    return ScamShieldBotHandler


def create_bot_server(config=None):
    """Create the local HTTP webhook server without starting its loop."""
    from http.server import ThreadingHTTPServer

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    cfg = config or BotConfig()
    return ReusableThreadingHTTPServer((cfg.host, cfg.port), _make_handler(cfg))


def serve_bot(config=None):
    """Run the forward-to-check webhook server until interrupted."""
    cfg = config or BotConfig()
    server = create_bot_server(cfg)
    host, port = server.server_address[:2]
    print(
        f"Senior Scam Shield bot listening on http://{host}:{port}\n"
        f"  Health:      GET  http://{host}:{port}/health\n"
        f"  Twilio SMS:  POST http://{host}:{port}/webhooks/twilio/sms\n"
        f"  Email:       POST http://{host}:{port}/webhooks/email\n"
        f"  Message:     POST http://{host}:{port}/webhooks/message\n"
        f"Privacy: messages are analyzed in memory only and never saved or logged.",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
