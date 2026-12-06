"""Tests for the Forward-to-Check bot server, webhooks, caregiver alerts, and CLI simulator."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import threading
from urllib.parse import urlencode
import xml.etree.ElementTree as ET

from senior_scam_shield import LIKELY_SCAM, LOOKS_SAFE, SUSPICIOUS
from senior_scam_shield.bot import (
    BotConfig,
    create_bot_server,
    handle_inbound_email,
    handle_message_webhook,
    handle_twilio_sms,
)
from senior_scam_shield.cli import main
from tests.test_safety import live_links_in


@contextmanager
def running_bot(config=None):
    cfg = config or BotConfig(host="127.0.0.1", port=0)
    cfg.host = "127.0.0.1"
    cfg.port = 0
    server = create_bot_server(cfg)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield host, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def http_request(host, port, method, path, body=b"", headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_health_endpoint():
    with running_bot() as (host, port):
        status, headers, raw = http_request(host, port, "GET", "/health")
    assert status == 200
    assert "application/json" in headers.get("Content-Type", "")
    data = json.loads(raw.decode("utf-8"))
    assert data["status"] == "ok"
    assert data["offline_engine"] is True
    for ep in ("/health", "/webhooks/twilio/sms", "/webhooks/email", "/webhooks/message"):
        assert ep in data["endpoints"]


def test_twilio_sms_webhook_scam_returns_valid_defanged_twiml_and_triggers_caregiver():
    alerts = []
    cfg = BotConfig(
        caregiver_callback=alerts.append,
        caregiver_sms_to="+15550199999",
        caregiver_contact="Daughter Sarah",
    )
    form = urlencode({
        "From": "+12135550187",
        "Body": (
            "USPS: Your package is on hold. Pay a $1.99 redelivery fee within "
            "24 hours or it will be returned: https://bit.ly/3usps-redeliver"
        ),
    }).encode("utf-8")

    with running_bot(cfg) as (host, port):
        status, headers, raw = http_request(
            host,
            port,
            "POST",
            "/webhooks/twilio/sms",
            body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    assert status == 200
    assert "application/xml" in headers.get("Content-Type", "")
    xml_text = raw.decode("utf-8")
    root = ET.fromstring(xml_text)
    assert root.tag == "Response"
    messages = root.findall("Message")
    assert len(messages) == 2
    senior_msg = messages[0].text or ""
    caregiver_msg = messages[1].text or ""
    assert messages[1].attrib.get("to") == "+15550199999"
    assert "LIKELY SCAM" in senior_msg
    assert "Top reasons:" in senior_msg
    assert "Next step:" in senior_msg
    assert "Caregiver Alert" in caregiver_msg
    assert live_links_in(senior_msg) == []
    assert live_links_in(caregiver_msg) == []
    assert len(alerts) == 1
    assert alerts[0]["verdict"] == LIKELY_SCAM
    assert alerts[0]["caregiver_contact"] == "Daughter Sarah"
    assert live_links_in(alerts[0]["share_sheet"]) == []


def test_twilio_sms_webhook_legit_skips_caregiver_alert():
    alerts = []
    cfg = BotConfig(caregiver_callback=alerts.append, caregiver_sms_to="+15550199999")
    form = urlencode({
        "From": "24273",
        "Body": (
            "Chase Fraud Alert: Did you use card ending 4417 for $89.99 at BESTBUY "
            "on Nov 1? Reply YES or NO. We will never ask for your PIN or a code by text."
        ),
    }).encode("utf-8")

    with running_bot(cfg) as (host, port):
        status, _headers, raw = http_request(
            host,
            port,
            "POST",
            "/webhooks/twilio/sms",
            body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    assert status == 200
    root = ET.fromstring(raw.decode("utf-8"))
    messages = root.findall("Message")
    assert len(messages) == 1
    assert "LOOKS SAFE" in (messages[0].text or "")
    assert alerts == []


def test_twilio_sms_webhook_suspicious_triggers_caregiver_alert():
    alerts = []
    cfg = BotConfig(caregiver_callback=alerts.append)
    status, _ctype, xml_text, meta = handle_twilio_sms(
        {"From": "+15550101234", "Body": "Please respond within 24 hours about your appointment."},
        cfg,
    )
    assert status == 200
    assert meta["verdict"] == SUSPICIOUS
    assert meta["caregiver_alert_triggered"] is True
    assert len(alerts) == 1 and alerts[0]["verdict"] == SUSPICIOUS
    assert "SUSPICIOUS" in xml_text


def test_twilio_sms_whatsapp_prefix_and_mms_only():
    status, _ctype, xml_text, meta = handle_twilio_sms(
        {
            "From": "whatsapp:+12135550187",
            "Body": "Go buy Apple gift cards and read me the numbers on the back.",
        }
    )
    assert status == 200 and meta["verdict"] == LIKELY_SCAM
    assert "LIKELY SCAM" in xml_text

    status_mms, _ctype, xml_mms, meta_mms = handle_twilio_sms(
        {"From": "+12135550187", "Body": "", "NumMedia": "1"}
    )
    assert status_mms == 200 and meta_mms["verdict"] is None
    assert "copy and paste the words" in xml_mms


def test_caregiver_http_webhook_delivery():
    received = []

    class CaregiverSink(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append(json.loads(body.decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    sink = ThreadingHTTPServer(("127.0.0.1", 0), CaregiverSink)
    sink_port = sink.server_address[1]
    sink_thread = threading.Thread(target=sink.serve_forever, daemon=True)
    sink_thread.start()

    try:
        cfg = BotConfig(
            caregiver_webhook_url=f"http://127.0.0.1:{sink_port}/caregiver-hook",
            caregiver_contact="Family Group",
        )
        payload = json.dumps({
            "channel": "whatsapp",
            "from": "+12135550187",
            "text": "Microsoft Support: download AnyDesk now so we can fix your computer.",
        }).encode("utf-8")
        with running_bot(cfg) as (host, port):
            status, _headers, raw = http_request(
                host,
                port,
                "POST",
                "/webhooks/message",
                body=payload,
                headers={"Content-Type": "application/json"},
            )
    finally:
        sink.shutdown()
        sink.server_close()
        sink_thread.join(timeout=2)

    assert status == 200
    data = json.loads(raw.decode("utf-8"))
    assert data["verdict"] == LIKELY_SCAM
    assert data["caregiver_alert_triggered"] is True
    assert data["caregiver_alert_delivered"] is True
    assert len(received) == 1
    assert received[0]["event"] == "caregiver_alert"
    assert received[0]["verdict"] == LIKELY_SCAM
    assert received[0]["channel"] == "whatsapp"


def test_inbound_email_webhook_json_and_form_encoded():
    alerts = []
    cfg = BotConfig(caregiver_callback=alerts.append)

    # JSON SendGrid/Postmark style with HTML link-text mismatch
    json_payload = json.dumps({
        "from": "PayPal Service <service.paypal.team@gmail.com>",
        "subject": "Your account has been limited",
        "text": "Confirm your identity within 24 hours.",
        "html": (
            '<p>Your account has been limited. Confirm your identity within 24 hours: '
            '<a href="https://www.paypal.com.account-review.info/login">https://www.paypal.com</a></p>'
        ),
    }).encode("utf-8")

    # Form-encoded Mailgun style for a legitimate email
    form_payload = urlencode({
        "sender": "Chase <no-reply@alertsp.chase.com>",
        "Subject": "Your statement is ready",
        "body-plain": (
            "Your October statement for account ending 4417 is ready. Sign in at "
            "https://www.chase.com or open the Chase Mobile app. We will never ask "
            "for your password or one-time code by email."
        ),
    }).encode("utf-8")

    with running_bot(cfg) as (host, port):
        st1, _h1, raw1 = http_request(
            host,
            port,
            "POST",
            "/webhooks/email",
            body=json_payload,
            headers={"Content-Type": "application/json"},
        )
        st2, _h2, raw2 = http_request(
            host,
            port,
            "POST",
            "/webhooks/email",
            body=form_payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    assert st1 == 200
    d1 = json.loads(raw1.decode("utf-8"))
    assert d1["verdict"] == LIKELY_SCAM
    assert d1["channel"] == "email"
    assert "[LIKELY SCAM]" in d1["reply_subject"]
    assert "SHARE SHEET" in d1["share_sheet"]
    assert "<!DOCTYPE html>" in d1["reply_html"]
    assert d1["caregiver_alert_triggered"] is True
    assert live_links_in(d1["reply_text"]) == []
    assert live_links_in(d1["share_sheet"]) == []

    assert st2 == 200
    d2 = json.loads(raw2.decode("utf-8"))
    assert d2["verdict"] == LOOKS_SAFE
    assert d2["caregiver_alert_triggered"] is False
    assert len(alerts) == 1


def test_generic_message_webhook_call_and_errors():
    call_payload = json.dumps({
        "channel": "call",
        "caller_id": "IRS",
        "text": (
            "Caller: Hello, this is the IRS. A warrant has been issued for your arrest. "
            "Pay with Google Play cards today.\nMe: Are you sure?"
        ),
    }).encode("utf-8")

    with running_bot() as (host, port):
        st_call, _h, raw_call = http_request(
            host,
            port,
            "POST",
            "/webhooks/message",
            body=call_payload,
            headers={"Content-Type": "application/json"},
        )
        st_empty, _h2, _r2 = http_request(
            host,
            port,
            "POST",
            "/webhooks/message",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        st_404, _h3, _r3 = http_request(host, port, "GET", "/does-not-exist")

    assert st_call == 200
    data = json.loads(raw_call.decode("utf-8"))
    assert data["verdict"] == LIKELY_SCAM
    assert data["channel"] == "call"
    assert data["claimed_brand"] == "IRS"
    assert st_empty == 400
    assert st_404 == 404


def test_simulate_forward_cli_offline_all_channels():
    def run_cli(argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    code, out, _ = run_cli([
        "simulate-forward",
        "--channel", "sms",
        "--from", "+12135550187",
        "--text", "USPS: Pay a $1.99 redelivery fee at https://bit.ly/3usps",
        "--caregiver",
    ])
    assert code == 0
    assert "LIKELY SCAM" in out
    assert "CAREGIVER CC STATUS" in out
    assert "Caregiver Alert" in out
    assert live_links_in(out) == []

    code_xml, out_xml, _ = run_cli([
        "simulate-forward",
        "--channel", "sms",
        "--demo", "sms-scam",
        "--format", "twiml",
        "--caregiver-contact", "+15550199999",
    ])
    assert code_xml == 0
    root = ET.fromstring(out_xml)
    assert root.tag == "Response" and len(root.findall("Message")) == 2

    code_email, out_email, _ = run_cli([
        "simulate-forward",
        "--channel", "email",
        "--from", "PayPal <alerts@gmail.com>",
        "--subject", "Account limited",
        "--text", "Verify your account within 24 hours at https://paypal-check.top/login",
        "--format", "json",
    ])
    assert code_email == 0
    parsed = json.loads(out_email)
    assert parsed["verdict"] == LIKELY_SCAM and parsed["channel"] == "email"

    code_call, out_call, _ = run_cli([
        "simulate-forward",
        "--channel", "call",
        "--demo", "call-legit",
        "--caregiver",
    ])
    assert code_call == 0
    assert "LOOKS SAFE" in out_call
    assert "No caregiver alert needed" in out_call

    code_bad, _out_bad, err_bad = run_cli(["simulate-forward", "--demo", "unknown-name"])
    assert code_bad == 2 and "Unknown demo" in err_bad


def test_pure_handlers_never_emit_live_links():
    _, _, xml_text, meta = handle_twilio_sms({
        "From": "alerts@chase-help.example.com",
        "Body": "Visit http://203.0.113.9/login or https://bit.ly/xyz now!",
    })
    assert live_links_in(xml_text) == []
    assert live_links_in(meta["share_sheet"]) == []

    _, email_resp = handle_inbound_email({
        "from": "Chase <alerts@chase-help.example.com>",
        "subject": "Check chase-help.example.com",
        "html": '<a href="http://203.0.113.9/login">www.chase.com</a>',
    })
    assert live_links_in(email_resp["reply_text"]) == []
    assert live_links_in(email_resp["share_sheet"]) == []
    assert live_links_in(email_resp["reply_html"]) == []

    _, msg_resp = handle_message_webhook({
        "channel": "whatsapp",
        "from": "+12135550187",
        "text": "Tap https://www.amazon.com@198.51.100.4/order right away!",
    })
    assert live_links_in(msg_resp["reply_text"]) == []
    assert live_links_in(msg_resp["share_sheet"]) == []
