"""Command line: paste a message (stdin or file), get a report,
simulate a forwarded SMS/email/call offline, or run the webhook bot server.

Nothing is written to disk unless you ask for it with --save or --html.
"""

import argparse
import json
import sys

from .report import render_html, render_share_sheet, render_text
from .samples import get_sample, sample_names
from .verdict import analyze


def build_parser():
    parser = argparse.ArgumentParser(
        prog="senior-scam-shield",
        description="Check a text message, email, or phone call transcript for scam signs. "
                    "Works offline. Nothing you paste is sent or stored.",
        epilog="Extra commands:\n"
               "  serve-bot         Start the local forward-to-check webhook bot server\n"
               "  simulate-forward  Test SMS, email, WhatsApp, or call forwarding offline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", nargs="?", help="file with the message (default: read from stdin)")
    parser.add_argument("--channel", choices=("auto", "sms", "email", "call"), default="auto",
                        help="what kind of message it is (default: auto-detect)")
    parser.add_argument("--demo", nargs="?", const="all", metavar="NAME",
                        help="run built-in samples (all, or one name from --list-demos)")
    parser.add_argument("--list-demos", action="store_true", help="list built-in samples")
    parser.add_argument("--share-only", action="store_true", help="print only the share sheet")
    parser.add_argument("--save", metavar="PATH", help="also save the text report to this file")
    parser.add_argument("--html", metavar="PATH", help="also save a printable HTML report to this file")
    return parser


def build_serve_bot_parser():
    parser = argparse.ArgumentParser(
        prog="senior-scam-shield serve-bot",
        description="Run the local forward-to-check webhook server for Twilio SMS/MMS, "
                    "inbound email, and WhatsApp/JSON webhooks. Pure stdlib, zero storage.",
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787,
                        help="port to listen on (default: 8787)")
    parser.add_argument("--caregiver-webhook", default="", metavar="URL",
                        help="optional HTTP/HTTPS webhook URL notified on LIKELY SCAM or SUSPICIOUS")
    parser.add_argument("--caregiver-sms", default="", metavar="PHONE",
                        help="optional phone number CC'd via TwiML on LIKELY SCAM or SUSPICIOUS")
    parser.add_argument("--caregiver-contact", default="", metavar="CONTACT",
                        help="optional caregiver label or contact included in alert summaries")
    return parser


def build_simulate_forward_parser():
    parser = argparse.ArgumentParser(
        prog="senior-scam-shield simulate-forward",
        description="Simulate forwarding a suspicious SMS, email, WhatsApp message, or call "
                    "transcript to the bot completely offline (no Twilio or cloud account needed).",
    )
    parser.add_argument("file", nargs="?", help="optional file with the message (else --text, --demo, or stdin)")
    parser.add_argument("--channel", choices=("sms", "email", "call", "whatsapp", "auto"), default=None,
                        help="forwarded channel (default: sms, or sample channel with --demo)")
    parser.add_argument("--from", dest="sender", default="",
                        help="sender phone number, email address, or Caller ID")
    parser.add_argument("--sender", dest="sender_alt", default="",
                        help="alias for --from")
    parser.add_argument("--subject", default="", help="email subject line")
    parser.add_argument("--reply-to", default="", help="email Reply-To address")
    parser.add_argument("--text", default="", help="message body inline")
    parser.add_argument("--demo", metavar="NAME", help="simulate a built-in demo sample")
    parser.add_argument("--caregiver", action="store_true",
                        help="show the automatic caregiver CC alert when risky")
    parser.add_argument("--caregiver-contact", default="",
                        help="optional caregiver phone/email/name for the simulated CC alert")
    parser.add_argument("--format", dest="output_format", choices=("reply", "twiml", "json"),
                        default="reply", help="output format (default: reply)")
    return parser


def read_input(path):
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    if sys.stdin.isatty():
        print("Paste the message below. When done, press Ctrl-D "
              "(on Windows: Ctrl-Z, then Enter).\n", file=sys.stderr)
    return sys.stdin.read()


def save_report(path, content):
    """The only place a file is written, and only when the user asks."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    print(f"Saved: {path}", file=sys.stderr)


def report_for(analysis, share_only):
    return render_share_sheet(analysis) + "\n" if share_only else render_text(analysis)


def run_demo(name, share_only):
    names = sample_names() if name == "all" else [name]
    for sample in names:
        if sample not in sample_names():
            print(f"Unknown demo '{sample}'. Try: {', '.join(sample_names())}", file=sys.stderr)
            return 2
        channel, _expected, text = get_sample(sample)
        print(f"\n######## DEMO: {sample} ########\n")
        print(report_for(analyze(text, channel), share_only))
    return 0


def run_serve_bot(argv):
    args = build_serve_bot_parser().parse_args(argv)
    from .bot import BotConfig, serve_bot

    config = BotConfig(
        host=args.host,
        port=args.port,
        caregiver_webhook_url=args.caregiver_webhook,
        caregiver_sms_to=args.caregiver_sms,
        caregiver_contact=args.caregiver_contact,
    )
    return serve_bot(config)


def run_simulate_forward(argv):
    args = build_simulate_forward_parser().parse_args(argv)
    from .bot import (
        BotConfig,
        handle_inbound_email,
        handle_message_webhook,
        handle_twilio_sms,
    )

    sender = args.sender or args.sender_alt
    channel = args.channel
    if args.demo:
        if args.demo not in sample_names():
            print(f"Unknown demo '{args.demo}'. Try: {', '.join(sample_names())}", file=sys.stderr)
            return 2
        sample_channel, _expected, text = get_sample(args.demo)
        channel = channel or sample_channel
    elif args.text:
        text = args.text
    else:
        text = read_input(args.file)

    if not text.strip():
        print("No message was given. Pass --text, --demo, a file, or stdin.", file=sys.stderr)
        return 2

    channel = channel or "sms"
    caregiver_alerts = []
    config = BotConfig(
        caregiver_contact=args.caregiver_contact,
        caregiver_sms_to=args.caregiver_contact if args.output_format == "twiml" and args.caregiver_contact else "",
        caregiver_callback=caregiver_alerts.append if (args.caregiver or args.caregiver_contact) else None,
    )

    if args.output_format == "twiml" or channel == "sms":
        fields = {"Body": text}
        if sender:
            fields["From"] = sender
        status, _ctype, twiml, meta = handle_twilio_sms(fields, config)
        if status >= 400:
            print(twiml, file=sys.stderr)
            return 2
        if args.output_format == "twiml":
            print(twiml)
            return 0
        if args.output_format == "json":
            print(json.dumps(meta, indent=2))
            return 0
        reply_text = meta["reply_text"]
        result_meta = meta
    elif channel == "email":
        payload = {"text": text}
        if sender:
            payload["from"] = sender
        if args.subject:
            payload["subject"] = args.subject
        if args.reply_to:
            payload["reply_to"] = args.reply_to
        status, result_meta = handle_inbound_email(payload, config)
        if status >= 400:
            print(result_meta.get("message", "Invalid email input."), file=sys.stderr)
            return 2
        if args.output_format == "json":
            print(json.dumps(result_meta, indent=2))
            return 0
        reply_text = f"Subject: {result_meta['reply_subject']}\n\n{result_meta['reply_text']}"
    else:
        payload = {"channel": channel, "text": text}
        if sender:
            if channel == "call":
                payload["caller_id"] = sender
            else:
                payload["from"] = sender
        if args.subject:
            payload["subject"] = args.subject
        if args.reply_to:
            payload["reply_to"] = args.reply_to
        status, result_meta = handle_message_webhook(payload, config)
        if status >= 400:
            print(result_meta.get("message", "Invalid message input."), file=sys.stderr)
            return 2
        if args.output_format == "json":
            print(json.dumps(result_meta, indent=2))
            return 0
        reply_text = result_meta["reply_text"]

    print(f"=== SIMULATED FORWARD ({channel.upper()}, 100% OFFLINE) ===\n")
    print(reply_text)
    if args.caregiver or args.caregiver_contact:
        print("\n=== CAREGIVER CC STATUS ===")
        if result_meta.get("caregiver_alert_triggered") and result_meta.get("caregiver_alert"):
            print(result_meta["caregiver_alert"]["summary_text"])
        else:
            print("No caregiver alert needed (verdict is LOOKS SAFE).")
    return 0


def main(argv=None):
    tokens = list(sys.argv[1:] if argv is None else argv)
    if tokens and tokens[0] == "serve-bot":
        return run_serve_bot(tokens[1:])
    if tokens and tokens[0] == "simulate-forward":
        return run_simulate_forward(tokens[1:])
    args = build_parser().parse_args(tokens)
    if args.list_demos:
        print("\n".join(sample_names()))
        return 0
    if args.demo:
        return run_demo(args.demo, args.share_only)
    text = read_input(args.file)
    if not text.strip():
        print("No message was given. Paste a message, or try --demo.", file=sys.stderr)
        return 2
    analysis = analyze(text, None if args.channel == "auto" else args.channel)
    print(report_for(analysis, args.share_only), end="")
    if args.save:
        save_report(args.save, render_text(analysis))
    if args.html:
        save_report(args.html, render_html(analysis))
    return 0
