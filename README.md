# Senior Scam Shield

A scam checker built for older adults so they never have to open a
terminal or run a command to check a suspicious text message (SMS),
email, WhatsApp message, or phone call transcript.

Every check gives:

1. **A verdict**: `LIKELY SCAM`, `SUSPICIOUS`, or `LOOKS SAFE`
2. **How sure we are**: High, Medium, or Low, plus what we could not check
3. **Why**: plain-English reasons, most serious first
4. **What to do now**: simple next steps
5. **A share sheet**: a short summary to hand or send to a trusted family member

The core analysis engine runs **100% offline with zero network calls**.
Nothing you paste or forward is stored or logged. Every web address in
the output is defanged (`hxxps://example[.]com`) so it cannot be clicked
by accident.

Needs Python 3.9 or newer. Zero third-party packages to install.

## Three ways to use it

### 1. Offline Large-Print Mobile PWA with Web Share Target (`pwa/`)

Older adults can install Senior Scam Shield to their phone or computer
home screen and check messages right from their messaging apps:

- **Share straight from Messages, WhatsApp, or Mail**: `pwa/manifest.webmanifest`
  registers a Web Share Target (`?title=&text=&url=`), so tapping
  **Share -> Senior Scam Shield** opens directly into a verdict with zero
  extra typing.
- **100% offline**: `pwa/sw.js` precaches every asset, and `pwa/engine.js`
  is a zero-dependency JavaScript port of the Python multi-channel engine
  verified by automated Python/JS parity tests on all adversarial pairs.
  Zero network requests occur during analysis.
- **Built for older adults**: 21px base large print (with one-tap `A` /
  `A+` / `A++` scaling up to 29px), AAA contrast, huge tap targets,
  SMS/Email/Phone Call tabs, one-tap **Send to a Family Member**
  (`navigator.share`, `sms:`, `mailto:`, and Copy), and one-tap
  **Print Report**.

Preview the PWA locally:

```sh
python3 -m http.server --directory pwa 8080
# Open http://127.0.0.1:8080 in your browser
```

### 2. Forward-to-Check Bot Server (`serve-bot` and offline `simulate-forward`)

Families or community groups can run a lightweight local webhook bot
(pure Python standard library `http.server`, zero database, zero message
logging) so an older adult only has to **forward** a suspicious text,
WhatsApp message, or email to get a calm reply back.

Install the CLI entry point (optional; `python3 -m senior_scam_shield`
also works without installing):

```sh
pip install --no-build-isolation --no-deps .
```

Start the webhook server:

```sh
senior-scam-shield serve-bot --host 127.0.0.1 --port 8787
```

With optional automatic **Caregiver CC** alerts whenever a forwarded
message comes back `LIKELY SCAM` or `SUSPICIOUS` (never triggered on
`LOOKS SAFE`):

```sh
senior-scam-shield serve-bot \
  --port 8787 \
  --caregiver-webhook https://family.example.org/scam-alert \
  --caregiver-sms "+15550199999" \
  --caregiver-contact "Daughter Sarah"
```

Endpoints:

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Health status and endpoint list |
| `/webhooks/twilio/sms` | `POST` | Twilio SMS/MMS/WhatsApp webhook; returns valid TwiML `<Response><Message>...</Message></Response>` with calm plain-English verdict, top reasons, next step, and optional caregiver CC `<Message to="...">` |
| `/webhooks/email` | `POST` | Inbound email webhook (JSON, form-encoded, or multipart SendGrid/Postmark/Mailgun payloads with `from`, `subject`, `text`/`html`); returns plain-English reply, printable HTML, and family share sheet |
| `/webhooks/message` | `POST` | WhatsApp (`/webhooks/whatsapp` alias) or generic JSON/form webhook for SMS, email, or call transcripts |

**Test forwarding 100% offline (no Twilio or cloud account needed):**

```sh
# Simulate forwarding a suspicious SMS with Caregiver CC output
senior-scam-shield simulate-forward --channel sms --demo sms-scam --caregiver

# Print the exact TwiML XML that Twilio would receive
senior-scam-shield simulate-forward --channel sms --demo sms-scam --format twiml

# Simulate forwarding an email or call transcript
senior-scam-shield simulate-forward --channel email \
  --from "PayPal <service.paypal.team@gmail.com>" \
  --subject "Account limited" \
  --text "Verify your account within 24 hours at https://paypal-check.top/login"

senior-scam-shield simulate-forward --channel call --demo call-scam --caregiver
```

### 3. Direct CLI (paste, pipe, or save printable HTML)

```sh
python -m senior_scam_shield message.txt                 # check a saved message
python -m senior_scam_shield < message.txt               # or pipe it in
python -m senior_scam_shield                             # paste, then press Ctrl-D
python -m senior_scam_shield --channel call t.txt        # say what it is: sms, email, call
python -m senior_scam_shield --demo                      # run all built-in samples
python -m senior_scam_shield --demo call-scam            # run one sample
python -m senior_scam_shield --list-demos                # list samples
python -m senior_scam_shield msg.txt --share-only        # only the share sheet
python -m senior_scam_shield msg.txt --html report.html  # printable page
python -m senior_scam_shield msg.txt --save report.txt   # text copy
```

Files are written **only** when you ask with `--html` or `--save`.

## What to paste

Paste the message as you see it. Optional header lines at the top help:

```text
From: Chase <chase.alerts@gmail.com>
Subject: Your account is locked

Your account will be locked within 24 hours...
```

- **SMS**: `From: 24273` (or a phone number), a blank line, then the text.
- **Email**: `From:`, `Subject:`, optional `Reply-To:`, then the body.
  Pasted HTML is fine: link text and real link targets are compared.
- **Call**: optional `Caller ID:` line, then lines like `Caller: ...` and `Me: ...`.

The channel is detected automatically (a `Subject:` or email address means
email, two speakers means a call, otherwise SMS). Use `--channel` to override.

Sender details are **never trusted**. Anyone can type a fake `From:` line,
so a real-looking sender never makes a message look safer. Only mismatches
count against it.

## How it decides

Each check adds a signal with a weight. Weights are added up:
45 or more is `LIKELY SCAM`, 15 or more is `SUSPICIOUS`, below that is
`LOOKS SAFE`. One very serious signal (like a gift card request) is enough
on its own for `LIKELY SCAM`.

| Check | Examples | Module |
|---|---|---|
| Text classification | rushing you, threats of arrest, "keep this secret", prizes, "your account is locked" | `text_signals.py` |
| Dangerous requests | gift cards, sharing a code, AnyDesk/TeamViewer, passwords/PINs, wire transfers, crypto ATMs, "safe account" | `dangerous_requests.py` |
| Link analysis | punycode and lookalike letters, `@` tricks, number-only addresses, short links, link text that differs from the real link, odd ports, sign-in pages without https, brand names in fake addresses | `urls.py` |
| Impersonation | claims to be a bank, agency, or brand but sent from a free mailbox, a lookalike domain, a personal phone number, with a different Reply-To, or linking somewhere else | `impersonation.py` |

Protective sentences are not counted: "We will **never** ask for your code"
is how real banks talk, and it does not trigger the code-request check.

**Honest uncertainty.** Confidence drops when the message is very short,
the sender is unknown or a regular number, caller ID was given (it can be
faked), or there is a link we cannot check offline. When confidence is Low,
or the verdict is `SUSPICIOUS`, the report says so and suggests a person
check it. `LOOKS SAFE` always says it is not a promise.

## Reports

- **Text** (default): large-print style, short lines, clear headings.
- **HTML** (`--html`): one self-contained page with big type, no scripts,
  no links, no outside files. It prints cleanly; the share sheet prints
  on its own page.
- **Share sheet** (`--share-only`): what was received, what the tool found,
  what to do. Made to hand to someone you trust.

## Tests

pytest is optional. Tests are plain asserts. Node.js is used for the
Python/JS parity suite.

```sh
python -m tests       # no pytest needed
python -m pytest      # if pytest is installed
```

- **Adversarial pairs** (`tests/test_adversarial.py`): 11 real-looking
  messages from banks, PayPal, Amazon, Apple, USPS, Medicare, and the IRS.
  Each has a spoofed twin built from it by a few text replacements. Every
  real one must be `LOOKS SAFE`; every twin must be `LIKELY SCAM`.
- **Forward-to-check bot and simulator** (`tests/test_bot.py`): live HTTP
  webhook tests for Twilio TwiML, inbound email (JSON and form-encoded),
  WhatsApp/generic JSON, `/health`, Caregiver CC triggers and webhook
  delivery, defanged output checks, and offline `simulate-forward` CLI.
- **Python/JS parity and PWA validation** (`tests/test_pwa_parity.py`):
  verifies `pwa/engine.js` produces identical verdicts, confidence, scores,
  signals, uncertainty notes, and next steps to Python across all 11
  adversarial pairs, all built-in samples, and edge cases, plus validates
  `manifest.webmanifest` Share Target, `sw.js` offline precaching, and
  large-print accessibility rules.
- **Safety** (`tests/test_safety.py`): analysis and offline simulator run
  with sockets blocked, no files are written per run, output has no live
  links, and core engine modules are scanned to forbid network and storage
  imports.

## Layout

```text
pyproject.toml               PEP 621 package metadata and senior-scam-shield script
senior_scam_shield/
  message.py                 parse headers, HTML, links; detect channel
  text_signals.py            pressure, threats, secrecy, prizes, account problems
  dangerous_requests.py      money, gift cards, codes, remote access, passwords
  urls.py                    link checks and defanging (urllib.parse only)
  brands.py                  known banks, agencies, brands, and their domains
  impersonation.py           claims versus sender, channel, and links
  verdict.py                 combine signals into a verdict and next steps
  report.py                  text report, HTML report, share sheet
  samples.py                 built-in demo messages
  bot.py                     stdlib webhook bot server (Twilio, email, WhatsApp) and caregiver CC
  cli.py                     CLI, serve-bot, and offline simulate-forward
pwa/
  index.html                 large-print senior-first offline checker UI
  styles.css                 AAA high-contrast scalable styles + print layout
  engine.js                  zero-dependency JS port of the multi-channel engine
  app.js                     Web Share Target intake, family share sheet, print
  manifest.webmanifest       PWA manifest with Share Target (?title=&text=&url=)
  sw.js                      offline-first Service Worker
  icons/                     SVG and PNG home-screen icons
tests/                       plain-assert tests; run with python -m tests
```

## Limits

This tool reads text only. It cannot visit websites, look up phone numbers,
or know who really sent a message. It can miss new tricks and can be wrong.
When in doubt, call the company using the number on your card or bill, and
talk to someone you trust.
