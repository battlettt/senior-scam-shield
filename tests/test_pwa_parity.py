"""Python <-> JavaScript parity tests and Offline Share Target PWA validation."""

import json
from pathlib import Path
import re
import subprocess

from senior_scam_shield import analyze
from senior_scam_shield.samples import get_sample, sample_names
from senior_scam_shield.urls import defang_text
from tests.test_adversarial import PAIRS, make_twin
from tests.test_safety import live_links_in

ROOT = Path(__file__).resolve().parent.parent
PWA_DIR = ROOT / "pwa"


def _run_js_batch(cases):
    script = """
    const fs = require("fs");
    const eng = require(process.argv[1]);
    const cases = JSON.parse(fs.readFileSync(0, "utf8"));
    const results = cases.map(([label, text, channel]) => {
      const r = eng.analyze(text, channel);
      return {
        label,
        verdict: r.verdict,
        confidence: r.confidence,
        score: r.score,
        channel: r.message.channel,
        claimed_brand: r.claimed_brand,
        signals: r.signals.map((s) => [s.code, s.weight]),
        uncertainty: r.uncertainty,
        next_steps: r.next_steps,
        share_sheet: eng.renderShareSheet(r),
      };
    });
    process.stdout.write(JSON.stringify(results));
    """
    proc = subprocess.run(
        ["node", "-e", script, str(PWA_DIR / "engine.js")],
        input=json.dumps(cases),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def test_python_js_parity_on_all_adversarial_pairs():
    cases = []
    for name, channel, legit, replacements in PAIRS:
        twin = make_twin(legit, replacements)
        for variant, body in (("legit", legit), ("twin", twin)):
            cases.append([f"{name}:{variant}:explicit", body, channel])
            cases.append([f"{name}:{variant}:auto", body, None])

    js_results = _run_js_batch(cases)
    assert len(js_results) == len(PAIRS) * 4

    for (label, text, channel), jr in zip(cases, js_results):
        pr = analyze(text, channel)
        assert jr["verdict"] == pr.verdict, (label, pr.verdict, jr["verdict"])
        assert jr["confidence"] == pr.confidence, (label, pr.confidence, jr["confidence"])
        assert jr["score"] == pr.score, (label, pr.score, jr["score"])
        assert jr["channel"] == pr.message.channel, (label, pr.message.channel, jr["channel"])
        assert jr["claimed_brand"] == pr.claimed_brand, (label, pr.claimed_brand, jr["claimed_brand"])
        assert jr["signals"] == [[s.code, s.weight] for s in pr.signals], (label, pr.signals, jr["signals"])
        assert jr["uncertainty"] == pr.uncertainty, (label, pr.uncertainty, jr["uncertainty"])
        assert jr["next_steps"] == pr.next_steps, (label, pr.next_steps, jr["next_steps"])
        assert live_links_in(jr["share_sheet"]) == [], label


def test_python_js_parity_on_samples_and_edge_cases():
    cases = []
    for name in sample_names():
        ch, _, text = get_sample(name)
        cases.append([f"sample:{name}:explicit", text, ch])
        cases.append([f"sample:{name}:auto", text, None])

    edge_cases = [
        ("raw-cyrillic-homoglyph", "From: Apple <a@apple.com>\n\nSign in at https://\u0430pple.com/login", "email"),
        ("single-pressure-suspicious", "Please respond within 24 hours about your appointment time.", "sms"),
        ("short-unsure", "Hi, is this still your number?", "sms"),
        ("protective-negation", "Chase: We will never ask for your password, PIN, or security code.", "sms"),
        ("reply-to-mismatch", "From: billing@example.org\nReply-To: thief@other.org\nSubject: Hi\n\nSee invoice.", "email"),
        ("markdown-mismatch", "Check [www.chase.com](https://evil-site.xyz/login) now.", "sms"),
        ("ipv6-link", "Open http://[2001:db8::1]/login to confirm your account.", "sms"),
    ]
    for label, text, ch in edge_cases:
        cases.append([label, text, ch])

    js_results = _run_js_batch(cases)
    for (label, text, channel), jr in zip(cases, js_results):
        pr = analyze(text, channel)
        assert jr["verdict"] == pr.verdict, (label, pr.verdict, jr["verdict"])
        assert jr["confidence"] == pr.confidence, (label, pr.confidence, jr["confidence"])
        assert jr["score"] == pr.score, (label, pr.score, jr["score"])
        assert jr["channel"] == pr.message.channel, (label, pr.message.channel, jr["channel"])
        assert jr["signals"] == [[s.code, s.weight] for s in pr.signals], (label, pr.signals, jr["signals"])
        assert jr["uncertainty"] == pr.uncertainty, (label, pr.uncertainty, jr["uncertainty"])


def test_python_js_defang_parity():
    samples = [
        "Visit https://evil.com/login and http://203.0.113.9/x",
        "Email service@paypal.com or see www.chase.com today.",
        "Already defanged hxxps://example[.]com stays safe.",
    ]
    script = """
    const fs = require("fs");
    const eng = require(process.argv[1]);
    const items = JSON.parse(fs.readFileSync(0, "utf8"));
    process.stdout.write(JSON.stringify(items.map((t) => eng.defangText(t))));
    """
    proc = subprocess.run(
        ["node", "-e", script, str(PWA_DIR / "engine.js")],
        input=json.dumps(samples),
        text=True,
        capture_output=True,
        check=True,
    )
    js_out = json.loads(proc.stdout)
    for text, got in zip(samples, js_out):
        assert got == defang_text(text)
        assert live_links_in(got) == []


def test_pwa_manifest_share_target_and_icons():
    manifest_path = PWA_DIR / "manifest.webmanifest"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["name"] == "Senior Scam Shield"
    assert manifest["display"] == "standalone"
    assert manifest["start_url"].endswith("index.html")

    share_target = manifest.get("share_target")
    assert isinstance(share_target, dict)
    assert share_target["action"].endswith("index.html")
    assert share_target["method"] == "GET"
    assert share_target["params"] == {"title": "title", "text": "text", "url": "url"}

    icons = manifest.get("icons", [])
    assert len(icons) >= 2
    for icon in icons:
        icon_file = (PWA_DIR / icon["src"]).resolve()
        assert icon_file.is_file(), icon["src"]
        if icon["type"] == "image/png":
            assert icon_file.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_pwa_service_worker_precaches_existing_assets_offline():
    sw_text = (PWA_DIR / "sw.js").read_text(encoding="utf-8")
    assert "caches.open" in sw_text
    assert "ignoreSearch: true" in sw_text
    assert "http://" not in sw_text and "https://" not in sw_text

    match = re.search(r"PRECACHE_ASSETS\s*=\s*\[(.*?)\];", sw_text, re.S)
    assert match, "PRECACHE_ASSETS array missing"
    assets = re.findall(r'"([^"]+)"', match.group(1))
    assert "./index.html" in assets and "./engine.js" in assets and "./styles.css" in assets
    for asset in assets:
        if asset == "./":
            continue
        assert (PWA_DIR / asset).is_file(), asset


def test_pwa_html_css_js_large_print_offline_and_features():
    html_text = (PWA_DIR / "index.html").read_text(encoding="utf-8")
    css_text = (PWA_DIR / "styles.css").read_text(encoding="utf-8")
    app_text = (PWA_DIR / "app.js").read_text(encoding="utf-8")

    # Zero external CDNs or network links in PWA shell
    for content in (html_text, css_text):
        assert "http://" not in content and "https://" not in content
        assert "\u2014" not in content  # no em-dashes

    assert 'rel="manifest" href="./manifest.webmanifest"' in html_text
    assert "Send to a Family Member" in html_text
    assert "Print Report" in html_text
    assert "Text Message (SMS)" in html_text
    assert "Email" in html_text
    assert "Phone Call" in html_text

    # 20px+ base font size and print styles
    size_match = re.search(r"--base-size:\s*(\d+)px", css_text)
    assert size_match and int(size_match.group(1)) >= 20
    assert "@media print" in css_text

    # Share target intake, family share sheet, print, and SW registration
    assert "URLSearchParams" in app_text
    assert 'params.get("title")' in app_text
    assert 'params.get("text")' in app_text
    assert 'params.get("url")' in app_text
    assert "navigator.share" in app_text
    assert "sms:?&body=" in app_text
    assert "mailto:?subject=" in app_text
    assert "window.print()" in app_text
    assert 'register("./sw.js")' in app_text
