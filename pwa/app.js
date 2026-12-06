/* Senior Scam Shield PWA UI controller.
 * Runs 100% locally via window.SeniorScamShield (engine.js).
 * Supports Web Share Target (?title=&text=&url=), Family Share Sheet,
 * Print Report, large-print scaling, and offline Service Worker registration.
 */

(function () {
  "use strict";

  const Engine = window.SeniorScamShield;
  if (!Engine) return;

  const CHANNEL_COPY = {
    sms: {
      senderLabel: "Who sent it? (optional)",
      senderHint: "Phone number, short code (like 24273), or name if shown.",
      bodyLabel: "2. Paste or type the text message",
      bodyHint: "Paste the whole message. Links will never be opened or clicked.",
      placeholder: "Paste the text message here...",
      showSubject: false,
    },
    email: {
      senderLabel: "Who sent the email? (optional)",
      senderHint: "For example: Chase <no-reply@alertsp.chase.com> or alerts@gmail.com.",
      bodyLabel: "2. Paste the email text",
      bodyHint: "Paste the email body. Any links are checked safely without opening them.",
      placeholder: "Paste the email here...",
      showSubject: true,
    },
    call: {
      senderLabel: "Caller ID shown on phone (optional)",
      senderHint: "For example: Wells Fargo, IRS, or a phone number. Remember Caller ID can be faked.",
      bodyLabel: "2. Type or paste what the caller said",
      bodyHint: "You can write simple lines like 'Caller: ...' or a short summary of what they asked for.",
      placeholder: "Example: Caller said my computer has a virus and asked me to install AnyDesk...",
      showSubject: false,
    },
  };

  const EXAMPLES = {
    "sms-scam": {
      channel: "sms",
      sender: "+1 (213) 555-0187",
      subject: "",
      body:
        "USPS: Your package is on hold due to an incomplete address. " +
        "Pay a $1.99 redelivery fee within 24 hours or it will be returned: " +
        "https://bit.ly/3usps-redeliver",
    },
    "sms-legit": {
      channel: "sms",
      sender: "24273",
      subject: "",
      body:
        "Chase Fraud Alert: Did you use card ending 4417 for $89.99 at BESTBUY on Nov 1? " +
        "Reply YES or NO. We will never ask for your PIN or a code by text. Reply STOP to end texts.",
    },
    "call-scam": {
      channel: "call",
      sender: "Microsoft Support",
      subject: "",
      body:
        "Caller: Hello, this is Microsoft Windows Support. Your computer has been infected with a virus.\n" +
        "Me: Oh no. What do I do?\n" +
        "Caller: Do not hang up. Please download AnyDesk so I can fix your computer. " +
        "Then buy two $500 Target gift cards and read me the numbers on the back. " +
        "Don't tell anyone at the store what they are for.",
    },
  };

  let currentChannel = "sms";
  let lastAnalysis = null;
  let lastShareSheet = "";

  const tabs = Array.from(document.querySelectorAll(".channel-tab"));
  const sizeButtons = Array.from(document.querySelectorAll(".size-btn"));
  const senderLabel = document.getElementById("sender-label");
  const senderHint = document.getElementById("sender-hint");
  const senderInput = document.getElementById("sender-input");
  const subjectField = document.getElementById("subject-field");
  const subjectInput = document.getElementById("subject-input");
  const bodyLabel = document.getElementById("body-label");
  const bodyHint = document.getElementById("body-hint");
  const bodyInput = document.getElementById("body-input");
  const checkForm = document.getElementById("check-form");
  const clearBtn = document.getElementById("clear-btn");
  const formError = document.getElementById("form-error");
  const shareArrivalBanner = document.getElementById("share-arrival-banner");
  const offlineStatus = document.getElementById("offline-status");

  const resultSection = document.getElementById("result-section");
  const verdictBanner = document.getElementById("verdict-banner");
  const verdictTitle = document.getElementById("verdict-title");
  const verdictMeaning = document.getElementById("verdict-meaning");
  const confidenceLine = document.getElementById("confidence-line");
  const uncertaintyList = document.getElementById("uncertainty-list");
  const reasonsList = document.getElementById("reasons-list");
  const noReasonsMsg = document.getElementById("no-reasons-msg");
  const stepsList = document.getElementById("steps-list");
  const shareSheetPre = document.getElementById("share-sheet-pre");

  const familyShareBtn = document.getElementById("family-share-btn");
  const familySharePanel = document.getElementById("family-share-panel");
  const smsFamilyLink = document.getElementById("sms-family-link");
  const emailFamilyLink = document.getElementById("email-family-link");
  const copyShareBtn = document.getElementById("copy-share-btn");
  const shareStatus = document.getElementById("share-status");
  const printBtn = document.getElementById("print-btn");

  function setChannel(channel) {
    if (!CHANNEL_COPY[channel]) channel = "sms";
    currentChannel = channel;
    const copy = CHANNEL_COPY[channel];
    tabs.forEach((tab) => {
      tab.setAttribute("aria-selected", tab.dataset.channel === channel ? "true" : "false");
    });
    senderLabel.textContent = copy.senderLabel;
    senderHint.textContent = copy.senderHint;
    bodyLabel.textContent = copy.bodyLabel;
    bodyHint.textContent = copy.bodyHint;
    bodyInput.placeholder = copy.placeholder;
    subjectField.classList.toggle("hidden", !copy.showSubject);
  }

  function setTextSize(size) {
    document.documentElement.classList.remove("size-large", "size-xl");
    if (size === "large") document.documentElement.classList.add("size-large");
    if (size === "xl") document.documentElement.classList.add("size-xl");
    sizeButtons.forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.size === size ? "true" : "false");
    });
  }

  function assembleRawInput() {
    const body = bodyInput.value.trim();
    if (!body) return "";
    if (/^\s*(?:from|sender|subject|reply-to|caller id|number)\s*:/i.test(body)) {
      return body;
    }
    const headers = [];
    const sender = senderInput.value.trim();
    const subject = subjectInput.value.trim();
    if (sender) {
      headers.push((currentChannel === "call" ? "Caller ID: " : "From: ") + sender);
    }
    if (currentChannel === "email" && subject) {
      headers.push("Subject: " + subject);
    }
    return headers.length ? headers.join("\n") + "\n\n" + body : body;
  }

  function showError(message) {
    formError.textContent = message;
    formError.classList.remove("hidden");
  }

  function clearError() {
    formError.textContent = "";
    formError.classList.add("hidden");
  }

  function renderReport(analysis) {
    lastAnalysis = analysis;
    lastShareSheet = Engine.renderShareSheet(analysis);

    const slug = analysis.verdict.replace(/\s+/g, "-");
    verdictBanner.className = "verdict-banner verdict-" + slug;
    const prefix =
      analysis.verdict === Engine.LIKELY_SCAM
        ? "STOP: "
        : analysis.verdict === Engine.SUSPICIOUS
        ? "CAUTION: "
        : "CHECKED: ";
    verdictTitle.textContent = prefix + analysis.verdict;
    verdictMeaning.textContent = Engine.VERDICT_MEANING[analysis.verdict];

    confidenceLine.textContent =
      analysis.confidence + " - " + Engine.CONFIDENCE_MEANING[analysis.confidence];

    uncertaintyList.innerHTML = "";
    analysis.uncertainty.forEach((note) => {
      const li = document.createElement("li");
      li.textContent = Engine.defangText(note);
      uncertaintyList.appendChild(li);
    });

    reasonsList.innerHTML = "";
    if (analysis.signals.length === 0) {
      noReasonsMsg.classList.remove("hidden");
    } else {
      noReasonsMsg.classList.add("hidden");
      analysis.signals.forEach((signal) => {
        const label = Engine.severityLabel(signal.weight);
        const li = document.createElement("li");
        li.className = "reason-card sev-" + label.replace(/\s+/g, "-");

        const badge = document.createElement("span");
        badge.className = "reason-badge";
        badge.textContent = label;
        li.appendChild(badge);

        const headline = document.createElement("p");
        headline.className = "reason-headline";
        headline.textContent = Engine.defangText(signal.reason);
        li.appendChild(headline);

        const explain = document.createElement("p");
        explain.className = "reason-explain";
        explain.textContent = Engine.defangText(signal.explain);
        li.appendChild(explain);

        if (signal.evidence) {
          const ev = document.createElement("p");
          ev.className = "reason-evidence";
          ev.textContent = "What we found: " + Engine.defangText(signal.evidence);
          li.appendChild(ev);
        }
        reasonsList.appendChild(li);
      });
    }

    stepsList.innerHTML = "";
    analysis.next_steps.forEach((step) => {
      const li = document.createElement("li");
      li.textContent = Engine.defangText(step);
      stepsList.appendChild(li);
    });

    shareSheetPre.textContent = lastShareSheet;

    const encodedBody = encodeURIComponent(lastShareSheet);
    const emailSubject = encodeURIComponent(
      "Can you check this message for me? (" + analysis.verdict + ")"
    );
    smsFamilyLink.setAttribute("href", "sms:?&body=" + encodedBody);
    emailFamilyLink.setAttribute(
      "href",
      "mailto:?subject=" + emailSubject + "&body=" + encodedBody
    );

    familySharePanel.classList.add("hidden");
    shareStatus.classList.add("hidden");
    resultSection.classList.remove("hidden");
    resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function runCheck(useAutoChannel) {
    clearError();
    const raw = assembleRawInput();
    if (!raw) {
      showError("Please paste or type the message you want to check first.");
      bodyInput.focus();
      return;
    }
    const analysis = Engine.analyze(raw, useAutoChannel ? null : currentChannel);
    if (useAutoChannel && CHANNEL_COPY[analysis.message.channel]) {
      setChannel(analysis.message.channel);
    }
    renderReport(analysis);
  }

  function handleShareTargetParams() {
    const params = new URLSearchParams(window.location.search);
    const title = (params.get("title") || "").trim();
    const text = (params.get("text") || "").trim();
    const sharedUrl = (params.get("url") || "").trim();
    if (!title && !text && !sharedUrl) return;

    const parts = [];
    if (text) parts.push(text);
    if (sharedUrl && (!text || !text.includes(sharedUrl))) {
      parts.push(sharedUrl);
    }
    let combined = parts.join("\n").trim();
    if (title) {
      if (combined && !combined.toLowerCase().includes(title.toLowerCase())) {
        if (/^subject:/i.test(title) || combined.includes("@")) {
          subjectInput.value = title.replace(/^subject:\s*/i, "");
        } else {
          combined = title + "\n\n" + combined;
        }
      } else if (!combined) {
        combined = title;
      }
    }

    bodyInput.value = combined;
    shareArrivalBanner.classList.remove("hidden");
    runCheck(true);
  }

  function updateOfflineBadge() {
    if (!offlineStatus) return;
    offlineStatus.textContent = navigator.onLine
      ? "Works 100% Offline"
      : "Offline Mode Active";
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => setChannel(tab.dataset.channel));
  });

  sizeButtons.forEach((btn) => {
    btn.addEventListener("click", () => setTextSize(btn.dataset.size));
  });

  checkForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runCheck(false);
  });

  clearBtn.addEventListener("click", () => {
    senderInput.value = "";
    subjectInput.value = "";
    bodyInput.value = "";
    lastAnalysis = null;
    lastShareSheet = "";
    clearError();
    shareArrivalBanner.classList.add("hidden");
    resultSection.classList.add("hidden");
    familySharePanel.classList.add("hidden");
    bodyInput.focus();
  });

  document.querySelectorAll(".btn-example").forEach((btn) => {
    btn.addEventListener("click", () => {
      const example = EXAMPLES[btn.dataset.example];
      if (!example) return;
      setChannel(example.channel);
      senderInput.value = example.sender;
      subjectInput.value = example.subject;
      bodyInput.value = example.body;
      shareArrivalBanner.classList.add("hidden");
      runCheck(false);
    });
  });

  familyShareBtn.addEventListener("click", async () => {
    if (!lastAnalysis || !lastShareSheet) return;
    familySharePanel.classList.remove("hidden");
    if (typeof navigator.share === "function") {
      try {
        await navigator.share({
          title: "Senior Scam Shield: " + lastAnalysis.verdict,
          text: lastShareSheet,
        });
        shareStatus.textContent = "Shared with your family member.";
        shareStatus.classList.remove("hidden");
        return;
      } catch (_err) {
        // User cancelled or share sheet unavailable; keep sms:/mailto:/copy buttons visible.
      }
    }
    familySharePanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  copyShareBtn.addEventListener("click", async () => {
    if (!lastShareSheet) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(lastShareSheet);
      } else {
        const helper = document.createElement("textarea");
        helper.value = lastShareSheet;
        document.body.appendChild(helper);
        helper.select();
        document.execCommand("copy");
        document.body.removeChild(helper);
      }
      shareStatus.textContent = "Copied! You can now paste it into a text or email.";
      shareStatus.classList.remove("hidden");
    } catch (_err) {
      shareStatus.textContent = "Please highlight the Share Sheet below and copy it.";
      shareStatus.classList.remove("hidden");
    }
  });

  printBtn.addEventListener("click", () => {
    window.print();
  });

  window.addEventListener("online", updateOfflineBadge);
  window.addEventListener("offline", updateOfflineBadge);
  updateOfflineBadge();

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js").catch(() => {
        // Ignore registration errors when opened via file://
      });
    });
  }

  setChannel("sms");
  handleShareTargetParams();
})();
