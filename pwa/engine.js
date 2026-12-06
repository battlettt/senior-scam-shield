/* Senior Scam Shield - Zero-dependency offline JavaScript engine.
 * Exact parity port of senior_scam_shield/ (models, brands, urls, message,
 * text_signals, dangerous_requests, impersonation, verdict, report).
 * Runs 100% locally in the browser or Node.js with zero network requests.
 */

(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.SeniorScamShield = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  // ----- models ------------------------------------------------------------

  const VERY_SERIOUS = 45;
  const SERIOUS = 30;
  const CAUTION = 15;
  const MINOR = 8;

  const LIKELY_SCAM = "LIKELY SCAM";
  const SUSPICIOUS = "SUSPICIOUS";
  const LOOKS_SAFE = "LOOKS SAFE";
  const VERDICTS = [LIKELY_SCAM, SUSPICIOUS, LOOKS_SAFE];

  const SCAM_SCORE = 45;
  const SUSPICIOUS_SCORE = 15;
  const SHORT_MESSAGE_WORDS = 12;

  const NOT_SURE =
    "We are not sure about this one. Please ask a person you trust " +
    "to look at it before you do anything.";

  function severityLabel(weight) {
    if (weight >= VERY_SERIOUS) return "VERY SERIOUS";
    if (weight >= SERIOUS) return "SERIOUS";
    if (weight >= CAUTION) return "CAUTION";
    return "MINOR";
  }

  function makeSignal(code, weight, reason, explain, evidence, advice) {
    return {
      code,
      weight,
      reason,
      explain,
      evidence: evidence || "",
      advice: advice || "",
    };
  }

  // ----- brands ------------------------------------------------------------

  const BRANDS = [
    {
      name: "Chase",
      kind: "bank",
      patterns: [/\bChase\b|\bCHASE\b|JPMorgan/],
      domains: ["chase.com", "jpmorganchase.com", "jpmorgan.com"],
      tokens: ["chase", "jpmorgan"],
    },
    {
      name: "Bank of America",
      kind: "bank",
      patterns: [/\bbank of america\b|\bBofA\b/i],
      domains: ["bankofamerica.com", "bofa.com"],
      tokens: ["bankofamerica", "bofa"],
    },
    {
      name: "Wells Fargo",
      kind: "bank",
      patterns: [/\bwells fargo\b/i],
      domains: ["wellsfargo.com", "wf.com"],
      tokens: ["wellsfargo"],
    },
    {
      name: "Citibank",
      kind: "bank",
      patterns: [/\bCiti(?:bank)?\b/],
      domains: ["citi.com", "citibank.com"],
      tokens: ["citibank", "citi"],
    },
    {
      name: "Capital One",
      kind: "bank",
      patterns: [/\bcapital one\b/i],
      domains: ["capitalone.com"],
      tokens: ["capitalone"],
    },
    {
      name: "PayPal",
      kind: "company",
      patterns: [/\bpaypal\b/i],
      domains: ["paypal.com"],
      tokens: ["paypal"],
    },
    {
      name: "Zelle",
      kind: "company",
      patterns: [/\bzelle\b/i],
      domains: ["zellepay.com"],
      tokens: ["zelle"],
    },
    {
      name: "Venmo",
      kind: "company",
      patterns: [/\bvenmo\b/i],
      domains: ["venmo.com"],
      tokens: ["venmo"],
    },
    {
      name: "Amazon",
      kind: "company",
      patterns: [/\bamazon\b/i],
      domains: ["amazon.com", "amazon.co.uk", "amazon.ca"],
      tokens: ["amazon"],
    },
    {
      name: "Apple",
      kind: "company",
      patterns: [/\bApple\b|\biCloud\b/, /\bapple id\b/i],
      domains: ["apple.com", "icloud.com"],
      tokens: ["apple", "icloud"],
    },
    {
      name: "Microsoft",
      kind: "company",
      patterns: [/\bmicrosoft\b|\bwindows support\b/i],
      domains: ["microsoft.com", "live.com", "microsoftonline.com"],
      tokens: ["microsoft"],
    },
    {
      name: "Netflix",
      kind: "company",
      patterns: [/\bnetflix\b/i],
      domains: ["netflix.com"],
      tokens: ["netflix"],
    },
    {
      name: "Geek Squad",
      kind: "company",
      patterns: [/\bgeek ?squad\b/i],
      domains: ["geeksquad.com", "bestbuy.com"],
      tokens: ["geeksquad"],
    },
    {
      name: "Norton",
      kind: "company",
      patterns: [/\bNorton\b/],
      domains: ["norton.com"],
      tokens: ["norton"],
    },
    {
      name: "McAfee",
      kind: "company",
      patterns: [/\bmcafee\b/i],
      domains: ["mcafee.com"],
      tokens: ["mcafee"],
    },
    {
      name: "USPS",
      kind: "government",
      patterns: [/\bUSPS\b|\bpostal service\b/i],
      domains: ["usps.com", "usps.gov"],
      tokens: ["usps"],
    },
    {
      name: "UPS",
      kind: "company",
      patterns: [/\bUPS\b/],
      domains: ["ups.com"],
      tokens: ["ups"],
    },
    {
      name: "FedEx",
      kind: "company",
      patterns: [/\bfedex\b/i],
      domains: ["fedex.com"],
      tokens: ["fedex"],
    },
    {
      name: "IRS",
      kind: "government",
      patterns: [/\bIRS\b/, /internal revenue service/i],
      domains: ["irs.gov"],
      tokens: ["irs"],
    },
    {
      name: "Social Security",
      kind: "government",
      patterns: [/social security administration|\bSSA\b|social security office/i],
      domains: ["ssa.gov"],
      tokens: ["ssa", "socialsecurity"],
    },
    {
      name: "Medicare",
      kind: "government",
      patterns: [/\bmedicare\b/i],
      domains: ["medicare.gov", "cms.gov"],
      tokens: ["medicare"],
    },
    {
      name: "FBI",
      kind: "government",
      patterns: [/\bFBI\b/],
      domains: ["fbi.gov"],
      tokens: ["fbi"],
    },
  ];

  const FREE_MAILBOXES = new Set([
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "hotmail.com",
    "outlook.com", "aol.com", "icloud.com", "me.com", "proton.me",
    "protonmail.com", "gmx.com", "gmx.net", "mail.com", "mail.ru",
    "yandex.com", "zoho.com", "msn.com", "comcast.net",
  ]);

  const MULTI_PART_SUFFIXES = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "gov.au",
    "co.nz", "co.jp", "com.br", "co.in", "com.mx", "co.za",
  ]);

  const LOOKALIKE_AFFIXES = new Set([
    "", "bank", "online", "secure", "support", "login", "verify", "id",
    "help", "service", "services", "account", "accounts", "alert", "alerts",
    "us", "usa", "pay", "my", "web", "gov", "team", "center", "update",
  ]);

  function registrableDomain(host) {
    const clean = (host || "").toLowerCase().replace(/\.+$/, "");
    const labels = clean.split(".");
    if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(labels.slice(-2).join("."))) {
      return labels.slice(-3).join(".");
    }
    return labels.slice(-2).join(".");
  }

  function findClaimedBrands(text) {
    const source = text || "";
    const found = [];
    for (const brand of BRANDS) {
      let bestIndex = -1;
      for (const regex of brand.patterns) {
        const match = regex.exec(source);
        if (match && (bestIndex === -1 || match.index < bestIndex)) {
          bestIndex = match.index;
        }
      }
      if (bestIndex !== -1) {
        found.push([bestIndex, brand]);
      }
    }
    found.sort((a, b) => a[0] - b[0]);
    return found.map((pair) => pair[1]);
  }

  function isOfficialDomain(brand, host) {
    const domain = registrableDomain(host);
    return brand.domains.includes(domain);
  }

  function officialBrandFor(host) {
    for (const brand of BRANDS) {
      if (isOfficialDomain(brand, host)) {
        return brand;
      }
    }
    return null;
  }

  function isFreeMailbox(domain) {
    return FREE_MAILBOXES.has(registrableDomain(domain));
  }

  function partImitatesToken(part, token) {
    if (part.startsWith(token)) {
      const rest = part.slice(token.length);
      return LOOKALIKE_AFFIXES.has(rest) || /^\d+$/.test(rest);
    }
    if (part.endsWith(token)) {
      const prefix = part.slice(0, part.length - token.length);
      return LOOKALIKE_AFFIXES.has(prefix);
    }
    return false;
  }

  function hostMentionsBrand(host, brand) {
    const parts = (host || "").toLowerCase().split(/[.\-_]/);
    for (const token of brand.tokens) {
      for (const part of parts) {
        if (partImitatesToken(part, token)) return true;
      }
    }
    return false;
  }

  // ----- urls & punycode ---------------------------------------------------

  const KNOWN_TLDS = new Set(
    (
      "com net org gov edu mil int info biz io co us uk ca au nz de fr es it nl be " +
      "ch at se no dk fi pl ru cn jp in br mx za ie eu me app dev xyz top click link " +
      "online site shop store live help support vip club tv ly gl gd cc ws pw su " +
      "tk ml ga cf gq icu buzz zip mov rest cfd sbs win bid loan work mobi asia"
    ).split(/\s+/)
  );

  const RISKY_TLDS = new Set(
    (
      "xyz top click link tk ml ga cf gq icu buzz zip mov rest cfd sbs win bid loan " +
      "work support help live vip ru su"
    ).split(/\s+/)
  );

  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
    "s.id", "v.gd", "bl.ink", "lnkd.in",
  ]);

  const LOGIN_WORDS = [
    "login", "log-in", "signin", "sign-in", "logon", "verify",
    "account", "password", "secure", "banking", "update", "confirm",
  ];

  const CONFUSABLES = {
    "0": "o", "1": "l", "3": "e", "5": "s", "@": "a",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04cf": "l", "\u0501": "d", "\u0261": "g",
    "\u0578": "n", "\u057d": "u", "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u0131": "i",
  };

  const EDGE_PUNCTUATION = new Set("\"'()[]{}<>,;!?.:*".split(""));

  function hasScheme(text) {
    return /^[a-z][a-z0-9+.-]*:\/\//i.test(text || "");
  }

  function stripEdges(token) {
    const s = token || "";
    let start = 0;
    let end = s.length;
    while (start < end && EDGE_PUNCTUATION.has(s[start])) start++;
    while (end > start && EDGE_PUNCTUATION.has(s[end - 1])) end--;
    return s.slice(start, end);
  }

  function isIpv4(host) {
    const parts = host.split(".");
    if (parts.length !== 4) return false;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) return false;
      if (part.length > 1 && part[0] === "0") return false;
      const num = Number(part);
      if (num < 0 || num > 255) return false;
    }
    return true;
  }

  function isIpv6(host) {
    if (!host.includes(":")) return false;
    if (/[^0-9a-fA-F:]/.test(host)) return false;
    const doubleColons = host.split("::").length - 1;
    if (doubleColons > 1) return false;
    const groups = host.split(":");
    if (doubleColons === 0 && groups.length !== 8) return false;
    if (doubleColons === 1 && groups.length > 8) return false;
    for (const g of groups) {
      if (g.length > 4) return false;
    }
    return true;
  }

  function isIpLiteral(host) {
    const clean = (host || "").replace(/^\[|\]$/g, "");
    return isIpv4(clean) || isIpv6(clean);
  }

  // RFC 3492 Punycode decode for "xn--" labels
  function decodePunycode(input) {
    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 128;
    const delimiter = "-";

    function adapt(delta, numPoints, firstTime) {
      delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) {
        delta = Math.floor(delta / (base - tMin));
        k += base;
      }
      return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
    }

    function basicToDigit(cp) {
      if (cp - 48 < 10) return cp - 22; // 0-9 -> 26-35
      if (cp - 65 < 26) return cp - 65; // A-Z -> 0-25
      if (cp - 97 < 26) return cp - 97; // a-z -> 0-25
      return base;
    }

    const output = [];
    const lastDelim = input.lastIndexOf(delimiter);
    let basicEnd = lastDelim < 0 ? 0 : lastDelim;
    for (let j = 0; j < basicEnd; j++) {
      const cp = input.charCodeAt(j);
      if (cp >= 0x80) throw new Error("Invalid punycode");
      output.push(cp);
    }

    let n = initialN;
    let i = 0;
    let bias = initialBias;
    let index = basicEnd > 0 ? basicEnd + 1 : 0;

    while (index < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (index >= input.length) throw new Error("Invalid punycode");
        const digit = basicToDigit(input.charCodeAt(index++));
        if (digit >= base) throw new Error("Invalid punycode");
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i, 0, n);
      i++;
    }
    return String.fromCodePoint(...output);
  }

  function decodeHost(host) {
    const labels = [];
    for (let label of (host || "").split(".")) {
      if (label.startsWith("xn--")) {
        try {
          label = decodePunycode(label.slice(4));
        } catch (_err) {
          // keep original label on decode error
        }
      }
      labels.push(label);
    }
    return labels.join(".");
  }

  function splitUrl(url) {
    const withScheme = hasScheme(url) ? url : "http://" + url;
    const schemeEnd = withScheme.indexOf("://");
    const scheme = withScheme.slice(0, schemeEnd).toLowerCase();
    const rest = withScheme.slice(schemeEnd + 3);
    const pathStart = rest.search(/[/?#]/);
    const rawNetloc = pathStart === -1 ? rest : rest.slice(0, pathStart);
    const afterNetloc = pathStart === -1 ? "" : rest.slice(pathStart);

    // Validate via WHATWG URL parser for port/syntax checks
    let parsed;
    try {
      parsed = new URL(withScheme);
    } catch (err) {
      throw new Error("Invalid URL: " + url);
    }

    // Preserve raw host when non-ASCII or punycode, strip IPv6 brackets
    let hostname = (parsed.hostname || "").replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    // Extract explicit port from raw hostport so :80 / :443 match Python urlsplit
    let port = null;
    const hostPort = rawNetloc.includes("@")
      ? rawNetloc.slice(rawNetloc.lastIndexOf("@") + 1)
      : rawNetloc;
    const bracketEnd = hostPort.startsWith("[") ? hostPort.indexOf("]") : -1;
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx > bracketEnd && colonIdx !== -1) {
      const portStr = hostPort.slice(colonIdx + 1);
      if (portStr !== "") {
        if (!/^\d+$/.test(portStr)) {
          throw new Error("Invalid port");
        }
        const portNum = Number(portStr);
        if (portNum < 0 || portNum > 65535) {
          throw new Error("Port out of range");
        }
        port = portNum;
      }
    } else if (parsed.port) {
      port = Number(parsed.port);
    }

    const qIdx = afterNetloc.indexOf("?");
    const hIdx = afterNetloc.indexOf("#");
    let path = afterNetloc;
    let query = "";
    if (hIdx !== -1) path = path.slice(0, hIdx);
    if (qIdx !== -1 && (hIdx === -1 || qIdx < hIdx)) {
      query = path.slice(qIdx + 1);
      path = path.slice(0, qIdx);
    }

    return {
      scheme,
      netloc: rawNetloc,
      hostname: hostname.toLowerCase(),
      port,
      path,
      query,
    };
  }

  function hostnameOf(url) {
    try {
      return (splitUrl(url).hostname || "").replace(/\.+$/, "");
    } catch (_err) {
      return "";
    }
  }

  function looksLikeUrl(token) {
    if (!token || token.includes(" ")) return false;
    if (hasScheme(token)) {
      const lower = token.toLowerCase();
      return lower.startsWith("http://") || lower.startsWith("https://");
    }
    if (token.includes("@") && !token.includes("/")) return false;
    const host = hostnameOf(token);
    if (!host.includes(".")) return false;
    if (isIpLiteral(host) && token.toLowerCase().startsWith(host)) return true;
    const tld = host.slice(host.lastIndexOf(".") + 1);
    return KNOWN_TLDS.has(tld) || host.startsWith("www.") || tld.startsWith("xn--");
  }

  function looksLikeEmail(token) {
    if (!token || token.split("@").length - 1 !== 1 || hasScheme(token)) return false;
    const [local, domain] = token.split("@");
    return Boolean(local) && looksLikeUrl(domain);
  }

  function findBareUrls(text) {
    const found = [];
    const tokens = (text || "").match(/\S+/g) || [];
    for (const raw of tokens) {
      const token = stripEdges(raw);
      if (looksLikeUrl(token) && !found.includes(token)) {
        found.push(token);
      }
    }
    return found;
  }

  const MARKDOWN_LINK = /\[([^\]\n]{1,200})\]\(([^)\s]+)\)/g;
  const ANGLE_LINK = /(\S+)\s*<((?:https?:\/\/)[^>\s]+)>/gi;

  function extractLinks(text, htmlAnchors) {
    const links = (htmlAnchors || []).map(([label, href]) => ({
      href: (href || "").trim(),
      text: (label || "").trim(),
    }));
    let remaining = text || "";
    for (const link of links) {
      if (link.text) {
        remaining = remaining.split(link.text).join(" ");
      }
    }
    for (const pattern of [MARKDOWN_LINK, ANGLE_LINK]) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(remaining)) !== null) {
        links.push({ href: match[2], text: stripEdges(match[1]) });
      }
      remaining = remaining.replace(pattern, " ");
    }
    const seen = new Set(links.map((l) => l.href));
    for (const href of findBareUrls(remaining)) {
      if (!seen.has(href)) {
        links.push({ href, text: "" });
        seen.add(href);
      }
    }
    return links;
  }

  function foldLookalikes(text) {
    let out = "";
    for (const ch of (text || "").toLowerCase()) {
      out += CONFUSABLES[ch] !== undefined ? CONFUSABLES[ch] : ch;
    }
    return out.replace(/rn/g, "m").replace(/vv/g, "w");
  }

  function imitatedBrand(host) {
    if (!host || isIpLiteral(host) || officialBrandFor(host)) return null;
    const shown = decodeHost(host);
    for (const brand of BRANDS) {
      if (hostMentionsBrand(shown, brand)) return brand;
      if (hostMentionsBrand(foldLookalikes(shown), brand)) return brand;
    }
    return null;
  }

  function checkUserinfoTrap(parts, url) {
    if (!(parts.netloc || "").includes("@")) return [];
    const fake = parts.netloc.slice(0, parts.netloc.lastIndexOf("@"));
    return [
      makeSignal(
        "url_at_trap",
        VERY_SERIOUS,
        "A link uses a hidden trick with the @ sign.",
        "Everything before the @ is ignored. The link really goes to the " +
          "website after the @, not the one you see first.",
        `"${url}" looks like "${fake}" but goes to "${parts.hostname}"`
      ),
    ];
  }

  function checkHost(host, url) {
    const signals = [];
    if (isIpLiteral(host)) {
      signals.push(
        makeSignal(
          "url_ip_address",
          SERIOUS,
          "A link goes to a bare number address instead of a website name.",
          "Real companies use their name in web addresses. Number-only " +
            "addresses are a common way to hide a fake website.",
          `"${url}"`
        )
      );
      return signals;
    }
    const shown = decodeHost(host);
    const brand = imitatedBrand(host);
    const hasNonAscii = Array.from(shown).some((ch) => ch.codePointAt(0) > 127);
    if (shown !== host || hasNonAscii) {
      if (brand) {
        signals.push(
          makeSignal(
            "url_lookalike_letters",
            VERY_SERIOUS,
            `A link uses lookalike letters to pretend to be ${brand.name}.`,
            "Some foreign letters look exactly like normal ones. The " +
              "address looks real but is a different website.",
            `"${url}" is shown as "${shown}"`
          )
        );
      } else {
        signals.push(
          makeSignal(
            "url_foreign_letters",
            SERIOUS,
            "A link uses special foreign letters in the website name.",
            "These letters can imitate normal ones, so the address may " +
              "not be what it seems.",
            `"${url}" is shown as "${shown}"`
          )
        );
      }
    } else if (brand) {
      signals.push(
        makeSignal(
          "url_brand_lookalike",
          VERY_SERIOUS,
          `A link pretends to be ${brand.name}, but it is not their real website.`,
          `The address uses the name ${brand.name}, but the real ` +
            `${brand.name} website is ${brand.domains[0]}.`,
          `"${url}" goes to "${registrableDomain(host)}"`
        )
      );
    }
    if (SHORTENERS.has(registrableDomain(host)) || SHORTENERS.has(host)) {
      signals.push(
        makeSignal(
          "url_shortener",
          CAUTION,
          "A link is hidden behind a short link service.",
          "Short links hide where they really go. You cannot see the real " +
            "website until it is too late.",
          `"${url}"`
        )
      );
    }
    const tld = host.includes(".") ? host.slice(host.lastIndexOf(".") + 1) : host;
    if (RISKY_TLDS.has(tld)) {
      signals.push(
        makeSignal(
          "url_risky_ending",
          MINOR,
          `A link ends in ".${tld}", an ending often used by scam websites.`,
          "Banks and government offices rarely use these endings.",
          `"${url}"`
        )
      );
    }
    return signals;
  }

  function checkPort(parts, url) {
    const port = parts.port;
    if (port === null || port === 80 || port === 443) return [];
    return [
      makeSignal(
        "url_odd_port",
        CAUTION,
        "A link uses an unusual technical setting (a port number).",
        "Normal websites do not need this. It is often a sign of a " +
          "home-made or fake website.",
        `"${url}"`
      ),
    ];
  }

  function checkInsecure(parts, url, schemeGiven) {
    if (!schemeGiven || parts.scheme.toLowerCase() !== "http") return [];
    const path = (parts.path + "?" + parts.query).toLowerCase();
    if (LOGIN_WORDS.some((word) => path.includes(word))) {
      return [
        makeSignal(
          "url_insecure_login",
          SERIOUS,
          "A link asks you to sign in on a page that is not secure.",
          "Real sign-in pages always start with https. This one does not, " +
            "so anything you type could be stolen.",
          `"${url}"`
        ),
      ];
    }
    return [
      makeSignal(
        "url_not_secure",
        MINOR,
        "A link goes to a page that is not secure (no https).",
        "Information sent to this page is not protected.",
        `"${url}"`
      ),
    ];
  }

  function checkLinkText(link) {
    if (!link.text) return [];
    const shownTokens = link.text
      .trim()
      .split(/\s+/)
      .map((t) => stripEdges(t));
    const shownUrls = shownTokens.filter((t) => looksLikeUrl(t));
    const realHost = hostnameOf(link.href);
    for (const shown of shownUrls) {
      const shownHost = hostnameOf(shown);
      if (registrableDomain(shownHost) !== registrableDomain(realHost)) {
        return [
          makeSignal(
            "url_text_mismatch",
            VERY_SERIOUS,
            "A link shows one website but really goes to a different one.",
            "Scammers show a real company's address as the link text, " +
              "but the link itself leads to their own website.",
            `shows "${shown}" but really goes to "${realHost}"`
          ),
        ];
      }
    }
    return [];
  }

  function analyzeLink(link) {
    const url = link.href;
    const schemeGiven = hasScheme(url);
    let parts;
    let host;
    try {
      parts = splitUrl(url);
      host = (parts.hostname || "").replace(/\.+$/, "");
    } catch (_err) {
      return [
        makeSignal(
          "url_malformed",
          CAUTION,
          "A link is broken or written in a strange way.",
          "Odd-looking links are often used to trick filters and people.",
          `"${url}"`
        ),
      ];
    }
    return [
      ...checkUserinfoTrap(parts, url),
      ...checkHost(host, url),
      ...checkPort(parts, url),
      ...checkInsecure(parts, url, schemeGiven),
      ...checkLinkText(link),
    ];
  }

  function analyzeLinks(links) {
    const signals = [];
    for (const link of links) {
      signals.push(...analyzeLink(link));
    }
    return signals;
  }

  function defangUrl(url) {
    return (url || "")
      .replace(/^http/i, "hxxp")
      .replace(/^ftp/i, "fxp")
      .replace(/\./g, "[.]");
  }

  function defangToken(raw) {
    const core = stripEdges(raw);
    if (
      core.includes("[.]") ||
      !(looksLikeUrl(core) || looksLikeEmail(core) || hasScheme(core))
    ) {
      return raw;
    }
    const start = raw.indexOf(core);
    return raw.slice(0, start) + defangUrl(core) + raw.slice(start + core.length);
  }

  function defangText(text) {
    return (text || "").replace(/\S+/g, (match) => defangToken(match));
  }

  // ----- message parsing ---------------------------------------------------

  const CHANNELS = ["sms", "email", "call"];
  const HEADER_KEYS = new Set([
    "from", "to", "subject", "reply-to", "date", "sender", "cc",
    "caller id", "number", "sent", "received",
  ]);
  const HEADER_LINE = /^\s*([A-Za-z][A-Za-z -]{0,14}):\s*(.*?)\s*$/;
  const HTML_HINT = /<\s*(a|html|body|p|div|br|table|span)\b/i;
  const SPEAKER_LABELS = new Set([
    "caller", "me", "agent", "operator", "representative", "rep",
    "scammer", "officer", "voice", "recording", "them", "you", "i",
  ]);
  const SPEAKER_LINE = /^\s*([A-Z][\w .'()-]{0,24}):\s+\S/gm;

  const HTML_ENTITIES = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: "\u00a0",
  };

  function unescapeHtml(text) {
    return (text || "").replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (full, body) => {
      if (body.startsWith("#x") || body.startsWith("#X")) {
        const code = parseInt(body.slice(2), 16);
        return Number.isNaN(code) ? full : String.fromCodePoint(code);
      }
      if (body.startsWith("#")) {
        const code = parseInt(body.slice(1), 10);
        return Number.isNaN(code) ? full : String.fromCodePoint(code);
      }
      const lower = body.toLowerCase();
      return HTML_ENTITIES[lower] !== undefined ? HTML_ENTITIES[lower] : full;
    });
  }

  function htmlToText(htmlStr) {
    const chunks = [];
    const anchors = [];
    let currentHref = null;
    let anchorText = [];

    const tokenRe = /(<\/?[a-zA-Z][^>]*>)|([^<]+)/g;
    let match;
    while ((match = tokenRe.exec(htmlStr || "")) !== null) {
      if (match[1]) {
        const tagText = match[1];
        const closeMatch = /^<\/\s*([a-zA-Z0-9]+)/.exec(tagText);
        if (closeMatch) {
          const tag = closeMatch[1].toLowerCase();
          if (tag === "a" && currentHref !== null) {
            anchors.push([anchorText.join(" ").trim(), currentHref]);
            currentHref = null;
          }
          continue;
        }
        const openMatch = /^<\s*([a-zA-Z0-9]+)([\s\S]*?)\/?\s*>$/.exec(tagText);
        if (openMatch) {
          const tag = openMatch[1].toLowerCase();
          const attrStr = openMatch[2] || "";
          if (tag === "a") {
            const hrefMatch =
              /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrStr);
            currentHref = hrefMatch
              ? unescapeHtml(hrefMatch[1] ?? hrefMatch[2] ?? hrefMatch[3] ?? "")
              : "";
            anchorText = [];
          } else if (["br", "p", "div", "tr", "li"].includes(tag)) {
            chunks.push("\n");
          }
        }
      } else if (match[2]) {
        const data = unescapeHtml(match[2]);
        chunks.push(data);
        if (currentHref !== null) {
          anchorText.push(data.trim());
        }
      }
    }
    const text = chunks
      .join("")
      .replace(/[ \t]+/g, " ")
      .replace(/\n\s*\n+/g, "\n\n")
      .trim();
    return [text, anchors];
  }

  function parseAddr(value) {
    const raw = (value || "").trim();
    if (!raw) return ["", ""];
    const angle = /^(.*?)<([^<>]+)>/.exec(raw);
    if (angle) {
      let name = angle[1].trim();
      if (
        (name.startsWith('"') && name.endsWith('"')) ||
        (name.startsWith("'") && name.endsWith("'"))
      ) {
        name = name.slice(1, -1).trim();
      }
      return [name, angle[2].trim()];
    }
    if (raw.includes("@")) {
      return ["", raw];
    }
    return ["", ""];
  }

  function splitHeaders(raw) {
    const headers = {};
    const lines = (raw || "").replace(/\r\n/g, "\n").split("\n");
    let index = 0;
    while (index < lines.length && !lines[index].trim()) {
      index++;
    }
    while (index < lines.length) {
      const match = HEADER_LINE.exec(lines[index]);
      if (!match || !HEADER_KEYS.has(match[1].trim().toLowerCase())) {
        break;
      }
      const key = match[1].trim().toLowerCase();
      if (!(key in headers)) {
        headers[key] = match[2];
      }
      index++;
    }
    return [headers, lines.slice(index).join("\n").trim()];
  }

  function looksLikeDialogue(body) {
    SPEAKER_LINE.lastIndex = 0;
    const labels = [];
    let m;
    while ((m = SPEAKER_LINE.exec(body || "")) !== null) {
      labels.push(m[1].trim().toLowerCase());
    }
    const unique = new Set(labels);
    if (unique.size < 2) return false;
    const repeated = labels.length > unique.size;
    return repeated || labels.some((label) => SPEAKER_LABELS.has(label));
  }

  function detectChannel(headers, body) {
    const sender = headers["from"] || headers["sender"] || "";
    if ("subject" in headers || parseAddr(sender)[1].includes("@") || HTML_HINT.test(body)) {
      return "email";
    }
    if ("caller id" in headers || looksLikeDialogue(body)) {
      return "call";
    }
    if (/\b(transcript|voicemail|voice mail)\b/i.test((body || "").slice(0, 200))) {
      return "call";
    }
    return "sms";
  }

  function parseMessage(raw, channel) {
    const [headers, rawBody] = splitHeaders(raw);
    let body = rawBody;
    let anchors = [];
    if (HTML_HINT.test(body)) {
      [body, anchors] = htmlToText(body);
    } else {
      body = unescapeHtml(body);
    }
    const resolvedChannel = CHANNELS.includes(channel) ? channel : detectChannel(headers, body);
    const sender =
      headers["from"] || headers["sender"] || headers["caller id"] || headers["number"] || "";
    const [name, address] = sender.includes("@") ? parseAddr(sender) : ["", ""];
    const replyTo = parseAddr(headers["reply-to"] || "")[1];
    return {
      channel: resolvedChannel,
      body,
      raw: raw || "",
      sender: sender.trim(),
      sender_name: name.trim(),
      sender_address: address.trim().toLowerCase(),
      reply_to: replyTo.trim().toLowerCase(),
      subject: (headers["subject"] || "").trim(),
      links: extractLinks(body, anchors),
    };
  }

  function senderKind(message) {
    if (message.sender_address) return "email";
    const sender = (message.sender || "").trim();
    if (!sender) return "unknown";
    const digits = sender.replace(/\D/g, "");
    if (/^[\d\s()+.-]+$/.test(sender)) {
      if (digits.length >= 4 && digits.length <= 6) return "short_code";
      if (digits.length >= 7) return "phone";
    }
    return "name";
  }

  function fullText(message) {
    return [message.sender_name, message.subject, message.body].filter(Boolean).join("\n\n");
  }

  // ----- text signals ------------------------------------------------------

  const NEGATION = /\b(never|not|don'?t|won'?t|cannot|can'?t|no one|nobody)\b|n't\b/i;
  const CLAUSE_BREAK = /[,;:]|\b(?:but|just|instead|so|then|and|now)\b/i;
  const SENTENCE = /(?:[^.!?\n]|[.!?](?=[^\s.!?]))+[.!?]*/g;

  function sentences(text) {
    const paragraphs = (text || "").split(/\n\s*\n|\n(?=\s*[A-Z][\w .'()-]{0,24}:\s)/);
    const found = [];
    for (const paragraph of paragraphs) {
      const flat = paragraph.trim().split(/\s+/).filter(Boolean).join(" ");
      if (!flat) continue;
      const matches = flat.match(SENTENCE) || [];
      for (const s of matches) {
        if (s.trim()) found.push(s.trim());
      }
    }
    return found;
  }

  function isNegated(sentence, start) {
    const prefix = sentence.slice(0, start);
    const parts = prefix.split(CLAUSE_BREAK);
    const clause = parts[parts.length - 1];
    return NEGATION.test(clause);
  }

  function short(sentence, limit) {
    const maxLen = limit || 110;
    const flat = (sentence || "").trim().split(/\s+/).filter(Boolean).join(" ");
    if (flat.length <= maxLen) return flat;
    return flat.slice(0, maxLen - 3).replace(/\s+$/, "") + "...";
  }

  function findPhrase(text, patterns, allowNegated) {
    for (const sentence of sentences(text)) {
      for (const source of patterns) {
        const re = new RegExp(source, "gi");
        let match;
        while ((match = re.exec(sentence)) !== null) {
          if (allowNegated || !isNegated(sentence, match.index)) {
            return short(sentence);
          }
          if (match[0].length === 0) re.lastIndex++;
        }
      }
    }
    return "";
  }

  const PRESSURE = [
    "\\burgent(ly)?\\b",
    "\\bimmediate(ly)?\\b",
    "\\bright away\\b",
    "\\bact now\\b",
    "\\bwithin \\d+ ?(hours?|hrs?|minutes?|mins?|days?)\\b",
    "\\btoday only\\b",
    "\\bexpires? (today|tonight)\\b",
    "\\bfinal (notice|warning|reminder)\\b",
    "\\blast (chance|warning)\\b",
    "\\b(don'?t|do not) (hang up|delay|wait|wait any longer)\\b",
    "\\bstay on the (line|phone)\\b",
    "\\btime is running out\\b",
    "\\btoo late\\b",
    "\\blimited time\\b",
    "\\brespond (now|today|immediately)\\b",
    "\\bbefore it'?s too late\\b",
  ];

  const THREATS = [
    "\\barrest(ed)?\\b",
    "\\bwarrant\\b",
    "\\blawsuit\\b",
    "\\blegal action\\b",
    "\\bpolice (will|are|officers?)\\b",
    "\\b(jail|prison)\\b",
    "\\bdeport(ed|ation)?\\b",
    "\\bcriminal charges?\\b",
    "\\b(prosecuted|sued)\\b",
    "\\byou will be (fined|charged|penali[sz]ed)\\b",
    "\\b(benefits|social security( number)?|license) (will be|has been|is being) (suspended|cancell?ed|terminated|revoked|frozen)\\b",
  ];

  const SECRECY = [
    "\\b(don'?t|do not|never) (tell|talk to|discuss (this|it) with|mention (this|it) to|inform|call) (anyone|anybody|(your )?(mom|mum|dad|parents|grandma|grandpa)|your (family|bank|wife|husband|son|daughter|children|kids|friends)|the (bank|teller|police))\\b(?!\\s+(your|the)\\s+(pin|password|code))",
    "\\bkeep (this|it) (a )?(secret|confidential|between us|private|quiet)\\b",
    "\\bconfidential (investigation|matter|case)\\b",
    "\\b(bank|teller|bank staff|bank employees?) (is|are|may be|might be) (involved|in on it|part of)\\b",
    "\\bif (anyone|the teller|the bank|they) asks?,? (just )?(say|tell them)\\b",
    "\\bgag order\\b",
  ];

  const PRIZE = [
    "\\byou('ve| have)? (won|been selected|been chosen)\\b",
    "\\bwinner\\b",
    "\\blottery\\b",
    "\\bsweepstakes?\\b",
    "\\bjackpot\\b",
    "\\bprize\\b",
    "\\bclaim your (reward|prize|gift|money|funds|refund)\\b",
    "\\bunclaimed (funds|money|package|inheritance)\\b",
    "\\binheritance\\b",
    "\\bfree (gift|iphone|ipad|vacation|cruise)\\b",
    "\\bcash reward\\b",
    "\\bgrant money\\b",
    "\\beligible for a (refund|grant|rebate)\\b",
  ];

  const ACCOUNT_PROBLEM = [
    "\\b(unusual|suspicious) (activity|sign-?in|log-?in|transaction|charge)s?\\b",
    "\\baccount (has been|was|will be|is|may be) (locked|suspended|limited|closed|frozen|compromised|disabled|on hold|restricted|hacked|deactivated)\\b",
    "\\b(verify|confirm|validate) your (account|identity|information|details|billing)\\b",
    "\\bupdate your (payment|billing|account|card) (info|information|details|method)\\b",
    "\\bpayment (failed|was declined|declined|was unsuccessful)\\b",
    "\\bproblem with your (account|payment|order|delivery|package)\\b",
    "\\b(computer|device|phone) (is|has been|was) (infected|hacked|compromised)\\b",
    "\\bvirus(es)? (detected|found)\\b",
    "\\b(package|parcel|delivery) (is on hold|could not be delivered|was not delivered|failed)\\b",
  ];

  function detectTextSignals(text) {
    const signals = [];
    const pressure = findPhrase(text, PRESSURE, true);
    if (pressure) {
      signals.push(
        makeSignal(
          "pressure",
          CAUTION,
          "It tries to rush you.",
          "Scammers want you to act before you have time to think or ask " +
            "someone. Real companies give you time.",
          `"${pressure}"`,
          "Slow down. Nothing real will be lost by taking a day to check."
        )
      );
    }
    const threat = findPhrase(text, THREATS, false);
    if (threat) {
      signals.push(
        makeSignal(
          "threat",
          SERIOUS,
          "It threatens you with arrest, legal trouble, or losing benefits.",
          "Government offices and banks do not threaten people by text, " +
            "email, or phone. Threats are used to scare you into paying.",
          `"${threat}"`,
          "Hang up or delete it. No real agency arrests people over the phone."
        )
      );
    }
    const secrecy = findPhrase(text, SECRECY, true);
    if (secrecy) {
      signals.push(
        makeSignal(
          "secrecy",
          SERIOUS,
          "It asks you to keep this secret.",
          "Real companies never ask you to hide things from your family or " +
            "your bank. Scammers do, so no one can warn you.",
          `"${secrecy}"`,
          "Tell someone you trust about it right now."
        )
      );
    }
    const prize = findPhrase(text, PRIZE, false);
    if (prize) {
      signals.push(
        makeSignal(
          "prize",
          SERIOUS,
          "It says you won a prize, money, or a reward.",
          "If you did not enter a contest, you did not win one. Real prizes " +
            "never ask you to pay first.",
          `"${prize}"`
        )
      );
    }
    const acct = findPhrase(text, ACCOUNT_PROBLEM, false);
    if (acct) {
      signals.push(
        makeSignal(
          "account_problem",
          MINOR,
          "It says there is a problem with your account, card, or device.",
          "Scammers often say this to worry you. Real companies say it too, " +
            "so check it yourself without using the message.",
          `"${acct}"`
        )
      );
    }
    return signals;
  }

  // ----- dangerous requests ------------------------------------------------

  const HAND_OVER =
    "\\b(read|tell|give|send|text|share|reply with|forward|say|provide|" +
    "repeat|ask for|ask you for)\\b(?!\\s+(?:you|it to you)\\b)";
  const TYPE_IN = "\\b(enter|type|confirm|verify|update|need)\\b(?!\\s+(?:you|it to you)\\b)";

  const GIFT_CARDS = [
    "\\b(buy|purchase|get|pick up|pay (with|in|using)|send|load|use)\\b[^.?!\\n]{0,40}\\b(gift ?cards?|itunes cards?|google play cards?|steam cards?|apple cards?|ebay cards?|vanilla (visa )?cards?|prepaid cards?)",
    "\\b(gift ?cards?|itunes|google play|steam|prepaid) cards?\\b[^.?!\\n]{0,50}\\b(numbers?|pins?|codes?|back|claim)\\b",
    "\\bgift ?cards?\\b[^.?!\\n]{0,50}\\b(numbers?|pins?|codes?|back of the card|scratch)",
    "\\b(read|tell|give|send|text) (me|us)\\b[^.?!\\n]{0,50}\\bgift ?cards?\\b",
    "\\bscratch (off )?the (back|silver|strip)\\b",
  ];

  const CODES = [
    HAND_OVER +
      "[^.?!\\n]{0,40}\\b(code|otp|one[- ]time (pass)?code|passcode|verification number|security code|6[- ]digit)\\b",
    "\\bwhat(?:'s| is) the (code|number) (we|you|that)\\b",
  ];

  const REMOTE_ACCESS = [
    "\\b(anydesk|teamviewer|ultraviewer|logmein|rustdesk|supremo|screenconnect|connectwise|quick ?assist|zoho assist|splashtop|ammyy|gotoassist|remotepc)\\b",
    "\\bremote (access|control|desktop|session|support (app|tool|program))\\b",
    "\\b(access|control|into|see|connect to) your (computer|pc|laptop|screen|desktop)\\b",
    "\\bshare your screen\\b",
    "\\bscreen ?shar(e|ing)\\b",
  ];

  const CREDENTIALS = [
    "(" +
      HAND_OVER +
      "|" +
      TYPE_IN +
      ")[^.?!\\n]{0,40}\\b(password|passwords|pin( number)?|social security number|ssn|login details|username and password|online banking (login|details)|card number|cvv|security questions?|mother'?s maiden name|account number|medicare number)\\b",
    "\\b(log ?in|sign ?in)\\b[^.?!\\n]{0,30}\\bto (confirm|verify|unlock|restore)\\b",
  ];

  const MONEY = [
    "\\bwire (transfer|the money|money|funds|it|\\$)",
    "\\b(western union|moneygram|bitcoin|crypto(currency)? (atm|kiosk|wallet)|bitcoin atm)\\b",
    "(^|\\b(you (need|have) to|you must|please|i need you to|we need you to|you should)\\b)\\s*(send|transfer|move|wire|withdraw)\\b[^.?!\\n]{0,40}\\b(money|funds|cash|savings|\\$\\s?\\d)",
    "\\b(safe|secure|protected|new) (account|wallet)\\b[^.?!\\n]{0,30}\\b(move|transfer|keep|protect)|\\b(move|transfer)\\b[^.?!\\n]{0,40}\\b(safe|secure|protected) account\\b",
    "\\b(processing|release|delivery|redelivery|customs|shipping|small|unlock|activation) fee\\b",
    "\\bpay (a|the) (fee|fine|penalty)\\b",
    "\\bcourier (will|to|is going to) (pick up|collect|come)\\b",
    "\\b(by|with|through|over|via) (zelle|venmo|cash app)\\b",
  ];

  function detectDangerousRequests(text) {
    const signals = [];
    const gc = findPhrase(text, GIFT_CARDS, false);
    if (gc) {
      signals.push(
        makeSignal(
          "gift_cards",
          VERY_SERIOUS,
          "It asks you to pay with gift cards.",
          "No real company, bank, or government office ever asks for payment " +
            "in gift cards. This is always a scam.",
          `"${gc}"`,
          "Do not buy any gift cards. If you already did, keep the receipt " +
            "and call the card company's number on the back of the card."
        )
      );
    }
    const code = findPhrase(text, CODES, false);
    if (code) {
      signals.push(
        makeSignal(
          "code_request",
          VERY_SERIOUS,
          "It asks you to share a security code.",
          "A code sent to your phone is like a key to your account. Anyone " +
            "who asks you to read it back is trying to get in.",
          `"${code}"`,
          "Never read or send a code to anyone, even if they say they are " +
            "your bank."
        )
      );
    }
    const remote = findPhrase(text, REMOTE_ACCESS, false);
    if (remote) {
      signals.push(
        makeSignal(
          "remote_access",
          VERY_SERIOUS,
          "It asks to get into your computer or phone.",
          "Programs like AnyDesk or TeamViewer let a stranger control your " +
            "device and your bank account.",
          `"${remote}"`,
          "Do not install anything. If you already did, turn off the device " +
            "and ask a trusted helper to check it."
        )
      );
    }
    const cred = findPhrase(text, CREDENTIALS, false);
    if (cred) {
      signals.push(
        makeSignal(
          "credential_request",
          SERIOUS,
          "It asks for your password, PIN, or personal numbers.",
          "Real companies never ask for your password or PIN by text, email, " +
            "or phone.",
          `"${cred}"`,
          "Do not share passwords, PINs, or your Social Security number."
        )
      );
    }
    const money = findPhrase(text, MONEY, false);
    if (money) {
      signals.push(
        makeSignal(
          "money_request",
          SERIOUS,
          "It asks you to send money or pay a fee.",
          "Scammers ask for wire transfers, payment apps, crypto, cash, or " +
            "small fees because the money cannot be gotten back.",
          `"${money}"`,
          "Do not send money. If you already did, call your bank right away."
        )
      );
    }
    return signals;
  }

  // ----- impersonation -----------------------------------------------------

  const DANGEROUS_CODES = new Set([
    "gift_cards", "code_request", "remote_access", "credential_request", "money_request",
  ]);

  function describeBrand(brand) {
    if (brand.kind === "bank") return "a bank";
    if (brand.kind === "government") return "a government office";
    return "a company";
  }

  function domainOfEmail(addr) {
    if (!addr || !addr.includes("@")) return "";
    return addr.slice(addr.lastIndexOf("@") + 1);
  }

  function checkEmailSender(message, brand) {
    const domain = domainOfEmail(message.sender_address);
    if (!domain || isOfficialDomain(brand, domain)) return [];
    const shown = message.sender_address;
    if (isFreeMailbox(domain)) {
      return [
        makeSignal(
          "sender_free_mailbox",
          SERIOUS,
          `It claims to be ${brand.name} but came from a free personal email account.`,
          `${brand.name} sends email from its own address, not from ` +
            "Gmail, Yahoo, Outlook, or similar free accounts.",
          `sent from "${shown}"`,
          `Contact ${brand.name} using the number on your card, bill, or statement.`
        ),
      ];
    }
    if (imitatedBrand(domain)) {
      return [
        makeSignal(
          "sender_lookalike_domain",
          VERY_SERIOUS,
          `It claims to be ${brand.name} but the sender address is a fake copy.`,
          `The address uses the name ${brand.name}, but ${brand.name}'s real ` +
            `email comes from ${brand.domains[0]}.`,
          `sent from "${shown}"`,
          `Contact ${brand.name} using the number on your card, bill, or statement.`
        ),
      ];
    }
    return [
      makeSignal(
        "sender_wrong_domain",
        CAUTION,
        `It claims to be ${brand.name} but the sender address is not ${brand.name}'s.`,
        "The email address it came from belongs to someone else.",
        `sent from "${shown}"`
      ),
    ];
  }

  function checkSmsSender(message, brand) {
    const kind = senderKind(message);
    if (kind === "phone" && (brand.kind === "bank" || brand.kind === "government")) {
      return [
        makeSignal(
          "sender_personal_number",
          CAUTION,
          `It claims to be ${brand.name} but came from a regular phone number.`,
          "Banks and government offices usually text from short numbers " +
            "(5 or 6 digits), not from a personal phone number.",
          `sent from "${message.sender}"`
        ),
      ];
    }
    if (kind === "email") {
      return checkEmailSender(message, brand);
    }
    return [];
  }

  function checkReplyTo(message) {
    if (!message.reply_to || !message.sender_address) return [];
    const sentFrom = registrableDomain(domainOfEmail(message.sender_address));
    const replyGoes = registrableDomain(domainOfEmail(message.reply_to));
    if (sentFrom === replyGoes) return [];
    return [
      makeSignal(
        "reply_to_mismatch",
        CAUTION,
        "Replies would go to a different address than the sender.",
        "If you press Reply, your answer goes to someone else. Scammers do " +
          "this to catch your reply.",
        `from "${message.sender_address}", replies go to "${message.reply_to}"`
      ),
    ];
  }

  function checkLinksFor(message, brand) {
    for (const link of message.links) {
      const host = hostnameOf(link.href);
      if (!host || isOfficialDomain(brand, host) || imitatedBrand(host)) continue;
      return [
        makeSignal(
          "link_not_official",
          SERIOUS,
          `It claims to be ${brand.name}, but its link does not go to ${brand.name}'s website.`,
          `${brand.name}'s real website is ${brand.domains[0]}. This link ` +
            "goes somewhere else.",
          `link goes to "${host}"`,
          `Do not use the link. Type ${brand.domains[0]} yourself, or call ` +
            "the number on your card."
        ),
      ];
    }
    return [];
  }

  function checkRequestFitsBrand(brand, otherCodes) {
    let hasDangerous = false;
    for (const code of otherCodes) {
      if (DANGEROUS_CODES.has(code)) {
        hasDangerous = true;
        break;
      }
    }
    if (!hasDangerous || (brand.kind !== "bank" && brand.kind !== "government")) {
      return [];
    }
    let reason;
    let explain;
    if (brand.kind === "government") {
      reason = `It claims to be ${brand.name} and asks for money or private details.`;
      explain =
        "Government offices do not call, text, or email to demand " +
        "payment, codes, or gift cards.";
    } else {
      reason = `It claims to be ${brand.name} and asks for something a real bank never asks for.`;
      explain =
        "Real banks never ask for codes, passwords, gift cards, or " +
        "for money to be moved to keep it safe.";
    }
    return [
      makeSignal(
        "impersonation_request",
        SERIOUS,
        reason,
        explain,
        `claims to be ${describeBrand(brand)}: ${brand.name}`,
        `Hang up or stop replying. Call ${brand.name} yourself using a number you trust.`
      ),
    ];
  }

  function mainClaimedBrand(message) {
    const claimed = findClaimedBrands(fullText(message) + "\n" + message.sender_address);
    const senderDomain = domainOfEmail(message.sender_address);
    for (const brand of claimed) {
      if (senderDomain && isOfficialDomain(brand, senderDomain)) {
        return brand;
      }
    }
    return claimed.length ? claimed[0] : null;
  }

  function detectImpersonation(message, otherCodes) {
    const signals = [...checkReplyTo(message)];
    const brand = mainClaimedBrand(message);
    if (!brand) return signals;
    if (message.channel === "email") {
      signals.push(...checkEmailSender(message, brand));
    } else if (message.channel === "sms") {
      signals.push(...checkSmsSender(message, brand));
    }
    signals.push(...checkLinksFor(message, brand));
    signals.push(...checkRequestFitsBrand(brand, otherCodes || new Set()));
    return signals;
  }

  // ----- verdict engine ----------------------------------------------------

  function mergeSignals(signals) {
    const best = new Map();
    for (const signal of signals) {
      const existing = best.get(signal.code);
      if (!existing || signal.weight > existing.weight) {
        best.set(signal.code, signal);
      }
    }
    return Array.from(best.values()).sort((a, b) => b.weight - a.weight);
  }

  function collectSignals(message) {
    const text = fullText(message);
    const signals = [
      ...detectTextSignals(text),
      ...detectDangerousRequests(text),
      ...analyzeLinks(message.links),
    ];
    const codes = new Set(signals.map((s) => s.code));
    signals.push(...detectImpersonation(message, codes));
    return mergeSignals(signals);
  }

  function pickVerdict(score) {
    if (score >= SCAM_SCORE) return LIKELY_SCAM;
    if (score >= SUSPICIOUS_SCORE) return SUSPICIOUS;
    return LOOKS_SAFE;
  }

  function uncertaintyNotes(message) {
    const notes = [];
    const words = fullText(message).trim().split(/\s+/).filter(Boolean);
    if (words.length < SHORT_MESSAGE_WORDS) {
      notes.push("The message is very short, so there is little to go on.");
    }
    const kind = senderKind(message);
    if (kind === "unknown") {
      notes.push("We could not see who sent it.");
    } else if (kind === "phone" && message.channel !== "call") {
      notes.push("It came from a regular phone number we cannot check.");
    }
    if (message.channel === "call" && kind !== "unknown") {
      notes.push("Caller ID can be faked, so the caller may not be who they say.");
    }
    const unknownLinks = message.links.filter(
      (link) => !officialBrandFor(hostnameOf(link.href))
    );
    if (unknownLinks.length > 0) {
      notes.push("It has a link to a website we cannot check without going online.");
    }
    return notes;
  }

  function pickConfidence(verdict, score, signals, notes) {
    const strong = signals.filter((s) => s.weight >= 30);
    if (verdict === LIKELY_SCAM) {
      return score >= 70 || strong.length >= 2 ? "High" : "Medium";
    }
    if (verdict === SUSPICIOUS) {
      return score >= 30 ? "Medium" : "Low";
    }
    if (signals.length > 0 || notes.length >= 2) {
      return notes.length >= 2 || score >= 10 ? "Low" : "Medium";
    }
    return notes.length > 0 ? "Medium" : "High";
  }

  const BASE_STEPS = {
    [LIKELY_SCAM]: [
      "Do not reply, call back, or click anything in this message.",
      "Do not send money, gift cards, codes, or passwords.",
      "If you already did, call your bank right away using the number on your card.",
      "Show this report to someone you trust.",
      "In the US, you can forward scam texts to 7726 and report fraud at reportfraud.ftc.gov.",
    ],
    [SUSPICIOUS]: [
      "Do not click links or call numbers in this message yet.",
      "Check it yourself: call the company using the number on your card, bill, or statement.",
      "Ask someone you trust to look at it with you.",
    ],
    [LOOKS_SAFE]: [
      "We did not find common scam signs in this message.",
      "Still, never share passwords or codes, and never pay with gift cards.",
      "If anything feels wrong, trust that feeling and ask someone before you act.",
    ],
  };

  const MAX_SIGNAL_STEPS = 3;

  function planNextSteps(verdict, signals) {
    const steps = [BASE_STEPS[verdict][0]];
    if (verdict !== LOOKS_SAFE) {
      for (const signal of signals) {
        if (signal.advice && !steps.includes(signal.advice) && steps.length <= MAX_SIGNAL_STEPS) {
          steps.push(signal.advice);
        }
      }
    }
    for (const step of BASE_STEPS[verdict].slice(1)) {
      if (!steps.includes(step)) {
        steps.push(step);
      }
    }
    return steps;
  }

  function analyze(raw, channel) {
    const message = parseMessage(raw, channel || null);
    const signals = collectSignals(message);
    const score = signals.reduce((sum, s) => sum + s.weight, 0);
    const verdict = pickVerdict(score);
    const notes = uncertaintyNotes(message);
    const confidence = pickConfidence(verdict, score, signals, notes);
    const uncertainty = [...notes];
    if (confidence === "Low" || verdict === SUSPICIOUS) {
      uncertainty.push(NOT_SURE);
    }
    const brand = mainClaimedBrand(message);
    return {
      verdict,
      confidence,
      score,
      signals,
      next_steps: planNextSteps(verdict, signals),
      uncertainty,
      message,
      claimed_brand: brand ? brand.name : "",
    };
  }

  // ----- report helpers ----------------------------------------------------

  const VERDICT_MEANING = {
    [LIKELY_SCAM]: "This message is very likely a scam. Do not act on it.",
    [SUSPICIOUS]: "This message has warning signs. Check it before you do anything.",
    [LOOKS_SAFE]: "We did not find scam signs. That is not a promise.",
  };

  const CONFIDENCE_MEANING = {
    High: "We are quite sure.",
    Medium: "We are fairly sure, but not completely.",
    Low: "We are not sure.",
  };

  const CHANNEL_NAMES = {
    sms: "A text message",
    email: "An email",
    call: "A phone call",
  };

  function excerpt(analysis, limit) {
    const maxLen = limit || 160;
    const body = (analysis.message.body || "").trim().split(/\s+/).filter(Boolean).join(" ");
    if (body.length <= maxLen) return body;
    const cut = body.slice(0, maxLen);
    const lastSpace = cut.lastIndexOf(" ");
    const trimmed = lastSpace > 0 ? cut.slice(0, lastSpace) : cut;
    return trimmed.replace(/\s+$/, "") + " ...";
  }

  function renderShareSheet(analysis) {
    const m = analysis.message;
    const lines = [
      "SHARE SHEET - for a family member or friend I trust",
      "",
      "Hello. I received this and checked it with Senior Scam Shield. Can you help me look at it?",
      "",
      "WHAT I RECEIVED",
      `${CHANNEL_NAMES[m.channel] || "A message"}, from: ${m.sender || "unknown sender"}`,
    ];
    if (analysis.claimed_brand) {
      lines.push(`It says it is from: ${analysis.claimed_brand}`);
    }
    if (m.subject) {
      lines.push(`Subject: ${m.subject}`);
    }
    lines.push(`It starts: "${excerpt(analysis, 160)}"`);
    lines.push("", "WHAT THE TOOL FOUND", `${analysis.verdict} (how sure: ${analysis.confidence})`);
    if (analysis.signals.length > 0) {
      for (const signal of analysis.signals.slice(0, 3)) {
        lines.push(`- ${signal.reason}`);
      }
    } else {
      lines.push("- No warning signs found.");
    }
    lines.push("", "WHAT TO DO");
    for (const step of analysis.next_steps.slice(0, 3)) {
      lines.push(`- ${step}`);
    }
    lines.push(
      "",
      "Note: sender names and numbers can be faked. This check ran only on my own device. Nothing was sent anywhere."
    );
    return defangText(lines.join("\n"));
  }

  return {
    VERY_SERIOUS,
    SERIOUS,
    CAUTION,
    MINOR,
    LIKELY_SCAM,
    SUSPICIOUS,
    LOOKS_SAFE,
    VERDICTS,
    VERDICT_MEANING,
    CONFIDENCE_MEANING,
    CHANNEL_NAMES,
    severityLabel,
    parseMessage,
    defangUrl,
    defangText,
    decodeHost,
    analyze,
    excerpt,
    renderShareSheet,
  };
});
