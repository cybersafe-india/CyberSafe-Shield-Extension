/**
 * CyberSafe TrustCheck v2.0 - detector.js
 * On-device, deterministic, explainable phishing heuristics. Zero dependencies, zero network calls.
 * Browser / MV3 content script: window.CyberSafeDetector   Node: require('./detector.js')
 * Self-test: node detector.js
 *
 * SCOPE AND LIMITS (state these in any publication)
 *  - Weights, thresholds and lexicons are hand-set, NOT fitted or validated on a labelled corpus.
 *  - SAFE_VERIFIED means "domain is on the local allow-list and no checked anomaly was found".
 *    It cannot detect a compromised site, JavaScript-based exfiltration or iframe content.
 *  - Lexicons are English plus a few Indian banking terms. Negation is not understood.
 */
(function (root) {
  'use strict';

  const LIMITS = Object.freeze({ URL: 2048, TEXT: 4000, NODES: 1200, INPUTS: 200, LABEL: 63 });

  // ---------------------------------------------------------------- registry
  // [brand, official roots, look-alike keywords, keyword is an ordinary word]
  const PROTECTED_TARGETS = Object.freeze([
    ['Google', ['google.com', 'google.co.in', 'google.co.uk'], ['google']],
    ['Microsoft 365', ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com'], ['microsoft', 'microsoftonline']],
    ['Okta', ['okta.com'], ['okta']],
    ['Apple', ['apple.com'], ['apple'], true],
    ['PayPal', ['paypal.com'], ['paypal']],
    ['Stripe', ['stripe.com'], ['stripe'], true],
    ['Chase', ['chase.com'], ['chase'], true],
    ['Revolut', ['revolut.com'], ['revolut']],
    ['Amazon', ['amazon.com', 'amazon.in', 'amazon.co.uk'], ['amazon'], true],
    ['Discord', ['discord.com', 'discord.gg'], ['discord']],
    ['Steam', ['steampowered.com', 'steamcommunity.com'], ['steampowered', 'steamcommunity']],
    ['Instagram', ['instagram.com'], ['instagram']],
    ['Paytm', ['paytm.com'], ['paytm']],
    ['PhonePe', ['phonepe.com'], ['phonepe']],
    ['Google Pay', ['pay.google.com'], ['googlepay']],
    ['State Bank of India', ['onlinesbi.sbi', 'sbi.bank.in', 'sbi.co.in'], ['onlinesbi']],
    ['IRCTC', ['irctc.co.in'], ['irctc']],
  ].map(([brand, domains, keywords, generic]) =>
    Object.freeze({ brand, domains: Object.freeze(domains), keywords: Object.freeze(keywords), generic: !!generic })));

  // Official domains whose hosts serve user-authored pages: never auto-verified.
  const USER_CONTENT_HOSTS = new Set(['sites.google.com', 'docs.google.com', 'drive.google.com', 'script.google.com']);
  // Fix 1: HTTPS pages on these roots (or their subdomains) return clean before any heuristic.
  const TRUSTED_ROOTS = new Set(['google.com', 'github.com', 'microsoft.com', 'apple.com', 'amazon.com', 'cloudflare.com',
    'linkedin.com', 'reddit.com', 'discord.com', 'steamcommunity.com', 'steampowered.com', 'instagram.com', 'youtube.com',
    'wikipedia.org', 'openai.com', 'anthropic.com']);
  // Fix 3: HTTPS credential posts to these identity providers (or their subdomains) are not flagged.
  const TRUSTED_IDPS = ['accounts.google.com', 'microsoftonline.com', 'apple.com', 'github.com', 'auth0.com', 'okta.com']
    .map((host) => ({ host, suffix: '.' + host }));
  // Small public-suffix subset. Production should bundle the full Public Suffix List.
  const MULTI_SUFFIXES = new Set(['co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'bank.in', 'co.uk', 'org.uk', 'ac.uk',
    'com.au', 'co.jp', 'co.nz', 'com.br', 'co.za', 'com.sg', 'github.io', 'pages.dev', 'web.app', 'vercel.app', 'netlify.app']);
  const LURE_WORDS = new Set(['login', 'signin', 'verify', 'secure', 'security', 'account', 'support', 'auth', 'update',
    'cashback', 'reward', 'rewards', 'free', 'gift', 'nitro', 'skins', 'claim', 'kyc', 'refund', 'bonus', 'wallet']);

  // ---------------------------------------------------------------- string maths
  const FREQ = new Uint16Array(256); // reused; always left zeroed

  function entropyWithMap(s) {
    const freq = new Map();
    let n = 0;
    for (const c of s) { freq.set(c, (freq.get(c) || 0) + 1); n++; }
    let h = 0;
    for (const f of freq.values()) { const p = f / n; h -= p * Math.log2(p); }
    return h;
  }

  /** H(X) = -sum p(x) log2 p(x). Note H <= log2(length), so H > 3.85 needs at least 15 characters. */
  function calculateShannonEntropy(s) {
    if (!s) return 0;
    const n = s.length;
    if (n > 65535) return entropyWithMap(s);
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if (c > 255) {
        while (i-- > 0) FREQ[s.charCodeAt(i)] = 0;
        return entropyWithMap(s);
      }
      FREQ[c]++;
    }
    let h = 0;
    for (let i = 0; i < n; i++) { // first-occurrence order; zeroing also resets the table
      const c = s.charCodeAt(i), f = FREQ[c];
      if (f) { const p = f / n; h -= p * Math.log2(p); FREQ[c] = 0; }
    }
    return h;
  }

  /** RFC 3492 decoder for one xn-- label. Returns the input unchanged if malformed. */
  function decodePunycode(label) {
    if (!label.startsWith('xn--') || label.length > LIMITS.LABEL) return label;
    const src = label.slice(4), dash = src.lastIndexOf('-');
    const out = dash > 0 ? Array.from(src.slice(0, dash)) : [];
    let n = 128, i = 0, bias = 72, pos = dash > 0 ? dash + 1 : 0;
    while (pos < src.length) {
      const oldI = i;
      for (let w = 1, k = 36; ; k += 36) {
        const c = src.charCodeAt(pos++);
        const d = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : 36;
        if (d >= 36) return label;
        i += d * w;
        const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (d < t) break;
        w *= 36 - t;
        if (i > 0x7fffffff || w > 0x7fffffff) return label;
      }
      const len = out.length + 1;
      let delta = Math.floor((i - oldI) / (oldI === 0 ? 700 : 2)), k = 0;
      delta += Math.floor(delta / len);
      while (delta > 455) { delta = Math.floor(delta / 35); k += 36; }
      bias = k + Math.floor((36 * delta) / (delta + 38));
      n += Math.floor(i / len);
      i %= len;
      if (n > 0x10ffff) return label;
      out.splice(i++, 0, String.fromCodePoint(n));
    }
    return out.join('');
  }

  // Cyrillic and Greek characters that resemble Latin letters (subset of Unicode confusables).
  const CONFUSABLES = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
    'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'һ': 'h', 'ӏ': 'l', 'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'ι': 'i', 'κ': 'k', 'ı': 'i' };
  const PAIRS = { rn: 'm', vv: 'w', cl: 'd' };
  const SINGLES = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 8: 'b' };

  /** Visual skeleton. map[j] = raw index of skeleton char j; spoofed = raw indices that were rewritten. */
  function skeleton(raw) {
    let text = '';
    const map = [], spoofed = [];
    for (let i = 0; i < raw.length; i++) {
      const pair = PAIRS[raw.substr(i, 2)];
      if (pair) { map.push(i); spoofed.push(i, i + 1); text += pair; i++; continue; }
      let c = raw[i];
      const sub = CONFUSABLES[c] || SINGLES[c] || (c > '\x7f' ? c.normalize('NFKD')[0] : c);
      if (sub !== c) { spoofed.push(i); c = sub; }
      map.push(i); text += c;
    }
    return { text, map, spoofed };
  }

  const ROW = new Uint16Array(64);

  /** Levenshtein distance with one row: O(N*M) time. Reuses ROW when the shorter string fits. */
  function levenshtein(a, b) {
    if (a.length < b.length) { const t = a; a = b; b = t; }
    const m = b.length;
    const row = m < ROW.length ? ROW : new Uint16Array(m + 1);
    for (let j = 0; j <= m; j++) row[j] = j;
    for (let i = 1; i <= a.length; i++) {
      let diag = row[0];
      row[0] = i;
      const ca = a.charCodeAt(i - 1);
      for (let j = 1; j <= m; j++) {
        const up = row[j];
        let v = diag + (ca === b.charCodeAt(j - 1) ? 0 : 1);
        if (up + 1 < v) v = up + 1;
        if (row[j - 1] + 1 < v) v = row[j - 1] + 1;
        row[j] = v;
        diag = up;
      }
    }
    return row[m];
  }

  /** Indices in `a` that differ from `b`. Full matrix for traceback; runs only after a hit. */
  function diffIndices(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) =>
      Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
    for (let i = 1; i <= a.length; i++)
      for (let j = 1; j <= b.length; j++)
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    const out = [];
    for (let i = a.length, j = b.length; i > 0;) {
      if (j > 0 && d[i][j] === d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)) {
        if (a[i - 1] !== b[j - 1]) out.push(i - 1);
        i--; j--;
      } else if (d[i][j] === d[i - 1][j] + 1) { out.push(--i); }
      else j--;
    }
    return out;
  }

  // ---------------------------------------------------------------- hostname analysis
  function splitHost(hostname) {
    const labels = hostname.split('.').filter(Boolean);
    if (/^[\d.]+$/.test(hostname) || hostname.startsWith('[') || labels.length < 2)
      return { registrable: hostname, name: hostname, sub: [] };
    const take = MULTI_SUFFIXES.has(labels.slice(-2).join('.')) && labels.length > 2 ? 3 : 2;
    return { registrable: labels.slice(-take).join('.'), name: labels[labels.length - take], sub: labels.slice(0, -take) };
  }

  // Built once so scans do not concatenate suffixes or recompute brand skeletons.
  const OFFICIAL = [];
  const KEYS = [];
  for (const target of PROTECTED_TARGETS) {
    for (const domain of target.domains)
      OFFICIAL.push({ domain, suffix: '.' + domain, match: Object.freeze({ brand: target.brand, domain }) });
    for (const key of target.keywords) KEYS.push({ key, target, goal: skeleton(key).text });
  }
  const KEY_SKELETON = new Map(KEYS.map((k) => [k.key, k.goal]));

  /** Longest matching official root wins, so pay.google.com resolves to Google Pay. */
  function officialMatch(hostname) {
    let best = null;
    for (let i = 0; i < OFFICIAL.length; i++) {
      const o = OFFICIAL[i];
      if ((hostname === o.domain || hostname.endsWith(o.suffix)) && (!best || o.domain.length > best.domain.length))
        best = o.match;
    }
    return best;
  }

  /** IDN and mixed-script check. Plain accented Latin (münchen) is not "mixed script". */
  function detectHomograph(hostname) {
    const labels = hostname.split('.');
    const unicode = labels.map(decodePunycode);
    return {
      punycode: labels.some((l) => l.startsWith('xn--')),
      mixedScript: unicode.some((l) => /\p{Script=Latin}/u.test(l) && /(?!\p{Script=Latin})\p{L}/u.test(l)),
      unicodeHost: unicode.join('.'),
    };
  }

  /** Compares the registrable label and its hyphen tokens with every brand keyword. */
  function findLookalike(name) {
    let best = null;
    // Candidate 0 is the whole label, then up to seven hyphen tokens.
    for (let n = 0, start = 0, offset = 0; n < 8 && start <= name.length;) {
      let part = name, at = 0;
      if (n > 0) {
        let end = name.indexOf('-', start);
        if (end === -1) end = name.length;
        at = start;
        part = name.slice(start, end);
        start = end + 1;
        if (!part || part === name) continue;
      }
      n++;
      offset = at;
      if (part.length > LIMITS.LABEL) continue;
      const sk = skeleton(part);
      for (let k = 0; k < KEYS.length; k++) {
        const { key, target, goal } = KEYS[k];
        if (part === key || Math.abs(goal.length - sk.text.length) > 2) continue;
        const dist = levenshtein(sk.text, goal);
        // Length gates limit false positives on short names (deliberately stricter than "1 or 2").
        const hit = (dist === 0 && sk.spoofed.length > 0) || (dist === 1 && key.length >= 5) || (dist === 2 && key.length >= 8);
        if (hit && (!best || dist < best.dist)) best = { dist, key, goal, target, offset, sk };
      }
    }
    if (!best) return null;
    const { offset, sk, key, goal } = best;
    const marks = new Set(sk.spoofed);
    for (const j of diffIndices(sk.text, goal)) marks.add(sk.map[j]);
    return {
      brand: best.target.brand,
      expectedDomain: best.target.domains.find((d) => d.startsWith(key + '.')) || best.target.domains[0],
      distance: best.dist,
      spoofedIndices: [...marks].map((i) => i + offset).sort((x, y) => x - y),
    };
  }

  /** The trusted root that `hostname` equals or sits under, else null. */
  function trustedRoot(hostname) {
    let h = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
    for (;;) {
      if (TRUSTED_ROOTS.has(h)) return h;
      const dot = h.indexOf('.');
      if (dot === -1) return null;
      h = h.slice(dot + 1);
    }
  }

  // ---------------------------------------------------------------- form security
  const isTrustedIdp = (url) => url.protocol === 'https:' &&
    TRUSTED_IDPS.some((p) => url.hostname === p.host || url.hostname.endsWith(p.suffix));

  const SENSITIVE = /(?:^|[^a-z])(?:otp|pin|mpin|upi|cvv|passcode|one-time-code)(?:[^a-z]|$)/i;

  function isSensitive(el) {
    if ((el.type || el.getAttribute?.('type') || '').toLowerCase() === 'password') return true;
    return ['name', 'id', 'autocomplete', 'placeholder', 'aria-label']
      .some((a) => SENSITIVE.test(String(el.getAttribute?.(a) || '').slice(0, 80)));
  }

  /** Static inspection only: scripts that submit credentials themselves are invisible here. */
  function analyzeFormSecurity(doc, pageUrl) {
    const result = { hasSensitiveFields: false, insecure: false, crossOrigin: false };
    if (!doc || !pageUrl) return result;
    const inputs = doc.getElementsByTagName?.('input') || doc.querySelectorAll?.('input') || [];
    const local = (h) => h === 'localhost' || h === '127.0.0.1';
    const family = officialMatch(pageUrl.hostname)?.brand;
    for (let i = 0; i < Math.min(inputs.length, LIMITS.INPUTS); i++) {
      const el = inputs[i];
      if (!isSensitive(el)) continue;
      result.hasSensitiveFields = true;
      if (pageUrl.protocol === 'http:' && !local(pageUrl.hostname)) result.insecure = true;
      const form = el.form || el.closest?.('form');
      if (!form) continue;
      const actions = [form.getAttribute?.('action')];
      for (const b of Array.from(form.querySelectorAll?.('[formaction]') || []).slice(0, 5))
        actions.push(b.getAttribute('formaction'));
      for (const raw of actions) {
        if (!raw) continue;
        let target;
        try { target = new URL(raw, doc.baseURI || pageUrl.href); } catch { continue; }
        if (target.protocol === 'http:' && !local(target.hostname)) result.insecure = true;
        // Same-brand SSO (e.g. microsoftonline.com -> live.com) over HTTPS is not treated as an anomaly.
        const sameBrand = family && target.protocol === 'https:' && officialMatch(target.hostname)?.brand === family;
        if (target.origin !== pageUrl.origin && !sameBrand && !isTrustedIdp(target)) result.crossOrigin = true;
      }
    }
    return result;
  }

  // ---------------------------------------------------------------- bias classifier
  // [phrase, weight]. A dimension's score is min(100, sum of weights of distinct phrases found).
  const LEXICON = {
    'Urgency/Fear': [['account suspended', 45], ['will be suspended', 45], ['has been locked', 40], ['unauthorized login', 40],
      ['unauthorized transaction', 40], ['unauthorised transaction', 40], ['suspicious activity', 30], ['suspicious sign-in', 30],
      ['act now', 35], ['immediately', 25], ['urgent', 30], ['within 24 hours', 35], ['expires in', 30], ['time remaining', 25],
      ['wire transfer', 25], ['security alert', 25]],
    'Authority': [['it policy', 35], ['security desk', 35], ['it department', 30], ['reserve bank', 35], ['rbi', 30], ['kyc', 35],
      ['pan card', 35], ['copyright violation', 45], ['takedown', 30], ['compliance', 25], ['administrator', 20], ['mandatory', 20]],
    'Greed/Reward': [['free nitro', 55], ['free discord nitro', 55], ['free skins', 45], ['steam gift', 40], ['cashback', 40],
      ['scratch card', 45], ['you have won', 50], ['you won', 40], ['claim your', 30], ['free verified badge', 55],
      ['blue badge for free', 55], ['reward', 25]],
    'Trust/Familiarity': [['redelivery', 40], ['your parcel', 30], ['shared a document', 40], ['shared document', 35],
      ['invoice attached', 35], ['view invoice', 30], ['collect request', 45], ['enter upi pin to receive', 70],
      ['approve to receive', 55], ['refund', 25], ['as usual', 15]],
  };
  // Aho-Corasick automaton over ASCII, compiled once. One pass finds every phrase.
  const BIASES = Object.keys(LEXICON);
  const PHRASES = [];
  for (let b = 0; b < BIASES.length; b++)
    for (const [phrase, weight] of LEXICON[BIASES[b]])
      PHRASES.push({ bias: b, weight, text: phrase.toLowerCase() });

  const AC = (() => {
    const next = [new Int16Array(128)], out = [null];
    PHRASES.forEach(({ text }, id) => {
      let s = 0;
      for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        if (!next[s][c]) { next[s][c] = next.length; next.push(new Int16Array(128)); out.push(null); }
        s = next[s][c];
      }
      (out[s] || (out[s] = [])).push(id);
    });
    const fail = new Int16Array(next.length), queue = [];
    for (let c = 0; c < 128; c++) if (next[0][c]) queue.push(next[0][c]);
    for (let q = 0; q < queue.length; q++) {
      const s = queue[q];
      if (out[fail[s]]) out[s] = (out[s] || []).concat(out[fail[s]]);
      for (let c = 0; c < 128; c++) {
        const t = next[s][c];
        if (t) { fail[t] = next[fail[s]][c]; queue.push(t); }
        else next[s][c] = next[fail[s]][c];
      }
    }
    const table = new Int16Array(next.length * 128);
    next.forEach((row, s) => table.set(row, s * 128));
    return { table, out };
  })();

  const HITS = new Uint8Array(PHRASES.length); // scratch
  const RECENT = new Uint8Array(64);           // last 64 normalised characters, for word boundaries

  const isSpace = (c) => c === 32 || (c >= 9 && c <= 13) || c === 160 || (c > 5000 &&
    (c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f ||
     c === 0x205f || c === 0x3000 || c === 0xfeff));
  const isWordCode = (c) => (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || (c >= 65 && c <= 90);

  /** Lowercases and collapses whitespace on the fly, so no intermediate strings are created. */
  function scanPhrases(text) {
    HITS.fill(0);
    // The only two characters whose lowercase form is ASCII: handle them the way toLowerCase() does.
    if (/[\u0130\u212a]/.test(text)) text = text.toLowerCase();
    const { table, out } = AC;
    let state = 0, pos = 0, spaced = false;
    for (let i = 0; i < text.length; i++) {
      let c = text.charCodeAt(i);
      if (isSpace(c)) {
        if (spaced) continue;
        spaced = true;
        c = 32;
      } else {
        spaced = false;
        if (c >= 65 && c <= 90) c += 32;
      }
      RECENT[pos & 63] = c < 128 ? c : 0;
      state = c < 128 ? table[state * 128 + c] : 0;
      const ids = out[state];
      if (ids !== null && !(i + 1 < text.length && isWordCode(text.charCodeAt(i + 1)))) {
        for (let k = 0; k < ids.length; k++) {
          const before = pos - PHRASES[ids[k]].text.length;
          if (before < 0 || !isWordCode(RECENT[before & 63])) HITS[ids[k]] = 1;
        }
      }
      pos++;
    }
  }

  /**
   * Bounded text extraction. innerText forces layout and materialises the WHOLE page before any slice,
   * so it is only a fallback. The walker skips script/style/[hidden] but cannot see CSS-hidden text.
   */
  function extractText(doc, fallbackText) {
    let text = '';
    if (doc) {
      try {
        if (doc.body && doc.createTreeWalker) {
          const walker = doc.createTreeWalker(doc.body, 4 /* SHOW_TEXT */);
          for (let i = 0, node; i < LIMITS.NODES && text.length < LIMITS.TEXT && (node = walker.nextNode()); i++) {
            const p = node.parentElement;
            if (p && (/^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/.test(p.tagName) || p.hidden)) continue;
            text += node.nodeValue.slice(0, LIMITS.TEXT - text.length) + ' ';
          }
        } else if (doc.body) text = String(doc.body.innerText || '');
      } catch { text = ''; }
    }
    if (!/\S/.test(text)) text = String(fallbackText || '');
    return text.length > LIMITS.TEXT ? text.slice(0, LIMITS.TEXT) : text;
  }

  function classifyCognitiveBiases(doc, fallbackText) {
    scanPhrases(extractText(doc, fallbackText));
    const biasScores = { 'Urgency/Fear': 0, Authority: 0, 'Greed/Reward': 0, 'Trust/Familiarity': 0 };
    const biasEvidence = { 'Urgency/Fear': [], Authority: [], 'Greed/Reward': [], 'Trust/Familiarity': [] };
    for (let id = 0; id < PHRASES.length; id++) {
      if (!HITS[id]) continue;
      const { bias, weight, text } = PHRASES[id];
      const name = BIASES[bias];
      biasScores[name] = Math.min(100, biasScores[name] + weight);
      biasEvidence[name].push(text);
    }
    let primaryBias = 'None', secondaryBias = 'None', first = 0, second = 0;
    for (let b = 0; b < BIASES.length; b++) { // ties keep lexicon order
      const name = BIASES[b], score = biasScores[name];
      if (score > first) { secondaryBias = primaryBias; second = first; primaryBias = name; first = score; }
      else if (score > second) { secondaryBias = name; second = score; }
    }
    return { primaryBias, secondaryBias, biasScores, biasEvidence };
  }

  // ---------------------------------------------------------------- evaluation
  const severityOf = (p) => (p >= 0.7 ? 'CRITICAL' : p >= 0.5 ? 'HIGH' : p >= 0.3 ? 'MEDIUM' : 'LOW');

  /** Clean result. Bias scores are still filled so the UI profile keeps working. */
  function safeResult(hostname, matchedBrand, expectedDomain, doc, fallbackText, start) {
    const b = classifyCognitiveBiases(doc, fallbackText);
    return {
      verdict: 'SAFE_VERIFIED', isSafe: true, riskScore: 0, hostname, matchedBrand, expectedDomain,
      technicalRisk: 0, urgencyScore: b.biasScores['Urgency/Fear'], combinedScore: 0, requiresCognitiveFriction: false,
      primaryBias: b.primaryBias, secondaryBias: b.secondaryBias, biasScores: b.biasScores, biasEvidence: b.biasEvidence,
      diffHighlight: null, evidence: [], structuralSignature: 'NO_STRUCTURAL_ANOMALY',
      latencyMs: performance.now() - start,
    };
  }

  /** technicalRisk is a noisy-OR, 100*(1 - product(1 - p_i)): a heuristic index, not a probability. */
  function evaluatePage(urlString, doc = null, fallbackText = '') {
    const start = performance.now();
    const evidence = [], signature = [];
    let survive = 1, matchedBrand = null, expectedDomain = null, diffHighlight = null;
    const flag = (type, p, detail, tag = type) => {
      survive *= 1 - p;
      evidence.push({ type, severity: severityOf(p), detail });
      if (!signature.includes(tag)) signature.push(tag);
    };

    let url = null;
    // Fix 2: query and fragment are cut before parsing, so they cannot affect any length or entropy check.
    let input = String(urlString ?? '').trim();
    const cutAt = input.search(/[?#]/);
    if (cutAt !== -1) input = input.slice(0, cutAt);
    if (input.length <= LIMITS.URL * 4) { // bounds parsing cost
      try { url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : 'https://' + input); } catch { /* invalid */ }
      if (url && url.hostname.length + url.pathname.length > LIMITS.URL) url = null;
    }
    if (!url) flag('UNPARSEABLE_URL', 0.35, 'URL is invalid or longer than the scan limit.');

    const hostname = url ? url.hostname.replace(/\.$/, '') : '';
    const official = officialMatch(hostname);
    const trusted = url?.protocol === 'https:' && !USER_CONTENT_HOSTS.has(hostname) ? trustedRoot(hostname) : null;
    if (trusted) return safeResult(hostname, official?.brand ?? null, official?.domain ?? trusted, doc, fallbackText, start);
    // Fast path: other registry domains, HTTPS, no userinfo, not a user-content host, no inputs to inspect.
    if (official && url.protocol === 'https:' && !url.username && !url.password && !USER_CONTENT_HOSTS.has(hostname) &&
        (!doc || doc.getElementsByTagName?.('input').length === 0)) {
      return safeResult(hostname, official.brand, official.domain, doc, fallbackText, start);
    }

    const forms = analyzeFormSecurity(doc, url);
    const bias = classifyCognitiveBiases(doc, fallbackText);

    if (url && (url.username || url.password))
      flag('USERINFO_BYPASS', 0.8, 'Text before "@" is not the destination. The real host follows it.');

    if (official) {
      matchedBrand = official.brand;
      expectedDomain = official.domain;
    } else if (hostname) {
      const { registrable, name, sub } = splitHost(hostname);
      const homo = detectHomograph(hostname);
      if (homo.punycode) flag('PUNYCODE_IDN', 0.25, `Internationalized name, displays as "${homo.unicodeHost}".`);
      if (homo.mixedScript) flag('MIXED_SCRIPT', 0.75, 'Latin letters are mixed with another alphabet.');

      const uName = decodePunycode(name);
      const shown = splitHost(homo.unicodeHost).registrable;
      const exact = PROTECTED_TARGETS.find((t) => t.keywords.includes(name));
      const tokens = name.split('-');
      const lure = tokens.some((t) => LURE_WORDS.has(t));
      const look = exact ? null : findLookalike(uName);
      const combo = exact ? null : PROTECTED_TARGETS.find((t) =>
        tokens.some((k) => t.keywords.includes(k)) && (!t.generic || lure));

      if (look) {
        matchedBrand = look.brand;
        expectedDomain = look.expectedDomain;
        diffHighlight = { actualDomain: shown, expectedDomain, spoofedIndices: look.spoofedIndices };
        flag('TYPOSQUAT_LOOKALIKE', look.distance === 0 ? 0.75 : look.distance === 1 ? 0.6 : 0.4,
          `Looks like ${look.expectedDomain} (distance after visual normalization: ${look.distance}).`,
          look.distance === 0 ? 'HOMOGLYPH' : `TYPOSQUAT_${look.distance}`);
      } else if (combo) {
        matchedBrand = combo.brand;
        expectedDomain = combo.domains[0];
        flag('BRAND_IN_DOMAIN', 0.4, `Uses the ${combo.brand} name on an unlisted domain.`);
      } else if (exact) {
        matchedBrand = exact.brand;
        expectedDomain = exact.domains[0];
        flag('UNLISTED_BRAND_SUFFIX', 0.45, `${exact.brand} name on a suffix that is not in the registry.`);
      }
      if ((look || combo) && lure) flag('LURE_KEYWORD', 0.3, 'Domain also contains a login or reward word.');

      if (sub.length) {
        const prefix = sub.join('.');
        const subTokens = prefix.split(/[.-]/).map((t) => skeleton(decodePunycode(t).slice(0, LIMITS.LABEL)).text);
        const hit = PROTECTED_TARGETS.find((t) =>
          t.domains.some((d) => ('.' + prefix + '.').includes('.' + d + '.') || prefix.includes(d + '-')) ||
          (!t.generic && t.keywords.some((k) => subTokens.includes(KEY_SKELETON.get(k)))));
        if (hit) {
          matchedBrand = matchedBrand || hit.brand;
          expectedDomain = expectedDomain || hit.domains[0];
          const needle = hit.domains.find((d) => prefix.includes(d)) || hit.keywords.find((k) => prefix.includes(k));
          if (!diffHighlight) {
            // Exact brand text: mark all of it. Visual spoof: mark only the rewritten characters.
            let marks = needle ? Array.from(needle, (_, i) => hostname.indexOf(needle) + i) : [];
            for (let at = 0, parts = prefix.split(/([.-])/), i = 0; !needle && i < parts.length; at += parts[i++].length) {
              const sk = skeleton(parts[i].slice(0, LIMITS.LABEL));
              if (hit.keywords.some((k) => KEY_SKELETON.get(k) === sk.text)) marks = sk.spoofed.map((j) => at + j);
            }
            if (marks.length) diffHighlight = { actualDomain: hostname, expectedDomain: hit.domains[0], spoofedIndices: marks };
          }
          flag('SUBDOMAIN_IMPERSONATION', 0.75, `${hit.brand} appears in the subdomain; the real domain is ${registrable}.`);
        }
        if (sub.some((l) => l !== 'www' && l.length >= 10 && !l.startsWith('xn--') && calculateShannonEntropy(l) > 3.85))
          flag('HIGH_ENTROPY_SUBDOMAIN', 0.35, 'Subdomain looks randomly generated.');
      }
    }

    if (forms.insecure) flag('INSECURE_CREDENTIAL_FORM', 0.7, 'Credentials can travel over unencrypted HTTP.', 'INSECURE_FORM');
    if (forms.crossOrigin) flag('CROSS_ORIGIN_FORM', 0.55, 'Credential form submits to a different origin.');

    const technicalRisk = Math.round(100 * (1 - survive));
    const maxBias = bias.primaryBias === 'None' ? 0 : bias.biasScores[bias.primaryBias];
    const verified = !!official && url.protocol === 'https:' && !USER_CONTENT_HOSTS.has(hostname) && technicalRisk === 0;
    // Persuasive language alone is capped at 25, so it can never raise a warning by itself.
    const combinedScore = verified ? 0 : Math.round(technicalRisk === 0
      ? 0.25 * maxBias
      : technicalRisk + (100 - technicalRisk) * 0.35 * (maxBias / 100));
    const verdict = verified ? 'SAFE_VERIFIED'
      : combinedScore >= 65 ? 'HIGH_RISK_INTERVENE' : combinedScore >= 35 ? 'CAUTION' : 'LOW_RISK';
    if (signature.length && bias.primaryBias !== 'None') signature.push(bias.primaryBias);

    return {
      verdict, isSafe: verdict === 'SAFE_VERIFIED' || verdict === 'LOW_RISK', riskScore: combinedScore,
      hostname, matchedBrand, expectedDomain,
      technicalRisk, urgencyScore: bias.biasScores['Urgency/Fear'], combinedScore,
      requiresCognitiveFriction: verdict === 'HIGH_RISK_INTERVENE' || (verdict === 'CAUTION' && maxBias >= 40),
      ...bias,
      diffHighlight, evidence,
      structuralSignature: signature.sort().join('|') || 'NO_STRUCTURAL_ANOMALY',
      latencyMs: performance.now() - start,
    };
  }

  // ---------------------------------------------------------------- verification
  function runSelfTest(iterations = 3000) {
    const has = (r, t) => r.evidence.some((e) => e.type === t);
    const cases = [
      ['authentic Google urgent alert', 'https://accounts.google.com/signin', 'Security alert: suspicious sign-in. Act now.',
        (r) => r.verdict === 'SAFE_VERIFIED' && r.technicalRisk === 0 && !r.requiresCognitiveFriction],
      ['rn homoglyph', 'https://rnicrosoftonline-auth.com/login', 'IT policy: sign in immediately.',
        (r) => r.verdict === 'HIGH_RISK_INTERVENE' && has(r, 'TYPOSQUAT_LOOKALIKE') && r.diffHighlight.spoofedIndices.join() === '0,1'],
      ['Punycode Cyrillic', 'https://xn--pple-43d.com', '',
        (r) => r.verdict === 'HIGH_RISK_INTERVENE' && has(r, 'PUNYCODE_IDN') && has(r, 'MIXED_SCRIPT') && r.matchedBrand === 'Apple'],
      ['@ bypass', 'https://discord.com@evil.xyz', 'Claim your free Nitro',
        (r) => r.hostname === 'evil.xyz' && has(r, 'USERINFO_BYPASS') && r.requiresCognitiveFriction],
      ['UPI cashback lure', 'https://paytm-cashback-reward.in', 'You have won! Scratch card cashback, claim your reward.',
        (r) => r.verdict === 'HIGH_RISK_INTERVENE' && r.primaryBias === 'Greed/Reward'],
      ['high-entropy subdomain', 'https://x7k9qz2mvb4tjw8r.example.net', '',
        (r) => r.verdict === 'CAUTION' && has(r, 'HIGH_ENTROPY_SUBDOMAIN')],
    ];
    let passed = 0;
    for (const [label, url, text, check] of cases) {
      const ok = check(evaluatePage(url, null, text));
      passed += ok;
      console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`);
    }
    // Latency: URL plus 4,000 characters of text, no DOM.
    const filler = 'Your parcel invoice is ready. Please verify your account immediately. '.repeat(60);
    for (let i = 0; i < 500; i++) evaluatePage(cases[i % 6][1], null, filler); // JIT warm-up
    const t = new Float64Array(iterations); // preallocated so sample storage adds no GC pressure
    for (let i = 0; i < iterations; i++) t[i] = evaluatePage(cases[i % 6][1], null, filler).latencyMs;
    t.sort();
    const stats = {
      passed, total: cases.length,
      avgMs: t.reduce((a, b) => a + b, 0) / t.length,
      p99Ms: t[Math.floor(t.length * 0.99)],
      maxMs: t[t.length - 1],
    };
    console.log(`${passed}/${cases.length} passed | avg ${stats.avgMs.toFixed(4)} ms | p99 ${stats.p99Ms.toFixed(4)} ms | ` +
      `max ${stats.maxMs.toFixed(3)} ms | target p99 < 0.5 ms: ${stats.p99Ms < 0.5 ? 'PASS' : 'FAIL'}`);
    return stats;
  }

  const api = Object.freeze({
    PROTECTED_TARGETS, calculateShannonEntropy, detectHomograph, decodePunycode, levenshtein,
    analyzeFormSecurity, classifyCognitiveBiases, evaluatePage, runSelfTest,
  });
  root.CyberSafeDetector = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
    if (typeof require !== 'undefined' && require.main === module)
      process.exitCode = runSelfTest().passed === 6 ? 0 : 1;
  }
})(typeof window !== 'undefined' ? window : globalThis);
