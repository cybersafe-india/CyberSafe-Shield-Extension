/**
 * CyberSafe TrustCheck v2.0: content.js (Manifest V3, ES2022+, zero dependencies)
 * Load order: detector.js, then content.js. No network APIs are used.
 * Persisted data: aggregate counters, anonymized signatures and random approval tokens only.
 */
(() => {
  'use strict';
  if (globalThis.__cyberSafeTrustCheck) return;
  globalThis.__cyberSafeTrustCheck = true;

  const STATS_KEY = 'trustcheck_stats';
  const TOKENS_KEY = 'trustcheck_approvals';
  const SESSION_PREFIX = 'cybersafe_tc_ok:';
  const COUNTDOWN_MS = 3000;

  const BIASES = [
    [/urgen|fear|scarc/i, 'Urgency/Fear', 'This page uses artificial time pressure or account-suspension panic to rush your brain’s fast autopilot (System 1) before you check the URL.'],
    [/author/i, 'Authority', 'This page impersonates an IT admin, bank, or regulator to trigger automatic obedience.'],
    [/greed|reward/i, 'Greed/Reward', 'This page dangles free rewards, Nitro, skins, or cashback to override skepticism.'],
    [/trust|familiar/i, 'Trust/Familiarity', 'This page mimics a routine login, refund, or document workflow so you click out of habit.'],
  ];

  /* ---------- Storage (chrome.storage.local with in-memory fallback) ---------- */
  const memory = new Map();
  const store = {
    async get(key) {
      try {
        const data = await chrome.storage.local.get(key);
        return data[key];
      } catch { return memory.get(key); }
    },
    async set(key, value) {
      memory.set(key, value);
      try { await chrome.storage.local.set({ [key]: value }); } catch { /* memory only */ }
    },
  };

  let queue = Promise.resolve();
  function updateStats(mutate) {
    queue = queue.then(async () => {
      const stats = {
        totalScans: 0, threatsBlocked: 0, bypassesCompleted: 0,
        biasCounts: {}, recentSignatures: [], lastScanResult: null,
        ...(await store.get(STATS_KEY)),
      };
      mutate(stats);
      await store.set(STATS_KEY, stats);
    }).catch(() => {});
  }

  /* ---------- Approvals ----------
   * The host page can write sessionStorage, so a plain "done" flag could be forged.
   * The tab holds a random token; it counts only if extension storage also holds it.
   */
  const approvedHosts = new Set();
  let tokens = new Set();
  let tokensLoaded = false;
  const ready = store.get(TOKENS_KEY)
    .then((list) => { tokens = new Set(Array.isArray(list) ? list : []); })
    .finally(() => { tokensLoaded = true; });

  function sessionToken() {
    try { return sessionStorage.getItem(SESSION_PREFIX + location.hostname); } catch { return null; }
  }
  const isApproved = () => approvedHosts.has(location.hostname) || tokens.has(sessionToken());

  function approve() {
    approvedHosts.add(location.hostname);
    const token = [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, '0')).join('');
    try { sessionStorage.setItem(SESSION_PREFIX + location.hostname, token); } catch { return; }
    tokens = new Set([...tokens, token].slice(-50));
    store.set(TOKENS_KEY, [...tokens]);
  }

  /* ---------- Scanning ---------- */
  let lastResult = null;
  let lastScannedUrl = location.href;
  let ui = null;

  // Uses result.biases when present, otherwise primaryBias/secondaryBias.
  function activeBiases(result) {
    const list = result.biases?.length ? result.biases : [result.primaryBias, result.secondaryBias];
    return [...new Set(list
      .filter((b) => typeof b === 'string' && b.trim() && b.trim().toLowerCase() !== 'none')
      .map((b) => b.trim()))];
  }

  function biasInfo(name) {
    if (!name) return null;
    const hit = BIASES.find(([re]) => re.test(String(name)));
    return hit ? { name: hit[1], text: hit[2] }
      : { name: String(name), text: 'This page is using a pressure tactic. Check the address before doing anything.' };
  }

  // Keep only short opaque codes; hash anything that could carry a domain or URL.
  function anonymize(signature) {
    if (!signature) return null;
    const s = typeof signature === 'string' ? signature : JSON.stringify(signature);
    if (/^[A-Za-z0-9_|:+-]{1,96}$/.test(s) && !s.includes(location.hostname)) return s;
    let h = 0x811c9dc5;
    for (const ch of s) h = Math.imul(h ^ ch.codePointAt(0), 0x01000193) >>> 0;
    return `fnv1a:${h.toString(16)}`;
  }

  function scan(countIt, replace = false) {
    let result;
    try {
      result = globalThis.CyberSafeDetector?.evaluatePage(location.href, document);
    } catch (error) {
      console.warn('[TrustCheck] detector error:', error?.name);
      return;
    }
    if (!result) return;
    lastResult = result;
    const summary = {
      flagged: !!result.requiresCognitiveFriction,
      primaryBias: biasInfo(activeBiases(result)[0])?.name ?? null,
      latencyMs: Number(result.latencyMs) || 0,
      structuralSignature: anonymize(result.structuralSignature),
      at: Date.now(),
    };
    updateStats((s) => {
      if (countIt) s.totalScans += 1;
      s.lastScanResult = summary;
    });
    if (!result.requiresCognitiveFriction) return;

    const decide = () => {
      if ((ui && !replace) || isApproved()) return;
      const replaced = !!ui;
      const focusTarget = ui?.previousFocus;
      ui?.close(); // never stack two overlays
      mount(result, focusTarget);
      if (replaced) return; // same intervention, already counted
      updateStats((s) => {
        s.threatsBlocked += 1;
        for (const name of new Set(activeBiases(result).map((b) => biasInfo(b).name))) {
          s.biasCounts[name] = (s.biasCounts[name] ?? 0) + 1;
        }
        if (summary.structuralSignature) {
          s.recentSignatures = [...s.recentSignatures, summary.structuralSignature].slice(-20);
        }
      });
    };
    // Block synchronously unless a stored approval still needs to be loaded.
    if (!tokensLoaded && sessionToken()) ready.then(decide);
    else decide();
  }

  /* ---------- DOM helpers ---------- */
  function el(tag, props = {}, ...children) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  }

  function deepActive() {
    let node = document.activeElement;
    while (node?.shadowRoot?.activeElement) node = node.shadowRoot.activeElement;
    return node;
  }

  function renderDomain(domain, indices = []) {
    const bad = new Set(indices);
    const chars = [...domain];
    const line = el('div', { className: 'domain', dir: 'ltr' });
    for (let i = 0; i < chars.length;) {
      const flagged = bad.has(i);
      let j = i + 1;
      while (j < chars.length && bad.has(j) === flagged) j += 1;
      const text = chars.slice(i, j).join('');
      line.append(flagged ? el('mark', { textContent: text }) : text);
      i = j;
    }
    return line;
  }

  function evidenceText(item) {
    if (typeof item === 'string') return item;
    return item?.label ?? item?.title ?? item?.description ?? item?.detail ?? item?.type ?? item?.code ?? '';
  }

  const CSS = `
    :host { color-scheme: dark; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    .backdrop { position: fixed; inset: 0; overflow: auto; display: flex; padding: 16px;
      background: rgba(2, 6, 23, .96); font: 16px/1.5 system-ui, sans-serif; color: #f8fafc; }
    .card { width: min(640px, 100%); margin: auto; background: #0f172a; border: 1px solid #475569;
      border-top: 6px solid #f43f5e; border-radius: 10px; padding: 24px; animation: in .2s ease-out; }
    h1 { font-size: 1.5rem; line-height: 1.25; }
    h2 { font-size: 1rem; margin: 20px 0 6px; }
    p { color: #e2e8f0; }
    .compare { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; margin-top: 16px; }
    .box { background: #020617; border: 1px solid #9f1239; border-radius: 8px; padding: 12px; }
    .box.ok { border-color: #059669; }
    .domain { font: 700 1.15rem/2 ui-monospace, Consolas, monospace; overflow-wrap: anywhere; }
    .ok .domain { color: #6ee7b7; }
    mark { background: #881337; color: #fff; border: 2px solid #fbbf24; border-radius: 4px;
      padding: 0 2px; margin: 0 1px; animation: pulse 1.2s ease-in-out infinite; }
    ul { list-style: none; display: flex; flex-wrap: wrap; gap: 6px; }
    li { background: #1e293b; border: 1px solid #64748b; border-radius: 99px; padding: 3px 11px; font-size: .875rem; overflow-wrap: anywhere; }
    li.local { border-color: #34d399; color: #a7f3d0; }
    label { display: flex; gap: 10px; align-items: flex-start; margin-top: 20px; padding: 12px;
      border: 2px dashed #fbbf24; border-radius: 8px; cursor: pointer; overflow-wrap: anywhere; }
    input { width: 20px; height: 20px; flex: none; margin-top: 2px; accent-color: #fbbf24; }
    .count { margin: 10px 0; color: #fde68a; font-variant-numeric: tabular-nums; }
    button { width: 100%; font: inherit; border-radius: 8px; padding: 12px; cursor: pointer; }
    .safe { background: #6ee7b7; color: #022c22; border: 0; font-weight: 700; margin-top: 4px; }
    .safe:hover { background: #a7f3d0; }
    .risk { background: transparent; color: #fecdd3; border: 1px solid #fb7185; margin-top: 10px; }
    .risk:disabled { color: #94a3b8; border-color: #475569; cursor: not-allowed; }
    button:focus-visible, input:focus-visible { outline: 3px solid #7dd3fc; outline-offset: 3px; }
    @keyframes pulse { 50% { background: #92400e; } }
    @keyframes in { from { opacity: 0; transform: translateY(8px); } }
    @media (prefers-reduced-motion: reduce) { * { animation: none !important; } }
  `;

  const HOST_STYLE = [
    'all:initial', 'position:fixed', 'inset:0', 'width:100vw', 'height:100dvh', 'max-width:none',
    'max-height:none', 'margin:0', 'padding:0', 'border:0', 'display:block', 'visibility:visible',
    'opacity:1', 'pointer-events:auto', 'transform:none', 'filter:none', 'clip-path:none',
    'z-index:2147483647',
  ].map((rule) => `${rule} !important`).join(';');

  /* ---------- Overlay ---------- */
  function mount(result, focusTarget) {
    const previousFocus = focusTarget ?? deepActive();
    previousFocus?.blur?.();

    const host = el('div');
    host.setAttribute('popover', 'manual'); // top layer
    host.setAttribute('style', HOST_STYLE);
    const appliedStyle = host.getAttribute('style');
    const root = host.attachShadow({ mode: 'closed' });
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(CSS);
      root.adoptedStyleSheets = [sheet];
    } catch {
      root.append(el('style', { textContent: CSS }));
    }

    const diff = result.diffHighlight ?? {};
    const actual = String(diff.actualDomain || location.hostname || 'this local page');
    const expected = String(diff.expectedDomain || result.expectedDomain || '').toLowerCase();
    const external = (result.evidence ?? []).some((e) => /cross.?origin|external/i.test(`${evidenceText(e)} ${e?.type ?? ''}`));
    const statement = expected && expected !== actual.toLowerCase()
      ? `I see that “${actual}” is NOT “${expected}”.`
      : external
        ? 'I acknowledge this form submits to an unverified external host.'
        : `I acknowledge that “${actual}” has not been verified as safe.`;

    const check = el('input', { type: 'checkbox' });
    const count = el('p', { className: 'count' });
    const safe = el('button', { type: 'button', className: 'safe', textContent: 'Take Me to Safety' });
    const risk = el('button', { type: 'button', className: 'risk', disabled: true, textContent: 'Proceed Anyway (Unsafe)' });

    const validBiases = activeBiases(result);
    const biases = validBiases.length === 0
      ? [el('h2', { textContent: 'Psychological bias' }),
        el('ul', {}, el('li', { textContent: 'Cognitive Mirror: None' }))]
      : [...new Map(validBiases.map(biasInfo).map((b) => [b.name, b])).values()]
        .flatMap((b) => [el('h2', { textContent: `Cognitive Mirror: ${b.name}` }), el('p', { textContent: b.text })]);

    const pills = (result.evidence ?? []).map(evidenceText).filter(Boolean)
      .map((text) => el('li', { textContent: String(text) }));
    const latency = Number(result.latencyMs);
    if (Number.isFinite(latency)) pills.push(el('li', { textContent: `Scanned in ${latency.toFixed(3)} ms` }));
    pills.push(el('li', { className: 'local', textContent: '0 Bytes Sent • 100% Local' }));

    const card = el('div', { className: 'card' },
      el('h1', { id: 'title', textContent: 'Stop. Check this address before you type.' }),
      el('div', { className: 'compare' },
        el('div', { className: 'box' }, el('p', { textContent: 'You Are Visiting:' }), renderDomain(actual, diff.spoofedIndices)),
        expected && el('div', { className: 'box ok' }, el('p', { textContent: 'Official Brand Domain:' }), renderDomain(expected))),
      ...biases,
      el('h2', { textContent: 'Technical evidence' }),
      el('ul', {}, ...pills),
      el('label', {}, check, el('span', { textContent: statement })),
      count, safe, risk);

    const backdrop = el('div', { className: 'backdrop' }, card);
    backdrop.setAttribute('role', 'alertdialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.setAttribute('aria-labelledby', 'title');
    root.append(backdrop);

    /* Countdown: advances only while the tab is visible. */
    let remaining = COUNTDOWN_MS;
    let last = performance.now();
    const sync = () => {
      risk.disabled = !(remaining <= 0 && check.checked);
      count.textContent = remaining > 0
        ? `Reflection time: ${(remaining / 1000).toFixed(1)}s`
        : check.checked ? 'Bypass unlocked. Leaving is still the safe choice.' : 'Tick the box above to unlock the bypass.';
    };
    const tick = () => {
      const now = performance.now();
      if (document.visibilityState === 'visible') remaining = Math.max(0, remaining - Math.min(now - last, 200));
      last = now;
      sync();
      if (remaining <= 0) clearInterval(timer);
    };
    const timer = setInterval(tick, 100);
    const onVisibility = () => { last = performance.now(); };
    document.addEventListener('visibilitychange', onVisibility);
    check.addEventListener('change', sync);

    /* Keep the host attached, styled, on top, and the page behind it inert. */
    const inerted = new Set();
    const enforce = () => {
      if (!host.isConnected) document.documentElement.append(host);
      if (host.getAttribute('style') !== appliedStyle) host.setAttribute('style', appliedStyle);
      if (host.getAttribute('popover') !== 'manual') host.setAttribute('popover', 'manual');
      for (const node of document.documentElement.children) {
        if (node !== host && node.localName !== 'head' && !node.inert) {
          node.inert = true;
          inerted.add(node);
        }
      }
      try { if (!host.matches(':popover-open')) host.showPopover(); } catch { /* z-index fallback */ }
    };
    enforce();
    const observer = new MutationObserver(enforce);
    observer.observe(document.documentElement, { childList: true });
    observer.observe(host, { attributes: true });
    const guard = setInterval(() => {
      enforce();
      const topmost = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
      if (topmost && topmost !== host) {
        try { host.hidePopover(); host.showPopover(); } catch { /* ignore */ }
      }
    }, 500);

    const close = () => {
      clearInterval(timer);
      clearInterval(guard);
      observer.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      for (const node of inerted) node.inert = false;
      host.remove();
      ui = null;
    };

    const goSafe = () => {
      ui.leaving = true;
      const validDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(expected) && expected !== location.hostname;
      if (validDomain) return location.assign(`https://${expected}`);
      if (history.length <= 1) return location.replace('about:blank');
      const from = location.href;
      history.back();
      setTimeout(() => { if (ui && location.href === from) location.replace('about:blank'); }, 800);
    };

    safe.addEventListener('click', (e) => { if (e.isTrusted) goSafe(); });
    risk.addEventListener('click', (e) => {
      if (!e.isTrusted || remaining > 0 || !check.checked) return;
      // Reject mouse clicks when something else sits over the overlay.
      if (e.detail > 0 && document.elementFromPoint(e.clientX, e.clientY) !== host) return;
      approve();
      updateStats((s) => { s.bypassesCompleted += 1; });
      close();
      if (previousFocus?.isConnected) previousFocus.focus?.();
    });

    ui = { host, goSafe, close, previousFocus, leaving: false };
    sync();
    safe.focus();
  }

  /* ---------- Page event interception ---------- */
  for (const type of ['keydown', 'keypress', 'keyup']) {
    addEventListener(type, (e) => {
      if (!ui) return;
      e.stopImmediatePropagation(); // native button and checkbox behaviour still works
      if (e.key === 'Escape') {
        e.preventDefault();
        if (type === 'keydown' && !e.repeat) ui.goSafe();
      } else if (e.target !== ui.host && e.key !== 'Tab') {
        e.preventDefault();
      }
    }, true);
  }

  addEventListener('submit', (e) => {
    if (!ui) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }, true);

  const SENSITIVE = /(^|[^a-z])(otp|upi|m?pin|cvv)([^a-z]|$)|one-time-code|passcode|upi[_-]?id/i;
  function isSensitive(node) {
    if (!(node instanceof HTMLInputElement)) return false;
    if (node.type === 'password') return true;
    return ['name', 'id', 'autocomplete', 'placeholder', 'aria-label']
      .some((attr) => SENSITIVE.test(node.getAttribute(attr) ?? ''));
  }

  addEventListener('focusin', (e) => {
    const target = e.composedPath()[0];
    if (ui) {
      if (e.target !== ui.host) target.blur?.();
    } else if (isSensitive(target)) {
      scan(false);
    }
  }, true);

  /* ---------- SPA navigation ----------
   * Content scripts run in an isolated world, so wrapping history.pushState here
   * would not see the page's calls. Watch URL changes instead.
   */
  const whenIdle = (fn) => (globalThis.requestIdleCallback
    ? requestIdleCallback(fn, { timeout: 100 })
    : setTimeout(fn, 0));

  function runScan() {
    lastScannedUrl = location.href;
    // The user chose safety and the URL changed: drop the old overlay.
    if (ui?.leaving) ui.close();
    // Otherwise it is removed only when a new one replaces it, so a page
    // cannot dismiss the warning just by rewriting its own URL.
    whenIdle(() => scan(true, true));
  }

  function checkUrl() {
    if (location.href !== lastScannedUrl) runScan();
  }

  addEventListener('popstate', checkUrl);
  addEventListener('hashchange', checkUrl);
  addEventListener('pageshow', checkUrl);
  globalThis.navigation?.addEventListener('currententrychange', checkUrl);

  // Throttled: at most one URL check every 500 ms, however busy the DOM is.
  let pending = null;
  new MutationObserver(() => {
    pending ??= setTimeout(() => { pending = null; checkUrl(); }, 500);
  }).observe(document.documentElement, { childList: true, subtree: true });

  /* ---------- popup.html bridge ---------- */
  globalThis.chrome?.runtime?.onMessage?.addListener((message, sender, sendResponse) => {
    if (message?.type !== 'GET_CURRENT_PAGE_ANALYSIS') return false;
    sendResponse({
      ok: !!lastResult,
      analysis: lastResult ? JSON.parse(JSON.stringify(lastResult)) : null,
      interventionActive: !!ui,
      bypassed: isApproved(),
    });
    return false;
  });

  runScan();
})();
