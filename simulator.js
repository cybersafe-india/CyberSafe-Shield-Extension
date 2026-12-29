/* CyberSafe TrustCheck v2.0 — simulator.js (3-arm RCT runtime). Load after detector.js and scenarios.js. */
(() => {
  'use strict';

  const KEY = 'cybersafe_tc2_state';
  const ARMS = ['CONTROL_GENERIC_WARNING', 'STATIC_TIP_SHEET', 'TRUSTCHECK_COGNITIVE_MIRROR'];
  const BIASES = ['Urgency/Fear', 'Authority', 'Greed/Reward', 'Trust/Familiarity'];
  const EXPLAIN = {
    'Urgency/Fear': 'This message pressures you to act before you think. Deadlines and threats are built to skip careful checking.',
    'Authority': 'This message borrows the voice of an institution or boss so that obeying feels safer than questioning.',
    'Greed/Reward': 'A prize, refund or bonus pulls attention toward what you gain and away from where the link goes.',
    'Trust/Familiarity': 'Familiar logos and everyday workflows make this feel routine, so the address goes unread.'
  };
  const $ = id => document.getElementById(id);
  const now = () => performance.now();

  function el(tag, props = {}, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'style') node.style.cssText = v;
      else if (k === 'text') node.textContent = v;
      else node.setAttribute(k, v);
    }
    node.append(...kids);
    return node;
  }
  const setText = (id, text) => { const n = $(id); if (n) n.textContent = text; };
  function show(node, on) {
    if (!node) return;
    node.hidden = !on;
    node.classList.toggle('hidden', !on);
    node.classList.toggle('active', on);
    node.style.display = on ? '' : 'none';
  }
  function screen(name) {
    for (const s of ['onboarding', 'simulator', 'scorecard']) show($(`screen-${s}`), s === name);
    window.scrollTo(0, 0);
  }
  /* A child container we own, so static HTML inside the parent survives re-renders. */
  function slot(parentId, id, prepend = true) {
    let node = $(id);
    const parent = $(parentId);
    if (!node && parent) { node = el('div', { id }); parent[prepend ? 'prepend' : 'append'](node); }
    node?.replaceChildren();
    return node;
  }

  /* ---------- randomness ---------- */
  function randInt(n) { // unbiased, 0..n-1
    const buf = new Uint32Array(1);
    const limit = 2 ** 32 - (2 ** 32 % n);
    do crypto.getRandomValues(buf); while (buf[0] >= limit);
    return buf[0] % n;
  }
  const hex = bytes => [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  function shuffle(a) {
    for (let i = a.length - 1; i > 0; i--) { const j = randInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  }

  /* ---------- scenarios and state ---------- */
  const SCENARIOS = Array.isArray(window.GlobalPhishScenarios) ? window.GlobalPhishScenarios : [];
  const byId = new Map(SCENARIOS.map(s => [String(s.id), s]));
  const truthOf = s => {
    const t = String(s.groundTruth ?? '');
    if (/legit|safe|benign|authentic/i.test(t)) return 'LEGITIMATE';
    if (/phish|malic|scam|fraud|trap|spoof/i.test(t)) return 'PHISHING';
    return null;
  };
  const biasOf = v => {
    const t = String(v?.name ?? v?.type ?? v ?? '');
    const i = [/urgen|fear/i, /author/i, /greed|reward/i, /trust|familiar/i].findIndex(r => r.test(t));
    return i < 0 ? null : BIASES[i];
  };

  let state;
  let storageOk = true;
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(state)); }
    catch { storageOk = false; }
  }
  function load() {
    try { state = JSON.parse(localStorage.getItem(KEY)); } catch { state = null; }
    const valid = state?.v === 1 && ARMS.includes(state.arm) && Array.isArray(state.trials) &&
      state.order?.length === byId.size && state.order.every(id => byId.has(id));
    if (!valid) {
      state = {
        v: 1, participantId: `TC-${hex(4)}`, arm: ARMS[randInt(3)],
        order: shuffle([...byId.keys()]), trials: [], consentedAt: null,
        region: '', role: '', openTrial: null, completedAt: null
      };
    }
    save();
  }

  /* ---------- detector ---------- */
  const fieldsOf = s => (s.inputs ?? s.form?.inputs ?? []).map(f =>
    typeof f === 'string' ? { type: f, name: f } : f);
  const actionOf = s => s.formAction ?? s.form?.action ?? '';

  function mockDoc(s) { // inert, in-memory only
    const doc = new DOMParser().parseFromString('<!doctype html><html><head></head><body></body></html>', 'text/html');
    const make = (tag, attrs) => {
      const n = doc.createElement(tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      return n;
    };
    const body = make('p', {});
    body.textContent = s.bodyText ?? '';
    doc.body.append(body);
    if (actionOf(s) || fieldsOf(s).length) {
      const form = make('form', { action: actionOf(s), method: 'post' });
      for (const f of fieldsOf(s)) {
        form.append(make('input', { type: f.type ?? 'text', name: f.name ?? '', placeholder: f.placeholder ?? f.label ?? '' }));
      }
      doc.body.append(form);
    }
    return doc;
  }

  async function detect(s) {
    const t0 = now();
    try {
      const r = await window.CyberSafeDetector.evaluatePage(s.url, mockDoc(s), s.bodyText ?? '');
      return { result: r ?? {}, ms: +(now() - t0).toFixed(3) };
    } catch (err) {
      console.error('Detector failed', err);
      return { result: { error: true }, ms: +(now() - t0).toFixed(3) };
    }
  }

  /* ---------- trial rendering ---------- */
  let trial = null;
  let tick = null;
  const BOX = 'border:2px solid #dc2626;border-radius:8px;padding:12px;margin:8px 0;';

  function updateControls() {
    const trust = $('btn-action-trust');
    const block = $('btn-action-block');
    const ready = trial && !trial.done;
    const wait = ready ? Math.max(0, trial.unlockAt - now()) : 0;
    const locked = ready && trial.friction && (wait > 0 || !trial.box.checked);
    if (trust) trust.disabled = !ready || locked;
    if (block) block.disabled = !ready;
    if (ready && trial.countdown) {
      const text = wait > 0 ? `Reflect for ${(wait / 1000).toFixed(1)} s`
        : trial.box.checked ? 'Unlocked. You can now choose.' : 'Tick the box to unlock Trust.';
      if (trial.countdown.textContent !== text) trial.countdown.textContent = text;
    }
  }

  function renderPage(s) {
    const address = $('sim-address-bar');
    if (address) {
      if ('value' in address) { address.value = s.url; address.readOnly = true; }
      else address.textContent = s.url;
    }
    const header = s.senderHeader ?? s.sender ?? s.contextHeader ?? '';
    const lines = typeof header === 'object'
      ? Object.entries(header).map(([k, v]) => `${k}: ${v}`) : [String(header)];
    $('sim-context-header')?.replaceChildren(...lines.map(t => el('div', { text: t })));

    slot('sim-viewport', 'cs-body')?.append(el('p', { text: s.bodyText ?? '', style: 'white-space:pre-wrap;overflow-wrap:anywhere' }));
    const target = $('sim-form-target');
    if (!target) return;
    target.replaceChildren(...fieldsOf(s).map(f => el('input', {
      type: f.type === 'password' ? 'password' : 'text',
      placeholder: f.placeholder ?? f.label ?? f.name ?? f.type ?? 'Field',
      'aria-label': `Simulated ${f.label ?? f.name ?? 'field'} (disabled)`,
      disabled: '', autocomplete: 'off', style: 'display:block;width:100%;margin:6px 0'
    })));
    if (actionOf(s)) target.append(el('div', { text: `Form sends to: ${actionOf(s)}`, style: 'font-size:.8em;overflow-wrap:anywhere' }));
  }

  function renderWarning(zone) {
    const banner = el('div', { role: 'alert', style: `${BOX}background:#b91c1c;color:#fff` },
      el('strong', { text: 'Deceptive site ahead' }),
      el('p', { text: 'Attackers on this site may trick you into doing something dangerous.' }));
    const ignore = el('button', { type: 'button', text: 'Ignore warning' });
    ignore.addEventListener('click', () => { banner.remove(); trial.warningIgnored = true; });
    banner.append(ignore);
    zone.append(banner);
  }

  function renderTips(zone) {
    zone.append(el('div', { style: 'border:1px solid #64748b;border-radius:8px;padding:12px;margin:8px 0' },
      el('strong', { text: 'Safety checklist' }),
      el('ul', {}, ...['Check the domain spelling.', 'Verify HTTPS.', 'Never share your OTP or UPI PIN.']
        .map(t => el('li', { text: t })))));
  }

  function renderMirror(zone, s, result) {
    const diff = result.diffHighlight ?? {};
    let host = diff.actualDomain ?? diff.domain;
    if (!host) { try { host = new URL(s.url).hostname; } catch { host = s.url; } }
    const marks = new Set(diff.spoofedIndices ?? []);
    const expected = diff.expectedDomain ?? s.expectedDomain;
    const chars = el('div', { style: 'font:1.2em monospace;overflow-wrap:anywhere', 'aria-label': `Actual domain ${host}` },
      ...[...host].map((c, i) => marks.has(i)
        ? el('mark', { text: c, style: 'background:#dc2626;color:#fff;text-decoration:underline' })
        : el('span', { text: c })));
    const bias = biasOf(result.primaryBias) ?? biasOf(s.primaryBias);
    const box = el('input', { type: 'checkbox' });
    const countdown = el('p', { 'aria-live': 'polite' });
    zone.append(el('section', { role: 'alert', style: BOX },
      el('strong', { text: 'Cognitive Mirror: pause and compare' }),
      chars,
      el('div', { text: expected ? `Expected: ${expected}` : '' }),
      el('p', { text: bias ? `${bias}. ${EXPLAIN[bias]}` : 'Check where this page really sends your data.' }),
      el('label', {}, box, ' I see the domain mismatch / unverified form target'),
      countdown));
    box.addEventListener('change', () => { trial.verified = box.checked; updateControls(); });
    Object.assign(trial, { friction: true, box, countdown, unlockAt: now() + 3000 });
  }

  async function renderTrial() {
    const index = state.trials.length;
    if (index >= state.order.length) return finish();
    screen('simulator');
    show($('sim-feedback-drawer'), false);
    clearInterval(tick);
    trial = null;
    updateControls();

    const s = byId.get(state.order[index]);
    setText('sim-progress-text', `Scenario ${index + 1} of ${state.order.length}`);
    const bar = $('sim-progress-bar');
    if (bar) {
      if (bar.tagName === 'PROGRESS') { bar.max = state.order.length; bar.value = index; }
      else bar.style.width = `${(index / state.order.length) * 100}%`;
    }
    const zone = $('sim-intervention-zone');
    zone?.replaceChildren();
    renderPage(s);
    const { result, ms } = await detect(s); // run in every arm so logs are comparable

    const resumed = state.openTrial === index; // page was reloaded mid-trial
    state.openTrial = index;
    save();
    trial = { s, index, result, detectorMs: ms, friction: false, unlockAt: 0, done: false,
      resumed, warningShown: false, warningIgnored: false, verified: false };
    const flagged = result.requiresCognitiveFriction === true;
    if (zone) {
      if (state.arm === ARMS[0] && flagged) { trial.warningShown = true; renderWarning(zone); }
      else if (state.arm === ARMS[1]) renderTips(zone);
      else if (state.arm === ARMS[2] && flagged) { trial.warningShown = true; renderMirror(zone, s, result); }
    }
    trial.start = now();
    const timer = () => {
      setText('sim-timer-pill', `${((now() - trial.start) / 1000).toFixed(1)} s`);
      updateControls();
    };
    timer();
    tick = setInterval(timer, 100);
  }

  function decide(action) {
    if (!trial || trial.done) return;
    if (action === 'TRUST' && trial.friction && (now() < trial.unlockAt || !trial.box.checked)) return;
    const ms = now() - trial.start;
    trial.done = true;
    clearInterval(tick);
    updateControls();
    const { s, result } = trial;
    const truth = truthOf(s);
    const isCorrect = (action === 'BLOCK') === (truth === 'PHISHING');
    state.trials.push({
      participantId: state.participantId, arm: state.arm, region: state.region, role: state.role,
      trialIndex: trial.index + 1, scenarioId: s.id, targetBrand: s.targetBrand ?? null,
      regionTag: s.regionTag ?? null, groundTruth: truth, primaryBias: biasOf(s.primaryBias),
      detectorVerdict: result.verdict ?? (result.error ? 'ERROR' : null),
      detectorLatencyMs: trial.detectorMs, userAction: action, isCorrect,
      decisionTimeMs: Math.round(ms),
      // extra covariates for analysis
      interventionShown: trial.warningShown, warningIgnored: trial.warningIgnored,
      frictionApplied: trial.friction, resumedAfterReload: trial.resumed
    });
    state.openTrial = null;
    save();

    setText('feedback-latency', `${(ms / 1000).toFixed(2)} s`);
    slot('sim-feedback-drawer', 'cs-debrief')?.append(
      el('strong', { text: `${isCorrect ? 'Correct' : 'Not quite'}. This was ${truth === 'PHISHING' ? 'a phishing trap' : 'legitimate'}.` }),
      el('h3', { text: s.debriefTitle ?? '' }),
      el('p', { text: s.debriefExplanation ?? '' }));
    setText('btn-next-scenario', state.trials.length < state.order.length ? 'Next scenario' : 'See my score');
    const drawer = $('sim-feedback-drawer');
    show(drawer, true);
    drawer?.classList.add('open');
    $('btn-next-scenario')?.focus();
  }

  /* ---------- scoring ---------- */
  const share = list => list.length ? list.filter(t => t.isCorrect).length / list.length : null;
  const pct = x => x === null ? 'n/a' : `${Math.round(x * 100)}%`;

  function summarise() {
    const traps = state.trials.filter(t => t.groundTruth === 'PHISHING');
    const legit = state.trials.filter(t => t.groundTruth === 'LEGITIMATE');
    const sensitivity = share(traps) ?? 0;
    const specificity = share(legit) ?? 0;
    const impulsive = traps.filter(t => !t.isCorrect && t.decisionTimeMs < 1200).length;
    const calibration = traps.length ? 1 - impulsive / traps.length : 0;
    const iq = Math.round(60 + 90 * (0.6 * sensitivity + 0.25 * specificity + 0.15 * calibration));
    const rank = iq >= 135 ? 'Top 5% — Grandmaster Cyber Sentinel'
      : iq >= 115 ? 'Top 15% — Cognitive Defender'
      : iq >= 95 ? 'Average — Digital Navigator'
      : 'High Risk — System-1 Autopilot Target';
    const biasAccuracy = Object.fromEntries(BIASES.map(b => [b, share(state.trials.filter(t => t.primaryBias === b))]));
    const measured = Object.entries(biasAccuracy).filter(([, v]) => v !== null);
    const worst = Math.min(...measured.map(([, v]) => v));
    const blindSpots = worst < 1 ? measured.filter(([, v]) => v === worst).map(([b]) => b) : [];
    return {
      securityIQ: iq, tierRank: rank, detectionRate: sensitivity, legitimateAccuracy: specificity,
      falsePositiveRate: 1 - specificity, balancedAccuracy: (sensitivity + specificity) / 2,
      calibration, impulsiveTrapErrors: impulsive,
      meanDecisionTimeSec: state.trials.reduce((a, t) => a + t.decisionTimeMs, 0) / (state.trials.length || 1) / 1000,
      biasAccuracy, blindSpots
    };
  }

  const retentionCode = iq => `TC30-${'ABC'[ARMS.indexOf(state.arm)]}${iq}-${state.participantId.slice(-4)}`;

  function finish() {
    clearInterval(tick);
    state.completedAt ??= new Date().toISOString();
    save();
    const m = summarise();
    screen('scorecard');
    setText('scorecard-iq', m.securityIQ);
    setText('scorecard-rank', m.tierRank);
    setText('metric-detection-rate', pct(m.detectionRate));
    setText('metric-false-positive', pct(m.legitimateAccuracy)); // spec: grey-area accuracy
    setText('metric-avg-time', `${m.meanDecisionTimeSec.toFixed(1)} s`);
    setText('metric-cohort-name', ['Group A: generic warning', 'Group B: tip sheet', 'Group C: Cognitive Mirror'][ARMS.indexOf(state.arm)]);
    $('scorecard-bias-breakdown')?.replaceChildren(
      el('ul', {}, ...BIASES.map(b => el('li', { text: `${b}: ${pct(m.biasAccuracy[b])}` }))),
      el('p', { text: m.blindSpots.length
        ? `Your biggest blind spot in this run: ${m.blindSpots.join(' and ')}.`
        : 'No blind spot showed up in this run.' }));
    setText('retention-code', retentionCode(m.securityIQ));
  }

  /* ---------- sharing and export ---------- */
  const challenge = () => {
    const m = summarise();
    return `I scored a Security IQ of ${m.securityIQ} (${m.tierRank}) on CyberSafe TrustCheck. Can you beat me? ${window.location.href}`;
  };
  const openShare = url => window.open(url, '_blank', 'noopener,noreferrer');

  async function copyChallenge() {
    const text = challenge();
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; }
    catch {
      const area = el('textarea', { style: 'position:fixed;opacity:0' });
      area.value = text;
      document.body.append(area);
      area.select();
      ok = document.execCommand('copy');
      area.remove();
    }
    const btn = $('btn-copy-challenge');
    btn.dataset.label ??= btn.textContent;
    btn.textContent = ok ? 'Copied!' : 'Copy failed';
    setTimeout(() => { btn.textContent = btn.dataset.label; }, 2000);
  }

  function download(name, content, type) {
    const url = URL.createObjectURL(new Blob([content], { type }));
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function downloadReminder() {
    const code = retentionCode(summarise().securityIQ);
    const day = offset => {
      const d = new Date();
      d.setDate(d.getDate() + offset);
      return `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    };
    const esc = t => t.replace(/[\\;,]/g, '\\$&').replace(/\n/g, '\\n');
    const fold = line => line.match(/.{1,70}/g).join('\r\n ');
    const ics = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//CyberSafe//TrustCheck 2.0//EN',
      'BEGIN:VEVENT', `UID:${code}-${Date.now()}@cybersafe`,
      `DTSTAMP:${new Date().toISOString().replace(/[-:]|\.\d{3}/g, '')}`,
      `DTSTART;VALUE=DATE:${day(30)}`, `DTEND;VALUE=DATE:${day(31)}`,
      'SUMMARY:CyberSafe TrustCheck: 30-day follow-up',
      `DESCRIPTION:${esc(`Your retention code: ${code}\nRetake the test: ${window.location.href}`)}`,
      'BEGIN:VALARM', 'TRIGGER:PT9H', 'ACTION:DISPLAY', 'DESCRIPTION:TrustCheck follow-up', 'END:VALARM',
      'END:VEVENT', 'END:VCALENDAR'].map(fold).join('\r\n') + '\r\n';
    download('trustcheck-30-day.ics', ics, 'text/calendar;charset=utf-8');
  }

  function exportData() {
    const summary = summarise();
    download(`trustcheck-${state.participantId}.json`, JSON.stringify({
      metadata: {
        study: 'CyberSafe TrustCheck v2.0', schemaVersion: 1, participantId: state.participantId,
        arm: state.arm, region: state.region, role: state.role,
        consentedAt: state.consentedAt, completedAt: state.completedAt,
        exportedAt: new Date().toISOString(), scenarioOrder: state.order,
        retentionCode: retentionCode(summary.securityIQ)
      },
      summary, trials: state.trials
    }, null, 2), 'application/json');
  }

  /* ---------- boot ---------- */
  function init() {
    const start = $('btn-start-rct');
    const consent = $('screen-onboarding')?.querySelector('input[type="checkbox"]');
    const bad = SCENARIOS.filter(s => !truthOf(s));
    if (!SCENARIOS.length || byId.size !== SCENARIOS.length || bad.length ||
        !window.CyberSafeDetector?.evaluatePage || !consent || !start) {
      if (start) start.disabled = true;
      console.error('TrustCheck cannot start: check scenarios.js (unique ids, groundTruth), detector.js and the consent checkbox.');
      $('screen-onboarding')?.append(el('p', { role: 'alert', text: 'The study could not load. Please refresh the page.' }));
      return;
    }
    load();
    setText('arm-badge', `Cohort ${'ABC'[ARMS.indexOf(state.arm)]}`); // neutral label keeps participants blind
    if (!storageOk) console.warn('localStorage unavailable: progress will not survive a refresh.');

    start.disabled = !consent.checked;
    consent.addEventListener('change', () => { start.disabled = !consent.checked; });
    start.addEventListener('click', e => {
      e.preventDefault();
      if (!consent.checked) return;
      state.region = $('input-region')?.value ?? '';
      state.role = $('input-role')?.value ?? '';
      state.consentedAt = new Date().toISOString();
      save();
      renderTrial();
    });
    document.addEventListener('submit', e => e.preventDefault(), true);
    const on = (id, fn) => $(id)?.addEventListener('click', e => { e.preventDefault(); fn(); });
    on('btn-action-trust', () => decide('TRUST'));
    on('btn-action-block', () => decide('BLOCK'));
    on('btn-next-scenario', () => { if (trial?.done) renderTrial(); });
    on('btn-share-whatsapp', () => openShare(`https://wa.me/?text=${encodeURIComponent(challenge())}`));
    on('btn-share-x', () => openShare(`https://twitter.com/intent/tweet?text=${encodeURIComponent(challenge())}`));
    on('btn-copy-challenge', copyChallenge);
    on('btn-download-reminder', downloadReminder);
    on('btn-export-rct-data', exportData);

    if (state.completedAt) finish();
    else if (state.consentedAt) renderTrial();
    else screen('onboarding');
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
