/**
 * CyberSafe TrustCheck v2.0: popup controller (Manifest V3).
 * Zero dependencies, no network APIs, no innerHTML.
 */
(() => {
  'use strict';

  const STATS_KEY = 'trustcheck_stats';
  const BIASES = [
    { key: 'Urgency/Fear', id: 'urgency', advice: 'Pause 3s whenever a page threatens account lockout.' },
    { key: 'Authority', id: 'authority', advice: 'Verify official requests through a channel you already know.' },
    { key: 'Greed/Reward', id: 'greed', advice: 'Treat unexpected prizes, refunds or offers as unverified.' },
    { key: 'Trust/Familiarity', id: 'trust', advice: 'Check the exact domain, even when the brand looks familiar.' }
  ];
  const PROTECTED_URL = /^(?:(?:chrome|chrome-extension|edge|brave|about|devtools|view-source):|https:\/\/chromewebstore\.google\.com(?:[/?#]|$)|https:\/\/chrome\.google\.com\/webstore(?:[/?#]|$))/i;
  const VERDICTS = {
    SAFE_VERIFIED: ['SAFE VERIFIED', 'safe'],
    LOW_RISK: ['LOW RISK', 'safe'],
    CAUTION: ['CAUTION', 'caution'],
    HIGH_RISK: ['HIGH RISK INTERVENE', 'danger'],
    HIGH_RISK_INTERVENE: ['HIGH RISK INTERVENE', 'danger']
  };
  const STATE_CLASSES = ['safe', 'caution', 'danger', 'system'];
  const RESPONSE_TIMEOUT_MS = 2000;

  const $ = (id) => document.getElementById(id);
  const setText = (id, value) => {
    const el = $(id);
    if (el) el.textContent = String(value);
  };
  const count = (value) => {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  };
  const emptyStats = () => ({
    totalScans: 0,
    threatsBlocked: 0,
    bypassesCompleted: 0,
    biasCounts: {},
    recentSignatures: [],
    lastScanResult: null
  });

  /* ---------- Live tab verdict ---------- */

  function setVisualState(state) {
    for (const id of ['verdict-badge', 'active-verdict-card']) {
      const el = $(id);
      el?.classList.remove(...STATE_CLASSES);
      el?.classList.add(state);
    }
  }

  function renderEvidence(items) {
    const list = $('active-evidence-list');
    if (!list) return;
    list.replaceChildren(...items.map((text) => {
      const li = document.createElement('li');
      li.textContent = text;
      return li;
    }));
  }

  function renderCard({ badge, state, hostname, latency = '— ms', risk = 'N/A', bias = 'None', evidence }) {
    setText('verdict-badge', badge);
    setVisualState(state);
    setText('active-hostname', hostname);
    setText('active-latency', latency);
    setText('tech-risk-score', risk);
    setText('active-bias', bias);
    renderEvidence(evidence);
  }

  function renderAnalysis(analysis) {
    const verdict = String(analysis.verdict ?? '').toUpperCase().replace(/[\s-]+/g, '_');
    const [badge, state] = VERDICTS[verdict] ?? ['UNKNOWN', 'caution'];
    const latency = Number(analysis.latencyMs ?? NaN);
    const risk = Number(analysis.technicalRisk ?? NaN);
    const findings = Array.isArray(analysis.findings)
      ? analysis.findings
      : Array.isArray(analysis.evidence) ? analysis.evidence : [];

    let evidence = findings
      .map((f) => (typeof f === 'string' ? f : f?.detail || f?.type))
      .filter(Boolean)
      .map(String);

    if (verdict === 'SAFE_VERIFIED') {
      evidence = ['✅ Verified: no phishing indicators detected on this page.'];
    } else if (!evidence.length) {
      evidence = ['No detailed findings were reported for this page.'];
    }

    renderCard({
      badge,
      state,
      hostname: analysis.hostname || 'Local File',
      latency: Number.isFinite(latency) ? `${latency.toFixed(3)} ms` : '— ms',
      risk: Number.isFinite(risk) ? `${risk}/100` : 'N/A',
      bias: analysis.primaryBias || 'None',
      evidence
    });
  }

  function hostnameOf(url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'file:') return 'Local File';
      return parsed.hostname || 'Unknown Page';
    } catch {
      return 'Unknown Page';
    }
  }

  function renderUnreachable(url) {
    renderCard({
      badge: 'RELOAD TAB',
      state: 'system',
      hostname: hostnameOf(url),
      evidence: [
        'Reload this tab once to enable full DOM inspection.',
        'For local files, also enable “Allow access to file URLs” in the extension’s settings.'
      ]
    });
  }

  function requestAnalysis(tabId) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), RESPONSE_TIMEOUT_MS);
      const done = (value) => {
        clearTimeout(timer);
        resolve(value);
      };
      try {
        chrome.tabs.sendMessage(
          tabId,
          { type: 'GET_CURRENT_PAGE_ANALYSIS' },
          { frameId: 0 },
          (response) => done(chrome.runtime.lastError ? null : response ?? null)
        );
      } catch {
        done(null);
      }
    });
  }

  async function inspectActiveTab() {
    let url = '';
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      url = tab?.url ?? tab?.pendingUrl ?? '';

      if (PROTECTED_URL.test(url)) {
        renderCard({
          badge: 'SYSTEM PAGE',
          state: 'system',
          hostname: 'Browser Protected Surface',
          evidence: ['Browser-internal pages and the Web Store cannot be scanned by extensions.']
        });
        return;
      }

      const response = Number.isInteger(tab?.id) ? await requestAnalysis(tab.id) : null;
      if (response?.analysis) renderAnalysis(response.analysis);
      else renderUnreachable(url);
    } catch {
      renderUnreachable(url);
    }
  }

  /* ---------- Cognitive Mirror and KPIs ---------- */

  async function readStats() {
    const stored = await chrome.storage.local.get(STATS_KEY);
    return { ...emptyStats(), ...(stored?.[STATS_KEY] ?? {}) };
  }

  const biasDistribution = (stats) =>
    Object.fromEntries(BIASES.map(({ key }) => [key, count(stats.biasCounts?.[key])]));

  function renderStats(stats) {
    setText('stat-scans', count(stats.totalScans));
    setText('stat-blocked', count(stats.threatsBlocked));
    setText('stat-bypassed', count(stats.bypassesCompleted));

    const counts = biasDistribution(stats);
    const max = Math.max(...Object.values(counts));

    for (const { key, id } of BIASES) {
      const percent = max ? Math.round((counts[key] / max) * 100) : 0;
      const bar = $(`bias-bar-${id}`);
      if (bar) {
        bar.style.width = `${percent}%`;
        // The ARIA value may live on the bar or on its progressbar wrapper.
        const meter = bar.hasAttribute('aria-valuenow') ? bar : bar.closest('[aria-valuenow]');
        meter?.setAttribute('aria-valuenow', String(percent));
      }
      setText(`bias-count-${id}`, counts[key]);
    }

    if (!max) {
      setText('weakest-bias-callout', 'Weakest Cognitive Trigger: Not enough data yet');
      return;
    }
    const top = BIASES.filter(({ key }) => counts[key] === max);
    const names = top.map(({ key }) => key).join(' & ');
    const tied = top.length > 1 ? `tied, ${max}x each` : `${max}x`;
    setText('weakest-bias-callout',
      `Weakest Cognitive Trigger: ${names} (${tied}) — ${top.map((b) => b.advice).join(' ')}`);
  }

  async function refreshStats() {
    try {
      renderStats(await readStats());
    } catch {
      setText('weakest-bias-callout', 'Local statistics are unavailable. Reopen the popup.');
    }
  }

  /* ---------- Zero-knowledge export ---------- */

  // Defence in depth: content.js should already strip PII, but the export
  // boundary only lets through numbers, booleans, short tokens and ISO times.
  const BLOCKED_KEY = /url|uri|host|domain|origin|path|query|href|link|title|text|content|html|detail|email|phone|name|user|ip$|address/i;
  const SAFE_TOKEN = /^[A-Za-z0-9_+\-/:]{1,64}$/;
  const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

  function scrub(value, depth = 0) {
    if (typeof value === 'boolean') return value;
    if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
    if (typeof value === 'string') {
      const safe = ISO_TIME.test(value) || (SAFE_TOKEN.test(value) && !/:\/\/|^www/i.test(value));
      return safe ? value : undefined;
    }
    if (!value || typeof value !== 'object' || depth > 3) return undefined;
    if (Array.isArray(value)) {
      return value.slice(0, 100).map((v) => scrub(v, depth + 1)).filter((v) => v !== undefined);
    }
    return Object.fromEntries(
      Object.entries(value)
        .filter(([k]) => SAFE_TOKEN.test(k) && !BLOCKED_KEY.test(k))
        .map(([k, v]) => [k, scrub(v, depth + 1)])
        .filter(([, v]) => v !== undefined)
    );
  }

  function buildReport(stats) {
    const threatsBlocked = count(stats.threatsBlocked);
    const bypassesCompleted = count(stats.bypassesCompleted);
    const interventions = threatsBlocked + bypassesCompleted;

    return {
      schemaVersion: 'cybersafe-trustcheck-zk-telemetry-2.0',
      exportedAt: new Date().toISOString(),
      privacyGuarantee: 'ZERO_KNOWLEDGE_LOCAL_ONLY_0_BYTES_EXFILTRATED',
      complianceFrameworks: ['GDPR', 'EU_AI_ACT', 'HIPAA_SOC2', 'UK_DPA', 'INDIA_DPDP_2023'],
      aggregateMetrics: {
        totalScans: count(stats.totalScans),
        threatsBlocked,
        bypassesCompleted,
        // Fraction (0 to 1) of resolved interventions not bypassed; null if none.
        interventionEfficacyRate: interventions
          ? Number((threatsBlocked / interventions).toFixed(4))
          : null
      },
      cognitiveBiasDistribution: biasDistribution(stats),
      anonymizedStructuralSignatures:
        scrub(Array.isArray(stats.recentSignatures) ? stats.recentSignatures : []) ?? []
    };
  }

  function flashButton(button, message) {
    if (!button) return;
    button.dataset.label ??= button.textContent;
    button.textContent = message;
    clearTimeout(Number(button.dataset.timer));
    button.dataset.timer = String(setTimeout(() => {
      button.textContent = button.dataset.label;
    }, 1500));
  }

  async function exportTelemetry() {
    const button = $('btn-export-telemetry');
    try {
      const report = buildReport(await readStats());
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = `trustcheck-zk-audit-${Date.now()}.json`;
      document.body.append(link);
      link.click();
      link.remove();
      // Revoke on the next task so the download can start first.
      setTimeout(() => URL.revokeObjectURL(objectUrl), 0);
    } catch {
      flashButton(button, 'Export Failed');
    }
  }

  async function resetStats() {
    const button = $('btn-reset-stats');
    try {
      const fresh = emptyStats();
      await chrome.storage.local.set({ [STATS_KEY]: fresh });
      renderStats(fresh);
      flashButton(button, 'Counters Reset');
    } catch {
      flashButton(button, 'Reset Failed');
    }
  }

  /* ---------- Boot ---------- */

  function init() {
    $('btn-export-telemetry')?.addEventListener('click', exportTelemetry);
    $('btn-reset-stats')?.addEventListener('click', resetStats);

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes[STATS_KEY]) {
        renderStats({ ...emptyStats(), ...(changes[STATS_KEY].newValue ?? {}) });
      }
    });

    renderCard({
      badge: 'SCANNING',
      state: 'system',
      hostname: 'Reading active tab…',
      evidence: ['Waiting for on-device analysis.']
    });
    refreshStats();
    inspectActiveTab();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
