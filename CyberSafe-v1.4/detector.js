/* CyberSafe Shield v1.4 — detector.js (content script)
 * 100% client-side: no network calls, no external resources.
 *
 * Kept from v1.2: official-domain allowlist, typo regexes, Punycode check,
 *                 6px password blur + disable, 3-second behavioral cooldown.
 * New in v1.4:    Levenshtein edit-distance scoring, zero-day DOM brand mismatch
 *                 (title / h1 / h2), SPA MutationObserver, glass shield banner
 *                 with per-rule telemetry and local execution time.
 */
(() => {
  "use strict";

  /* ───────────────────────── Config ───────────────────────── */

  const officialDomains = [
    // v1.2 list (unchanged)
    "discord.com", "discordapp.com", "discord.gg",
    "instagram.com", "steampowered.com", "steamcommunity.com",
    "google.com", "youtube.com", "github.com",
    // v1.4: Roblox + Microsoft families
    "roblox.com", "microsoft.com", "microsoftonline.com",
    "live.com", "office.com", "outlook.com", "xbox.com", "windows.com"
  ];

  const typoPatterns = [
    /d[i1l]sc[o0]rd/i,
    /[i1l]nstagr[a@]m/i,
    /st[e3][a@]mp[o0]w[e3]r/i,
    /st[e3][a@]mc[o0]mmun/i
  ];

  // `max` = largest Levenshtein distance that still counts as a lookalike.
  // Short names get a tighter cap: at d<=2, "steam" would also match team/steal/stream.
  // Adjacent-letter swaps (discrod, setam) are always caught, whatever the cap.
  const BRANDS = [
    { name: "discord",   max: 2 },
    { name: "instagram", max: 2 },
    { name: "steam",     max: 1 },
    { name: "roblox",    max: 1 },
    { name: "microsoft", max: 2 }
  ];

  // Real words that sit close to a brand name. Extend as you meet false positives.
  const BENIGN_WORDS = new Set(["stream", "steak", "steal", "steel", "stead", "discard", "discards"]);

  const LEGACY_KEYWORDS = ["discord nitro", "steam guard", "instagram support", "free uc"];
  const BRAND_WORD = new RegExp("\\b(" + BRANDS.map(b => b.name).join("|") + ")\\b", "i");

  const currentHost = window.location.hostname.toLowerCase();
  const isOfficial = officialDomains.some(
    domain => currentHost === domain || currentHost.endsWith("." + domain)
  );
  const isPunycode = currentHost.startsWith("xn--") || currentHost.includes(".xn--");

  /* ───────────────── Edit-distance engine ───────────────── */

  // Levenshtein with an early exit: returns cap+1 as soon as the distance must exceed cap.
  function levenshtein(a, b, cap) {
    if (a === b) return 0;
    if (Math.abs(a.length - b.length) > cap) return cap + 1;
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      let rowMin = i;
      for (let j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        if (cur[j] < rowMin) rowMin = cur[j];
      }
      if (rowMin > cap) return cap + 1;
      prev = cur;
    }
    return prev[b.length];
  }

  // True when a and b differ by exactly one adjacent transposition (discrod ↔ discord).
  function isAdjacentSwap(a, b) {
    if (a.length !== b.length) return false;
    let i = 0;
    while (i < a.length && a[i] === b[i]) i++;
    return i < a.length - 1 && a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  }

  // Look-alike glyph folding: stearn → steam, paypa1 → paypal, vv → w.
  function fold(label) {
    return label.replace(/rn/g, "m").replace(/vv/g, "w")
      .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
      .replace(/4/g, "a").replace(/5/g, "s");
  }

  // Every non-TLD label, its hyphen parts, its hyphen-joined form, and glyph-folded copies.
  function hostCandidates() {
    const out = new Map(); // candidate text -> label it came from
    const add = (text, src) => { if (!out.has(text)) out.set(text, src); };
    for (const label of currentHost.split(".").slice(0, -1)) {
      add(label, label);
      if (label.includes("-")) {
        add(label.replace(/-/g, ""), label);
        label.split("-").forEach(part => add(part, label));
      }
    }
    for (const [text, src] of [...out]) add(fold(text), src);
    return [...out].filter(([text]) => text.length >= 5 && !BENIGN_WORDS.has(text));
  }

  function editDistanceRule() {
    let best = null;
    for (const [text, src] of hostCandidates()) {
      for (const brand of BRANDS) {
        const d = levenshtein(text, brand.name, 2);
        if (d <= brand.max || (d > 0 && isAdjacentSwap(text, brand.name))) {
          if (!best || d < best.d) best = { d, text, src, brand: brand.name };
        }
      }
    }
    if (!best) return null;
    const folded = best.text !== best.src ? " · glyph-folded" : "";
    return { id: "LEVENSHTEIN", detail: `"${best.src}" ≈ "${best.brand}" · d=${best.d}${folded}` };
  }

  /* ──────────────── Zero-day DOM brand mismatch ──────────────── */

  let lastBodyScan = 0;

  function domMismatchRule() {
    if (!document.querySelector('input[type="password"]')) return null;

    const heads = Array.from(document.querySelectorAll("h1, h2")).slice(0, 24);
    const sources = [["title", document.title]]
      .concat(heads.map(h => [h.tagName.toLowerCase(), h.textContent]));
    for (const [where, text] of sources) {
      const m = BRAND_WORD.exec(text || "");
      if (m) {
        return { id: "DOM_BRAND_MISMATCH", detail: `<${where}> names "${m[1].toLowerCase()}" + password field` };
      }
    }

    // v1.2 keyword scan, throttled because innerText forces layout.
    const now = Date.now();
    if (document.body && now - lastBodyScan > 1000) {
      lastBodyScan = now;
      const pageText = document.body.innerText.toLowerCase();
      const hit = LEGACY_KEYWORDS.find(k => pageText.includes(k));
      if (hit) return { id: "DOM_BRAND_MISMATCH", detail: `keyword "${hit}" + password field` };
    }
    return null;
  }

  /* ───────────────── Password lock + cooldown ───────────────── */

  function lockField(input) {
    if (input.disabled && input.style.filter === "blur(6px)") return; // idempotent: no mutation loops
    input.style.filter = "blur(6px)";
    input.disabled = true;
  }
  const lockAll = () => document.querySelectorAll('input[type="password"]').forEach(lockField);

  /* ───────────────────── Glass shield banner ───────────────────── */

  const BANNER_CSS = `
*{box-sizing:border-box;margin:0}
.bar{position:relative;overflow:hidden;display:grid;grid-template-columns:auto 1fr auto;gap:16px;align-items:center;
  width:min(900px,calc(100vw - 24px));margin:12px auto 0;padding:16px 18px;border-radius:16px;pointer-events:auto;
  color:#E8F0F8;font:13px/1.5 -apple-system,"SF Pro Text","Segoe UI",system-ui,sans-serif;
  background:rgba(3,5,10,.86);-webkit-backdrop-filter:blur(20px) saturate(150%);backdrop-filter:blur(20px) saturate(150%);
  border:1px solid rgba(255,255,255,.08);border-top-color:rgba(255,255,255,.2);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 0 0 1px rgba(255,45,85,.16),0 24px 60px -14px rgba(255,45,85,.5),0 12px 32px rgba(0,0,0,.6);
  animation:in .55s cubic-bezier(.34,1.56,.64,1) both}
.bar::before{content:"";position:absolute;inset:0;pointer-events:none;
  background:radial-gradient(90% 150% at 50% -45%,rgba(255,45,85,.24),transparent 65%)}
.bar::after{content:"";position:absolute;inset:0;pointer-events:none;opacity:.7;will-change:transform;
  background:linear-gradient(180deg,transparent 88%,rgba(255,45,85,.22) 99%,#FF2D55 100%);
  animation:scan 3.2s cubic-bezier(.45,0,.55,1) infinite}
.bar>*{position:relative;z-index:1}
.ico{width:40px;height:40px;filter:drop-shadow(0 0 10px rgba(255,45,85,.7))}
.title{font-size:15px;font-weight:700;letter-spacing:.005em}
.host{margin-left:8px;padding:2px 8px;border-radius:6px;color:#FF4D6D;background:rgba(255,45,85,.1);
  border:1px solid rgba(255,45,85,.35);font:600 12px ui-monospace,"SF Mono","JetBrains Mono",Menlo,Consolas,monospace}
.msg{margin-top:3px;color:#A9B6C7}
.tele{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.chip{display:inline-flex;flex-wrap:wrap;align-items:center;gap:8px;padding:4px 9px;border-radius:8px;color:#C9D4E2;
  background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);
  font:600 10.5px/1.3 ui-monospace,"SF Mono","JetBrains Mono",Menlo,Consolas,monospace}
.chip b{color:#FF4D6D;letter-spacing:.06em}
.chip .ms{font-style:normal;color:#19F2A5}
.chip.dim{color:#8392A6}
.unlock{position:relative;overflow:hidden;padding:10px 16px;border-radius:10px;cursor:not-allowed;
  font:700 12.5px -apple-system,"SF Pro Text","Segoe UI",system-ui,sans-serif;color:#8392A6;
  background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.1);
  transition:transform .35s cubic-bezier(.34,1.56,.64,1),background .25s,color .25s}
.unlock::before{content:"";position:absolute;inset:0;transform-origin:left;background:rgba(255,45,85,.3);
  animation:fill 3s linear forwards}
.unlock span{position:relative;z-index:1}
.unlock.ready{color:#03050A;background:rgba(255,255,255,.94);cursor:pointer}
.unlock.ready::before{display:none}
.unlock.ready:hover{transform:translateY(-1px) scale(1.03)}
.unlock.ready:active{transform:scale(.97)}
.unlock:focus-visible{outline:2px solid #FF4D6D;outline-offset:2px}
@keyframes in{from{opacity:0;transform:translateY(-24px) scale(.98)}to{opacity:1;transform:none}}
@keyframes scan{from{transform:translateY(-100%)}to{transform:translateY(100%)}}
@keyframes fill{from{transform:scaleX(0)}to{transform:scaleX(1)}}
@media (max-width:640px){.bar{grid-template-columns:auto 1fr}.act{grid-column:1/-1}.unlock{width:100%}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important}}
`;

  const h = (tag, cls, text) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text) el.textContent = text;
    return el;
  };

  // Constructable stylesheets are not blocked by a page's style-src CSP; <style> is the fallback.
  function applyCss(root, css) {
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      root.adoptedStyleSheets = [sheet];
    } catch (_) {
      const st = document.createElement("style");
      st.textContent = css;
      root.appendChild(st);
    }
  }

  function shieldIcon() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "ico");
    svg.setAttribute("aria-hidden", "true");
    const path = (d, fill) => {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      p.setAttribute("fill", fill);
      p.setAttribute("stroke", "#FF4D6D");
      p.setAttribute("stroke-width", "1.7");
      p.setAttribute("stroke-linecap", "round");
      p.setAttribute("stroke-linejoin", "round");
      svg.appendChild(p);
    };
    path("M12 2.5 4.5 5.5v6c0 4.7 3.1 8.5 7.5 10 4.4-1.5 7.5-5.3 7.5-10v-6L12 2.5z", "rgba(255,45,85,.14)");
    path("M12 8v4.4", "none");
    path("M12 15.4h.01", "none");
    return svg;
  }

  function buildBanner() {
    // Closed shadow root: page CSS can't restyle the banner and page scripts can't reach inside it.
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none;";
    const root = host.attachShadow({ mode: "closed" });
    applyCss(root, BANNER_CSS);

    const bar = h("div", "bar");
    bar.setAttribute("role", "alert");

    const title = h("div", "title", "High-risk phishing detected");
    title.appendChild(h("code", "host", currentHost));
    const msg = h("div", "msg",
      "Password fields have been locked to prevent accidental credential theft. " +
      "Real platforms never ask for logins on lookalike domains.");
    const tele = h("div", "tele");
    const local = h("span", "chip dim", "SHIELD v1.4 · LOCAL · 0 B SENT");
    tele.appendChild(local);
    const body = h("div", "body");
    body.append(title, msg, tele);

    const label = h("span", "", "Please pause & verify URL (3s)...");
    const btn = h("button", "unlock");
    btn.disabled = true;
    btn.appendChild(label);
    const act = h("div", "act");
    act.appendChild(btn);

    bar.append(shieldIcon(), body, act);
    root.appendChild(bar);
    document.documentElement.appendChild(host);

    // 3-second behavioral cooldown (same cadence as v1.2).
    let seconds = 3;
    const timer = setInterval(() => {
      seconds--;
      if (seconds > 0) {
        label.textContent = `Please pause & verify URL (${seconds}s)...`;
      } else {
        clearInterval(timer);
        btn.disabled = false;
        btn.classList.add("ready");
        label.textContent = "I verified the URL — Unlock fields anyway";
        btn.addEventListener("click", unlock);
      }
    }, 1000);

    return {
      host,
      addFinding(f) {
        const chip = h("span", "chip");
        chip.append(h("b", "", f.id), h("span", "", f.detail), h("i", "ms", f.ms.toFixed(2) + "ms"));
        tele.insertBefore(chip, local);
      }
    };
  }

  /* ───────────────────── Orchestration ───────────────────── */

  const findings = [];
  let banner = null;
  let observer = null;
  let overridden = false;
  let tick = 0;

  // Runs a rule, stamping the exact local execution time on its finding.
  function timed(fn) {
    const t0 = performance.now();
    const f = fn();
    return f ? Object.assign({}, f, { ms: performance.now() - t0 }) : null;
  }

  function raise(list) {
    const fresh = list.filter(f => f && !findings.some(x => x.id === f.id));
    if (!fresh.length) return;
    findings.push(...fresh);
    lockAll();
    if (!banner) banner = buildBanner();
    fresh.forEach(banner.addFinding);
  }

  function unlock() {
    overridden = true;
    clearTimeout(tick);
    if (observer) observer.disconnect();
    document.querySelectorAll('input[type="password"]').forEach(input => {
      input.style.filter = "none";
      input.disabled = false;
    });
    if (banner) banner.host.remove();
  }

  function onMutate() {
    if (overridden) return;
    if (banner) {
      if (!banner.host.isConnected) document.documentElement.appendChild(banner.host); // page removed it
      lockAll(); // late-injected or re-enabled password fields
    }
    if (!findings.some(f => f.id === "DOM_BRAND_MISMATCH")) raise([timed(domMismatchRule)]);
  }

  function scheduleScan() {
    if (tick) return;
    tick = setTimeout(() => { tick = 0; onMutate(); }, 80);
  }

  if (!isOfficial) {
    raise([
      timed(() => isPunycode ? { id: "PUNYCODE_IDN", detail: "IDN label (xn--) in hostname" } : null),
      timed(() => {
        const rx = typoPatterns.find(r => r.test(currentHost));
        return rx ? { id: "REGEX_TYPO", detail: String(rx) } : null;
      }),
      timed(editDistanceRule),
      timed(domMismatchRule)
    ]);

    // SPA support: catches injected password fields and title / heading changes.
    observer = new MutationObserver(scheduleScan);
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["type", "disabled"]
    });
  }
})();
