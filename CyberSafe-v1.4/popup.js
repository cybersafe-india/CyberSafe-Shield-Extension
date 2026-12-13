(() => {
  'use strict';

  // [text, highlighted?] segments make the mutated characters visible in the domain.
  const STATES = {
    safe: {
      dom: [['discord.com', 0]],
      verdict: 'ALLOW',
      risk: 3,
      rules: [
        ['Edit Distance', '0', 'ok'],
        ['Punycode', 'Clean', 'ok'],
        ['DOM Lock', 'Standby', 'idle'],
      ],
    },
    typo: {
      dom: [['disc', 0], ['ro', 1], ['d.com', 0]],
      verdict: 'WARN · FORM LOCKED',
      risk: 98,
      rules: [
        ['Levenshtein Dist', '2', 'warn'],
        ['Punycode IDN', 'Clean', 'ok'],
        ['DOM Password Lock', 'ENGAGED (6px Blur)', 'bad'],
      ],
    },
    homo: {
      dom: [['xn--', 1], ['stearn.com', 0]],
      verdict: 'BLOCK · IDN SPOOF',
      risk: 99,
      rules: [
        ['Punycode IDN', 'DETECTED', 'bad'],
        ['3s Behavioral Cooldown', 'ACTIVE', 'bad'],
        ['DOM Password Lock', 'ENGAGED', 'warn'],
      ],
    },
  };
  const ORDER = ['safe', 'typo', 'homo'];

  const $ = (id) => document.getElementById(id);
  const seg = $('seg');
  const tabs = [...seg.querySelectorAll('button')];
  let shown = 0;
  let raf = 0;

  // Count the risk number toward its target while the bar springs via CSS.
  function tween(to) {
    cancelAnimationFrame(raf);
    const from = shown, t0 = performance.now(), dur = 900;
    const step = (t) => {
      const p = Math.min(1, (t - t0) / dur);
      shown = from + (to - from) * (1 - Math.pow(1 - p, 3));
      $('pct').textContent = Math.round(shown);
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
  }

  function render(key) {
    const s = STATES[key];
    const idx = ORDER.indexOf(key);
    document.body.dataset.s = key;
    seg.style.setProperty('--i', idx);

    tabs.forEach((b, i) => {
      const on = i === idx;
      b.setAttribute('aria-selected', on);
      b.tabIndex = on ? 0 : -1;
    });

    $('dom').replaceChildren(...s.dom.map(([text, hit]) => {
      const el = document.createElement(hit ? 'mark' : 'span');
      el.textContent = text;
      return el;
    }));
    $('vd').textContent = s.verdict;

    $('fill').style.setProperty('--p', s.risk / 100);
    tween(s.risk);

    $('rules').replaceChildren(...s.rules.map(([k, v, tone], n) => {
      const li = document.createElement('li');
      li.className = 't-' + tone;
      li.style.setProperty('--n', n);
      const dot = document.createElement('span'); dot.className = 'd';
      const key_ = document.createElement('span'); key_.className = 'k'; key_.textContent = k;
      const val = document.createElement('span'); val.className = 'v'; val.textContent = v;
      li.append(dot, key_, val);
      return li;
    }));
  }

  tabs.forEach((b) => b.addEventListener('click', () => render(b.dataset.s)));

  seg.addEventListener('keydown', (e) => {
    const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const next = (ORDER.indexOf(document.body.dataset.s) + d + ORDER.length) % ORDER.length;
    render(ORDER[next]);
    tabs[next].focus();
  });

  // Live latency readout.
  setInterval(() => {
    $('lat').textContent = 'SHIELD ARMED • ' + (0.25 + Math.random() * 0.06).toFixed(2) + 'ms';
  }, 1600);

  render('safe');
})();
