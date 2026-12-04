const officialDomains = [
  "discord.com", "discordapp.com", "discord.gg",
  "instagram.com", "steampowered.com", "steamcommunity.com",
  "google.com", "youtube.com", "github.com"
];

const typoPatterns = [
  /d[i1l]sc[o0]rd/i,
  /[i1l]nstagr[a@]m/i,
  /st[e3][a@]mp[o0]w[e3]r/i,
  /st[e3][a@]mc[o0]mmun/i
];

const currentHost = window.location.hostname.toLowerCase();

const isOfficial = officialDomains.some(
  domain => currentHost === domain || currentHost.endsWith("." + domain)
);

// 1. Check Punycode (xn--) homoglyph spoofs & regex typosquatting
const isPunycode = currentHost.startsWith("xn--") || currentHost.includes(".xn--");
const isLookalike = !isOfficial && (isPunycode || typoPatterns.some(regex => regex.test(currentHost)));

// 2. Zero-Day DOM Inspection: unverified site with password input + brand keywords
const hasPasswordField = document.querySelectorAll('input[type="password"]').length > 0;
const pageText = document.body ? document.body.innerText.toLowerCase() : "";
const mentionsBrand = ["discord nitro", "steam guard", "instagram support", "free uc"].some(k => pageText.includes(k));
const isZeroDayPhish = !isOfficial && hasPasswordField && mentionsBrand;

if (isLookalike || isZeroDayPhish) {
  // Blur all password inputs to prevent panic credential entry
  document.querySelectorAll('input[type="password"]').forEach(input => {
    input.style.filter = "blur(6px)";
    input.disabled = true;
  });

  // Full-width Behavioral Friction Banner
  const overlay = document.createElement("div");
  overlay.style.cssText = `
    position: fixed; top: 0; left: 0; width: 100%; background: #D90429;
    color: #FFFFFF; z-index: 9999999; padding: 22px; text-align: center;
    font-family: Arial, sans-serif; box-shadow: 0 6px 20px rgba(0,0,0,0.7);
  `;
  overlay.innerHTML = `
    <div style="font-size: 18px; font-weight: bold; margin-bottom: 6px;">
      🚨 CYBERSAFE SHIELD v1.2: HIGH-RISK PHISHING DETECTED (${currentHost})
    </div>
    <div style="font-size: 14px; margin-bottom: 12px;">
      Password fields have been locked to prevent accidental credential theft. Real platforms never ask for logins on lookalike domains.
    </div>
    <button id="cybersafe-unlock-btn" disabled style="padding: 8px 16px; background: #2B2D42; color: #8D99AE; border: none; border-radius: 5px; font-weight: bold; cursor: not-allowed;">
      Please pause & verify URL (3s)...
    </button>
  `;
  document.body.prepend(overlay);

  // 3-second cooldown timer to break panic clicks
  let seconds = 3;
  const btn = document.getElementById("cybersafe-unlock-btn");
  const timer = setInterval(() => {
    seconds--;
    if (seconds > 0) {
      btn.textContent = `Please pause & verify URL (${seconds}s)...`;
    } else {
      clearInterval(timer);
      btn.disabled = false;
      btn.style.background = "#FFFFFF";
      btn.style.color = "#D90429";
      btn.style.cursor = "pointer";
      btn.textContent = "I verified the URL — Unlock fields anyway";
      btn.onclick = () => {
        document.querySelectorAll('input[type="password"]').forEach(input => {
          input.style.filter = "none";
          input.disabled = false;
        });
        overlay.remove();
      };
    }
  }, 1000);
}
