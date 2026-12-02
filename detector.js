const exactScams = [
  "discordn.com", "discorcl.com", "discord-nitro.com", "discordgift.site",
  "steamcommunlty.com", "steampowered-gift.com", "instagram-help-center.com",
  "free-uc-bgmi.com", "valorant-free-points.com"
];

const officialDomains = [
  "discord.com", "discordapp.com", "discord.gg",
  "instagram.com", "steampowered.com", "steamcommunity.com",
  "google.com", "youtube.com"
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

const isExactScam = exactScams.some(domain => currentHost.includes(domain));
const isLookalike = !isOfficial && typoPatterns.some(regex => regex.test(currentHost));

if (isExactScam || isLookalike) {
  const banner = document.createElement("div");
  banner.style.cssText = `
    position: fixed; top: 0; left: 0; width: 100%; background: #D90429;
    color: #FFFFFF; z-index: 9999999; padding: 20px; text-align: center;
    font-family: Arial, sans-serif; font-size: 17px; font-weight: bold;
    box-shadow: 0 4px 12px rgba(0,0,0,0.6);
  `;
  banner.innerHTML = `
    🚨 CYBERSAFE SHIELD v1.1 ALERT: "${currentHost}" is flagged as a lookalike phishing domain! 
    Do NOT enter passwords or scan QR codes here. Close this tab immediately!
  `;
  document.body.prepend(banner);
}
