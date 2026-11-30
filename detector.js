const scamDomains = [
  "discordn.com",
  "discorcl.com",
  "discord-nitro.com",
  "discordgift.site",
  "steamcommunlty.com",
  "steampowered-gift.com",
  "instagram-help-center.com",
  "free-uc-bgmi.com",
  "valorant-free-points.com"
];

const currentHost = window.location.hostname.toLowerCase();

const isScam = scamDomains.some(domain => currentHost.includes(domain));

if (isScam) {
  const banner = document.createElement("div");
  banner.style.position = "fixed";
  banner.style.top = "0";
  banner.style.left = "0";
  banner.style.width = "100%";
  banner.style.backgroundColor = "#D90429";
  banner.style.color = "#FFFFFF";
  banner.style.zIndex = "9999999";
  banner.style.padding = "20px";
  banner.style.textAlign = "center";
  banner.style.fontFamily = "Arial, sans-serif";
  banner.style.fontSize = "18px";
  banner.style.fontWeight = "bold";
  banner.style.boxShadow = "0 4px 12px rgba(0,0,0,0.5)";
  banner.innerHTML = `
    🚨 CYBERSAFE SHIELD WARNING: "${currentHost}" is a known phishing lookalike domain! 
    Do NOT enter your Discord, Steam, or Instagram password here. Close this tab immediately!
  `;
  document.body.prepend(banner);
}
