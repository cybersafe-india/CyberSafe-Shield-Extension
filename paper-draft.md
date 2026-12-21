# CyberSafe Shield: Interrupting Panic-Driven Credential Entry Among Teen Gamers

## 1. Threat Context & Cohort A Baseline
Teen and young-adult gamers face a distinct wave of targeted social-engineering attacks disguised as platform security alerts, Discord Nitro giveaways, Steam trade verifications, Roblox login prompts, and fake student internship fees. Unlike generic corporate spam, these lures exploit time-sensitive social pressure and acute fear of losing high-value accounts, pushing users to enter credentials reflexively before inspecting the browser address bar.

To measure this baseline vulnerability, we deployed an unmoderated 2-Minute Scam Simulator (Tally #1) across an initial online cohort (**Cohort A, n = 65** responses collected through December 20, 2026). While participants recognized several overt gaming scams, **`37%`**  missed Question #6—a high-urgency Instagram login alert scenario that had already been verified inside Instagram's official in-app *"Emails from Instagram"* security log. This result reveals a dual behavioral failure under urgency: students lack reliable verification habits both to catch deceptive lookalike domains and to confirm authentic platform security notices.

## 2. Instrument Design & Protocol Amendment
- **Cohort A (Baseline Simulator, Pre-Dec 20):** Evaluated baseline phishing recognition and alert verification via Tally #1 (*2-Minute Scam Simulator*).
- **Protocol Amendment (Dec 20, 2026):** Following near-total cross-form drop-off between Tally #1 (`n = 65`) and standalone follow-ups (`n = 1` / `0`), the 3 behavioral cooldown items were merged directly into the end of Tally #1 for **Cohort B**, while Tally #2 (*60-Second Account Security Audit*) was demoted to a secondary text link on the web portal.

## 3. Intervention Mechanism
CyberSafe Shield runs entirely client-side under Manifest V3 without collecting PII, browsing history, or keystrokes:
- **Local Password-Field Blur:** Blurs `<input type="password">` elements in the local DOM upon detecting lookalike domains, blocking reflexive typing and password-manager autofill.
- **3-Second Forced Cooldown:** Imposes a 3-second pause to interrupt panic clicks and give users time to verify the domain.

## 4. Cohort Findings (Dec 20, 2026 Baseline)
- **Cohort A Sample Size:** `n = 65` (Tally #1), `n = 1` (Tally #2), `n = 0` (Tally #3)
- **Microsoft Edge Add-ons Installs:** `0`
- **Question #6 Blind-Spot Breakdown:** **`37%**  of Cohort A participants missed Question #6, falsely rejecting a legitimate security alert even after checking Instagram's official in-app *"Emails from Instagram"* log.

## 5. Limitations & Bias
- **Convenience & Self-Selection Bias:** Unmoderated online recruitment may skew toward users already interested in gaming or cybersecurity.
- **Pre-Amendment Attrition:** Cohort A lacks paired post-cooldown data due to multi-tab drop-off, which Cohort B's unified flow is designed to resolve.
