# CyberSafe Shield: Interrupting Panic-Driven Credential Entry Among Teen Gamers

## 1. Abstract & Threat Context
Teen and young-adult gamers frequently encounter targeted social-engineering lures disguised as platform security alerts, gaming account verifications, and fake student internship fees (mimicking Discord, Steam, Roblox, and Instagram). High urgency drives reflexive credential entry before users inspect the domain bar—while generalized fear of scams also causes users to misidentify legitimate security verification tools.

## 2. Instrument Design & Protocol Amendment
- **Cohort A (Baseline Simulator, Pre-Dec 20):** Evaluated baseline phishing recognition and alert verification via Tally #1 (*2-Minute Scam Simulator*).
- **Protocol Amendment (Dec 20, 2026):** Following near-total cross-form drop-off between Tally #1 (`n = 65`) and standalone follow-ups (`n =1` / `0`), the 3 behavioral cooldown items were merged directly into the end of Tally #1 for **Cohort B**, while Tally #2 (*60-Second Account Security Audit*) was demoted to a secondary text link on the web portal.

## 3. Intervention Mechanism
CyberSafe Shield runs entirely client-side under Manifest V3 without collecting PII, browsing history, or keystrokes:
- **Local Password-Field Blur:** Blurs `<input type="password">` elements in the local DOM upon detecting lookalike domains, blocking reflexive typing and password-manager autofill.
- **3-Second Forced Cooldown:** Imposes a 3-second pause to interrupt panic clicks and give users time to verify the domain.

## 4. Cohort Findings (Dec 20, 2026 Baseline)
- **Cohort A Sample Size:** `n = 65` (Tally #1), `n =1` (Tally #2), `n = 0` (Tally #3)
- **Microsoft Edge Add-ons Installs:** `0`
- **Question #6 Blind-Spot Breakdown:** **`37%`** of Cohort A participants missed Question #6, falsely rejecting a legitimate security alert even after checking Instagram's official in-app *"Emails from Instagram"* log—showing that students lack clear verification heuristics for both fake lookalikes and authentic security notices.

## 5. Limitations & Bias
- **Convenience & Self-Selection Bias:** Unmoderated online recruitment may skew toward users already interested in gaming or cybersecurity.
- **Pre-Amendment Attrition:** Cohort A lacks paired post-cooldown data due to multi-tab drop-off, which Cohort B's unified flow is designed to resolve.

