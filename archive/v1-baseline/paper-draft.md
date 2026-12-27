# CyberSafe Shield: Interrupting Panic-Driven Credential Entry Among Teen Gamers

## 1. Threat Context & Cohort A Baseline
Teen and young-adult gamers face a distinct wave of targeted social-engineering attacks disguised as platform security alerts, Discord Nitro giveaways, Steam trade verifications, Roblox login prompts, and fake student internship fees. Unlike generic corporate spam, these lures exploit time-sensitive social pressure and acute fear of losing high-value accounts, pushing users to enter credentials reflexively before inspecting the browser address bar.

To measure this baseline vulnerability, we deployed an unmoderated 2-Minute Scam Simulator (Tally #1) across an initial online cohort (**Cohort A, n = 65** responses collected through December 20, 2026). While participants recognized several overt gaming scams, **`37%`**  missed Question #6—a high-urgency Instagram login alert scenario that had already been verified inside Instagram's official in-app *"Emails from Instagram"* security log. This result reveals a dual behavioral failure under urgency: students lack reliable verification habits both to catch deceptive lookalike domains and to confirm authentic platform security notices.

## 2. Instrument Design & Behavioral Intervention
To evaluate both baseline susceptibility and real-time behavioral friction without collecting personally identifiable information (PII), we designed a two-part unmoderated study paired with a client-side browser extension:

- **Part 1 — Baseline Vulnerability Assessment:** The *2-Minute Scam Simulator* (Tally #1) presents eight realistic social-engineering scenarios tailored to teen gamers, spanning Discord Nitro giveaways, Steam account traps, Roblox lures, fake currency generators, ₹499 fake internship fees, and an authentic Instagram security alert verification check (Question #6).
- **Part 2 — Cooldown Intervention (Cohort B):** Following a December 20, 2026 protocol amendment that eliminated multi-form attrition, participants entering **Cohort B** proceed directly into an appended three-item behavioral module evaluating **CyberSafe Shield** (Manifest V3). When a user visits a suspicious lookalike domain, the extension locally blurs `<input type="password">` fields in the DOM and enforces a mandatory **3-second cooldown**, testing whether a brief cognitive interrupt breaks panic-driven credential entry while keeping all telemetry strictly local (`0 Bytes` transmitted).

## 3. Methodology & Limitations

### 3A. Study Design & Ethics
This study uses an unmoderated, two-cohort sequential design deployed via Tally and GitHub Pages. **Cohort A** (`n = 65`, collected November 15 – December 19, 2026) completed Part 1 (the 8-scenario baseline simulator) only. Following a documented December 20, 2026 protocol amendment to eliminate cross-form attrition, **Cohort B** (launched December 20, 2026) enters a unified flow combining Part 1 with Part 2 (the 3-item cooldown evaluation module).

All data collection adheres to a strict zero-PII protocol: no names, email addresses, login credentials, or IP addresses are requested or stored, and the CyberSafe Shield browser extension executes 100% locally (`0 Bytes` transmitted). In accordance with transparent research engineering, the author designed all phishing threat scenarios, authored the behavioral survey instruments, structured the cooldown experiment, and analyzed the cohort data, while the Manifest V3 extension and static web pages were prototyped with AI coding assistance and manually verified by the author.

### 3B. Limitations & Threats to Validity
These findings are subject to four methodological limitations:
1. **Convenience & Self-Selection Bias:** Participants were recruited through an unmoderated online convenience sample, meaning respondents who voluntarily take a cybersecurity quiz may differ in baseline digital literacy from general teen internet users.
2. **Simulated Stakes vs. Real Panic:** A low-stakes multiple-choice simulator cannot fully replicate the acute fear and time pressure of an unexpected account-lockout warning during live gaming or social media sessions.
3. **Non-Randomized Cohort Comparison:** Because Cohort A and Cohort B were separated chronologically via a protocol amendment rather than randomized assignment, cross-cohort differences provide directional behavioral signal rather than strict causal proof.
4. **Small Sample Size:** With `n = 65` baseline responses, subgroup estimates remain exploratory and require larger follow-up samples for statistical generalization.


## 4. Cohort Findings (Dec 20, 2026 Baseline)
- **Cohort A Sample Size:** `n = 65` (Tally #1), `n = 1` (Tally #2), `n = 0` (Tally #3)
- **Microsoft Edge Add-ons Installs:** `0`
- **Question #6 Blind-Spot Breakdown:** **`37%**  of Cohort A participants missed Question #6, falsely rejecting a legitimate security alert even after checking Instagram's official in-app *"Emails from Instagram"* log.


