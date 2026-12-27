# Behavioral Study Notes & Protocol Log

## Exact Stimulus: Tally #1 — Question #6 (Instagram Security Alert)
- **Prompt Text:** Email from security@://instagram.com: "We noticed a new login to your account from Chrome on Windows." (You open your real Instagram app → Settings → Accounts Center → Emails from Instagram, and this exact message is listed there.)
- Scenario 6: You check inside your Instagram app settings and see this exact email listed under "Emails from Instagram." Is this alert real?
 **Answer Choices Presented:**
  - Yes, it is a genuine security alert from Instagram
  - No, all security emails are phishing scams
 - **Verification Cue / Sender Detail:** None (Legitimate alert — verified inside official Instagram App → Settings → Accounts Center → "Emails from Instagram")
- **Cohort A Miss Rate:** 37%

- ## Q#6 False-Positive Root-Cause Breakdown (24 of 65 Misses — 37%)
- **Wrong Option Selected:** `"No, all security emails are phishing scams"` — selected by **24 of 65 participants (`37%`)**.
- **Root-Cause Analysis (Overcorrection / Alert Skepticism):**
  - **Blanket Distrust Heuristic:** Rather than verifying the message inside Instagram's official in-app security log (*Settings → Accounts Center → Emails from Instagram*), 37% of respondents defaulted to a rigid rule that *every* security email is fake.
  - **Prompt Formatting Artifact:** The simulator prompt displayed the sender address as `security@://instagram.com` (containing an unusual `://` separator), which may have reinforced suspicion even though the prompt explicitly confirmed the notice appeared inside the official Instagram app's Accounts Center.
  - **Design Takeaway:** Digital safety education for teens must teach *positive verification steps* (checking official in-app security logs) alongside red-flag spotting, so students do not ignore real account-compromise warnings.


## 2026-12-20 — Protocol Amendment: Funnel Consolidation (Cohort A → Cohort B)
- **Observation:** As of December 20, 2026, Tally #1 recorded `n = 65` completions, whereas standalone Tally #2 (`n = 1`) and Tally #3 (`n = 0`) experienced near-total funnel drop-off after participants closed the simulator tab.
- **Change Implemented:** Merged the 3 behavioral cooldown questions directly into the end of Tally #1 (`aO4QYq`), updated `index.html` to feature two primary CTAs (Study + Edge Install), and demoted Tally #2 to a secondary text link.
- **Cohort Separation:**
  - **Cohort A (Pre-Dec 20, 2026):** Baseline Simulator-only participants (`n = 65`), establishing the Question #6 blind spot.
  - **Cohort B (Starting Dec 20, 2026):** Participants entering the unified Simulator + Cooldown flow to measure post-intervention pause behavior without multi-tab attrition.

