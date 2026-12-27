# Technical Post-Mortem: Why 37% of Students Misclassified a Real Instagram Security Alert

## Executive Summary
In our baseline behavioral phishing simulation (**Cohort A, `n = 65`**), participants evaluated eight realistic social-engineering scenarios targeting students and teen gamers. While over 95% of respondents successfully identified overt Discord account-hijack traps (Scenario 7, `4.6%` miss rate) and fake ₹499 internship fee scams (Scenario 8, `3.1%` miss rate), **24 of 65 participants (`37%`)** failed Question #6—misclassifying a **genuine** Instagram login security notice as a phishing attempt even after the prompt confirmed the message appeared inside Instagram's official in-app *Accounts Center → Password and security → Recent emails* log.

![Question #6 Response Breakdown](q6-breakdown-chart.png)

## Psychological Root Cause: "Blanket Alert Skepticism"
Traditional youth cybersecurity advice relies heavily on binary fear heuristics such as *"never trust security emails"* or *"all urgent login alerts are scams."* Our Cohort A data demonstrates that this framing produces **blanket alert skepticism**: instead of inspecting origin signals, 37% of students overcorrected by rejecting every security notice outright.

In real-world account-takeover scenarios, false-positive rejection is just as dangerous as falling for a spoofed link. When a student's Instagram or Discord account is genuinely compromised from an unrecognized device, dismissing authentic platform security logs delays password resets and session revocation—giving attackers an extended window to lock the victim out permanently.

![Scenario Miss Rates Comparison](scenario-comparison-chart.png)

## Design Implication: Why Red Warnings Alone Fail
If defensive tools only scream *"DANGER"* on suspicious pages without teaching users how to verify authentic surfaces, users experience warning fatigue and guesswork. This finding directly shapes **CyberSafe Shield**:
- **Current Architecture (v1.2):** Pairs lookalike-domain detection with local DOM password-field blurring and a mandatory **3-second forced cooldown**, interrupting panic clicks so users pause rather than guess.
- **Roadmap (v2.0 Positive Trust Indicators):** Future iterations will introduce verified-origin trust cues alongside danger alerts—explicitly showing *why* an official domain or in-app security check is authentic so users build repeatable verification habits.

## Methodology & Attribution
- **Sample & Protocol:** Unmoderated online convenience sample (`n = 65`, collected November 15 – December 19, 2026) operating under a strict zero-PII protocol (`0 Bytes` collected or transmitted).
- **Author Attribution:** All threat scenarios, behavioral survey instruments, and cohort analyses were designed and authored by the project lead; the Manifest V3 browser extension and static web sandbox were prototyped with AI coding assistance and manually tested.
