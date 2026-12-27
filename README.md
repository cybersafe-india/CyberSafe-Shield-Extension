# CyberSafe
**An Open-Source Initiative for Digital Trust, Phishing Detection, and Explainable Cybersecurity Education.**

🔗 **Live Portal & Toolkit:** https://github.com/cybersafe-india/CyberSafe-Shield-Extension/tree/main

---

## 🎯 Vision & Core Research Question
CyberSafe investigates how people evaluate digital trust and why users sometimes trust fraudulent communications—or reject legitimate ones.

> **Core Research Question:**  
> *How can explainable cybersecurity tools improve people's ability to distinguish legitimate digital communications from phishing attempts without increasing unnecessary suspicion or reducing trust in legitimate services?*

*(Note: This is an active proposed research direction evaluated through controlled, consent-based studies using harmless simulated scenarios.)*

---

## 🏛 Three Core Pillars

### 1. Research: Understanding Digital Trust
* Investigating over-reliance on visual trust signals (logos, verification badges, familiar sender names) versus technical authenticity.
* Running a controlled **Group A (Conventional Warnings) vs. Group B (Explainable Indicator Warnings + Verification Guidance)** study measuring phishing recognition, legitimate message accuracy, false-positive/negative rates, decision-making time, and 2–4 week retention.

### 2. Technology: CyberSafe TrustCheck
An integrated, privacy-first four-component system:
1. **Website Risk Analysis (Browser Extension):** Local URL parsing, domain normalization, and multi-signal impersonation detection with evidence-based warnings designed to minimize false positives.
2. **Communication Verification Guide:** Practical instructions for independently verifying official messages (e.g., platform-specific checks like Instagram's *Recent Emails*) while clearly separating verified evidence from unknown information.
3. **Adaptive Scam Simulator:** Harmless, realistic phishing and legitimate-message scenarios with targeted explanations based on prior mistakes.
4. **Research Dashboard:** Transparent, anonymized aggregate statistics tracking precision, recall, false-positive rates, learning retention, and system limitations.

### 3. Impact: Real-World Cybersecurity Education
* Partnering with schools and student communities for evidence-based workshops, voluntary open-source adoption, and measurable educational outcomes.

---

## 🔒 Privacy & Engineering Principles
* **Zero Password or Inbox Collection:** Never collects passwords, private inbox contents, or browsing history.
* **Local-First & Explainable:** Prioritizes deterministic, multi-signal URL analysis and clear evidence explanations over black-box models.
* **Reproducible Evaluation:** Tested against both legitimate and malicious examples with transparent documentation of limitations.

---

## 📂 Repository Structure
* `manifest.json`, `detector.js`, `popup.html`, `popup.js` — **Component 1:** CyberSafe TrustCheck browser extension
* `simulator/` — **Component 3:** Adaptive Scam Simulator
* `index.html` & `assets/` — Project portal, verification guide, and research overview
* `archive/v1-baseline/` — Preserved v1 cohort data, baseline survey audits, and initial findings

---

## 🚀 Local Extension Installation (Developer Mode)
1. Click **<> Code** → **Download ZIP** and extract the folder.
2. Open Chrome or Edge and navigate to `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the extracted repository folder.
