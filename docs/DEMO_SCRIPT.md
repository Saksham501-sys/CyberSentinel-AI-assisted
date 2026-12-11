# 🎬 CyberSentinel Demo Script (3 minutes)

> A walkthrough for presenting CyberSentinel at a hackathon or demo day.

---

## Setup (before the demo)

1. Start the application:
   ```bash
   docker compose up --build
   # OR: python seed.py && python -m uvicorn backend.main:app --port 8000
   ```
2. Open **http://localhost:3000** (Docker) or **http://localhost:5173** (dev mode)
3. Have the browser at the **Landing Page** ready

---

## Minute 0:00 — The Problem (30 seconds)

**[Landing Page]**

> "Security teams drown in alerts. A typical SOC receives thousands of raw alerts daily. Most are noise. The critical ones — the actual attacks — get buried. Analysts suffer alert fatigue, attacks go unnoticed, and response times stretch to hours or days."

**Point to the hero stat:** "5,000 raw alerts → 12 actionable incidents"

> "CyberSentinel uses AI to collapse that noise into actionable, prioritized incidents that analysts can actually respond to."

---

## Minute 0:30 — Launch & The Hero Attack (60 seconds)

**Click "Launch Live Demo"** — the system generates 5,000 simulated events, runs detection, and correlates into incidents.

**[SOC Dashboard]**

> "The dashboard shows the real numbers: [X] raw alerts reduced to [Y] incidents — a [Z]% reduction. The incident queue is ranked by risk score, computed from severity, detection confidence, asset criticality, kill-chain depth, and threat-intel matches."

**Click the top incident** (the phishing → exfiltration chain)

**[Incident Detail]**

> "Here's our hero scenario: a phishing email to jsmith led to a credential dump, then the attacker logged in from Russia, moved laterally to the payroll server, and exfiltrated 847 MB of data."

**Point to the attack graph:** "The Cytoscape graph shows the full chain — hosts, users, IPs, all connected by events tagged with MITRE ATT&CK techniques."

**Point to the kill-chain timeline:** "Five kill-chain stages: delivery, exploitation, lateral movement, actions on objectives, exfiltration."

---

## Minute 1:30 — Grounded Explanation (30 seconds)

**Scroll to the AI Explanation**

> "The AI analysis explains *what happened*, *why it's suspicious*, and *what to do* — but every single sentence cites evidence. Click any [evt-XXXXX] to see the raw log line."

**Click an evidence citation** to show the raw log popup

> "This isn't hallucination — it's grounded analysis. If evidence is insufficient, the system says so."

---

## Minute 2:00 — Approve a Response (30 seconds)

**Scroll to Response Actions**

> "CyberSentinel recommends actions — block the malicious IP, isolate the compromised host, reset credentials — but nothing happens without human approval."

**Click "Approve"** on one action

> "Every decision is logged in the audit trail. Approve/reject feedback adjusts future triage weighting."

**Point to the SIMULATED badge:** "All clearly labeled as simulated."

---

## Minute 2:30 — Transparency (30 seconds)

**Navigate to Transparency page**

> "We're transparent about what this system can and can't do. These aren't hardcoded numbers — precision, recall, F1 are computed from ground-truth labels in the simulated data."

**Point to the comparison chart:** "CyberSentinel vs. a naive baseline that just flags everything medium-or-above."

**Point to the prompt-injection demo:** "And we guard against prompt injection — this log line tried to say 'ignore previous instructions,' and it was detected and neutralized."

**Point to known limitations:** "And we list the limitations honestly."

---

## End

> "CyberSentinel: from 5,000 alerts to 12 incidents, with grounded explanations, human-in-the-loop response, and honest transparency. Thank you."

---

## Bonus Demo Points (if time permits)

- **Attack Replay**: Go to the replay page, pick the phishing scenario, press play, and watch events arrive in real time
- **Threat Hunt**: Type "logins from new countries" to show the natural-language search
- **Phishing Analyzer**: Load the sample email and show the analysis
- **Why Not Flagged**: Show the false-positive traps and why they were correctly identified as benign
