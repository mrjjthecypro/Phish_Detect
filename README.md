PhishDetect - Advanced Phishing Analysis Engine
===============================================
Author: Jabasan Junaid - The Security Practitioner

WHAT IS IT?
-----------
PhishDetect is an advanced, CLI-based cybersecurity tool designed to automate the analysis of suspicious URLs and emails. 
It is built as a highly portable and lightweight utility that operates natively on both Windows and Linux environments without
requiring an external database.

WHAT WILL IT DO?
----------------
PhishDetect analyzes URLs and emails through five primary phases:
1. URL Analysis: Extracts over 30 lexical and structural features (e.g., entropy, length, special characters, brand spoofing, and redirect chains).
2. Domain Reputation: Performs live WHOIS lookups and DNS resolution to identify newly created domains, suspicious registrars, or missing A/MX records.
3. ML Classification: Evaluates the extracted features using a locally trained Random Forest Machine Learning model (200 estimators) to predict the probability of a phishing attack.
4. Email Analysis: Parses headers, verifies DKIM/SPF authentication, and scores body text for social engineering "urgency" keywords, extracting hidden URLs for cross-domain mismatch detection.
5. Unified Scoring: Aggregates all findings into a weighted 0-100 risk score, providing a color-coded severity level (SAFE to CRITICAL) along with actionable mitigation strategies.

HOW IT ACTS?
------------
PhishDetect is designed to be highly modular and non-intrusive. It actively queries public DNS and WHOIS databases without interacting aggressively with the target server, maintaining the analyst's stealth. The embedded Random Forest model auto-trains itself on the very first run (producing `phish_model.pkl`) to ensure out-of-the-box readiness.

USE FOR WHAT PURPOSE?
---------------------
- Red Teaming: To validate the effectiveness of phishing campaigns during authorized penetration tests.
- Blue Teaming / SOC: To rapidly triage reported suspicious emails, perform deep URL inspections, and generate exportable IOC reports (JSON/CSV).
- General Security: To analyze obscure redirect links and shorteners before safely clicking them.

SETUP:
------
1. Ensure Python 3.10+ is installed.
2. Install dependencies:
   pip install -r requirements.txt
3. The tool generates its own ML model automatically on first run.
