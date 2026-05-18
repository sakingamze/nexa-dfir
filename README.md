NEXA DFIR

AI-powered DFIR (Digital Forensics & Incident Response) platform focused on behavioral threat analysis, anomaly detection, IOC intelligence and MITRE ATT&CK correlation.

Overview

NEXA DFIR is a cybersecurity analysis platform designed to simulate modern DFIR and SOC workflows.

The platform analyzes uploaded forensic artifacts and security telemetry to identify:

suspicious behavior
anomaly-based threats
IOC indicators
attack execution patterns
defense evasion activity
potential phishing vectors

The system combines rule-based detection, behavioral analysis and threat scoring into a unified investigation dashboard.

Features
Core DFIR Features
Artifact ingestion & parsing
IOC detection engine
Behavioral anomaly analysis
Rule-based threat scoring
MITRE ATT&CK mapping
AI-generated incident summaries
Threat activity timeline
Detection rule correlation
Executive incident reporting
Dashboard Features
Live DFIR dashboard
Threat severity visualization
IOC intelligence panels
Risk distribution analytics
Suspicious artifact tracking
Search & filtering system
Case management
Auto-refresh monitoring
Detection Capabilities
PowerShell abuse detection
Temporary-directory malware detection
Batch script execution analysis
Suspicious filename pattern detection
Social engineering lure detection
Defense evasion behavior analysis
Anomaly-based threat detection
Technology Stack
Backend
FastAPI
Python
SQLAlchemy
SQLite
Scikit-learn
Frontend
React
Vite
Chart.js
Axios
MITRE ATT&CK Techniques

Current mapped techniques include:

Technique ID	Technique
T1059	Command & Scripting Interpreter
T1070	Defense Evasion
T1204	User Execution
Example Detection Workflow
Upload forensic artifacts
Parse and normalize data
Execute IOC analysis
Run anomaly detection engine
Apply behavioral threat scoring
Map MITRE ATT&CK techniques
Generate incident summary
Visualize findings in dashboard
Example Threat Findings
Suspicious PowerShell execution
Malware activity from Temp directories
Phishing-style executable filenames
Defense evasion behaviors
User-triggered execution vectors
Screenshots

Dashboard screenshots and incident workflow visuals will be added soon.

Future Improvements
Process tree visualization
Sigma-style detection rules
Advanced PDF reporting
Threat intelligence integration
Multi-case comparison
Enhanced analyst workflow features
Installation
Backend
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload
Frontend
cd frontend
npm install
npm run dev
Disclaimer

This project is developed for educational, research and portfolio purposes.
