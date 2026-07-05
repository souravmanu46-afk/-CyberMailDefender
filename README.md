# 🛡️ CyberMail Defender

> **AI-Powered Phishing Email Analysis Platform for SOC Analysts**

CyberMail Defender is a cybersecurity-focused web application designed to help Security Operations Center (SOC) analysts investigate phishing emails. The platform automates email analysis by extracting Indicators of Compromise (IOCs), performing VirusTotal reputation checks, mapping threats to the MITRE ATT&CK framework, generating Sigma detection rules, and producing investigation reports through an intuitive dashboard.

---

## 📸 Screenshots

> Add screenshots inside a folder named `screenshots/`.

| Dashboard | Threat Intelligence |
|-----------|---------------------|
| ![](screenshots/dashboard.png) | ![](screenshots/threat_intelligence.png) |

| IOC Dashboard | Executive Dashboard |
|---------------|---------------------|
| ![](screenshots/ioc_dashboard.png) | ![](screenshots/executive_dashboard.png) |

---

# ✨ Features

- 📧 Upload and analyze phishing emails (.eml)
- 🔍 Parse email headers
- 🌐 Extract URLs, IPs and domains
- 🛡️ VirusTotal reputation lookup
- 🎯 MITRE ATT&CK technique mapping
- 📄 Automatic Sigma rule generation
- 📊 IOC Dashboard
- 🧠 Threat Intelligence Console
- 📈 Executive Dashboard
- 📑 PDF Investigation Report Generation
- 📚 Case History Tracking
- ⚙️ Security Integrations Dashboard
- 🎨 Modern SOC Analyst UI

---

# 🏗️ Architecture

```
                    Email (.eml)

                           │
                           ▼

                 Email Parser Module

                           │
          ┌────────────────┴───────────────┐
          ▼                                ▼

 IOC Extraction                     Header Analysis

          │                                │
          └──────────────┬─────────────────┘
                         ▼

                Risk Scoring Engine

                         │
      ┌──────────────────┼───────────────────┐
      ▼                  ▼                   ▼

 VirusTotal         MITRE ATT&CK        Sigma Rules

      │                  │                   │
      └──────────────┬───┴───────────────────┘
                     ▼

             Threat Intelligence

                     │
                     ▼

          Executive Dashboard & Reports
```

---

# 🛠️ Technologies Used

### Backend

- Python
- Flask
- SQLite

### Frontend

- HTML5
- CSS3
- Bootstrap 5
- JavaScript

### Threat Intelligence

- VirusTotal API
- MITRE ATT&CK Framework
- Sigma Rules

### Development Tools

- Git
- GitHub
- Kali Linux
- VS Code

---

# 📂 Project Structure

```
CyberMailDefender/

│
├── app.py
├── config.py
├── database.py
├── requirements.txt
│
├── models/
│
├── modules/
│
├── static/
│   └── css/
│
├── templates/
│
├── uploads/
│
├── reports/
│
└── samples/
```

---

# 🚀 Installation

Clone the repository

```bash
git clone https://github.com/souravmanu46-afk/-CyberMailDefender.git
```

Go into the project

```bash
cd -CyberMailDefender
```

Create virtual environment

```bash
python3 -m venv venv
```

Activate virtual environment

Linux

```bash
source venv/bin/activate
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the application

```bash
python app.py
```

Open

```
http://127.0.0.1:5000
```

---

# 📋 SOC Workflow

1. Upload phishing email
2. Parse headers
3. Extract IOCs
4. Perform VirusTotal lookup
5. Generate risk score
6. Map to MITRE ATT&CK
7. Generate Sigma detection rules
8. Review Threat Intelligence
9. Export PDF report

---

# 🎯 Future Enhancements

- YARA rule generation
- AbuseIPDB integration
- WHOIS lookup
- AI-powered phishing detection
- Email sandbox integration
- Splunk SIEM integration
- Elasticsearch support
- Multi-user authentication
- REST API
- Docker deployment

---

# 👨‍💻 Author

**Sourav R R**

Cybersecurity Enthusiast | SOC Analyst | Blue Team Learner

GitHub

https://github.com/souravmanu46-afk

---

# ⭐ If you like this project

Please consider giving it a ⭐ on GitHub.

It helps support the project and motivates future development.
