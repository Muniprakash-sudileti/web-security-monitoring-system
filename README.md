# Web Security Monitoring System

A lightweight, automated web-application vulnerability scanner built with **Python** and **Django**. You enter a target URL, and the tool runs a set of automated checks mapped to common OWASP Top 10 categories (SQL Injection, XSS, Broken Access Control, Security Misconfiguration, SSRF, and more), then displays the findings with risk levels in a simple web dashboard.

> Final-year B.Tech project — Computer Science & Engineering (Cyber Security), Sri Venkateswara College of Engineering (Autonomous), Tirupati.

---

## What it does

The user submits a URL through the dashboard. The Django backend (`scanner/logic.py`) opens a session, sends crafted requests to the target, inspects the responses (status codes, headers, and body), and flags potential issues. Each finding is mapped to an OWASP-style category and a risk rating (Critical / High / Medium / Low), then rendered back in the browser.

### Checks implemented
- **Injection (SQLi)** — tests an `id` parameter for SQL error signatures
- **Reflected XSS** — checks whether a script payload is reflected in the response
- **Broken Access Control** — probes for an exposed `/admin` endpoint
- **Security Misconfiguration** — checks for a missing `Content-Security-Policy` header
- **Cryptographic / sensitive file exposure** — checks for an accessible `/.env`
- **Insecure Design (directory traversal)** — tests an `../../etc/passwd` payload
- **SSRF** — tests for cloud metadata exposure
- **Authentication weaknesses** — looks for login/password indicators
- **Software/Data integrity** — looks for unsafe deserialization patterns
- **Logging/Monitoring failures** — checks for verbose tracebacks on errors

## Tech stack
- **Language:** Python 3.8+
- **Framework:** Django (MVT architecture)
- **HTTP / parsing:** `requests`, `re`
- **Database:** SQLite3 (Django default)
- **Frontend:** HTML, Tailwind CSS (CDN), vanilla JavaScript

## Project structure
```
web-security-monitoring-system/
├── manage.py
├── requirements.txt
├── Final_Year_OWASP/        # Django project (settings, urls, wsgi, asgi)
└── scanner/                 # The scanner app
    ├── views.py             # index + run_scan endpoint
    ├── logic.py             # OWASPTester — the scanning engine
    ├── urls.py
    └── templates/scanner/index.html   # dashboard UI
```

## Getting started

```bash
# 1. Clone
git clone https://github.com/<your-username>/web-security-monitoring-system.git
cd web-security-monitoring-system

# 2. Create and activate a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Apply migrations and run
python manage.py migrate
python manage.py runserver
```

Open `http://127.0.0.1:8000/` in your browser, enter a target URL, and click **SCAN**.

## Safe targets for testing
Only scan applications you own or have explicit permission to test. Good public, intentionally-vulnerable practice targets:
- `http://testphp.vulnweb.com`
- `https://demo.testfire.net`

## Limitations & roadmap
The current version performs lightweight, signature-based checks and returns results per scan session. Planned improvements:
- Persist scan results to the database and add a scan-history view
- Reduce false positives with multi-step validation
- Add API security and session-management checks
- Add downloadable PDF/HTML reports
- Batch scanning of multiple URLs

## Disclaimer
This tool is for **educational use and authorized security testing only**. Scanning systems without permission is illegal. The authors are not responsible for misuse.

## Authors
Final-year project, Dept. of CSE (Cyber Security), under the guidance of Mrs. M. Keerthi (Assistant Professor).

- Raju Venkata Jaya Krishna Reddy — 22BFA37100
- Mangapuram Sai Rahul — 22BFA37081
- Shaik Abdul Hameed — 22BFA37107
- Sudileti Muni Prakash — 23BFA37L11

## License
Released under the MIT License — see [LICENSE](LICENSE).
