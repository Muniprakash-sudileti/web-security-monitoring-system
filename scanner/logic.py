"""Core scanning engine for the Web Security Monitoring System.

OWASPTester sends a series of automated requests to a target URL and
inspects the responses for signatures of common web vulnerabilities,
mapping each finding to an OWASP-style category and risk rating.

For educational use and authorized testing only.
"""
import requests

# Risk ratings per OWASP-style category.
RISK_RATINGS = {
    "A01 - Broken Access Control": "High",
    "A02 - Cryptographic Failures": "High",
    "A03 - Injection (SQLi)": "Critical",
    "A03 - Injection (XSS)": "High",
    "A04 - Insecure Design": "Medium",
    "A05 - Security Misconfiguration": "Medium",
    "A06 - Vulnerable and Outdated Components": "High",
    "A07 - Identification and Authentication Failures": "High",
    "A08 - Software and Data Integrity Failures": "High",
    "A09 - Security Logging and Monitoring Failures": "Low",
    "A10 - Server-Side Request Forgery (SSRF)": "High",
}


class OWASPTester:
    def __init__(self, target_url):
        self.target_url = target_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'WSMS-Scanner'})

    def log_it(self, name):
        return {"name": name, "risk": RISK_RATINGS.get(name, "Medium")}

    def run_tests(self):
        results = []
        try:
            # Baseline request to gather headers and body.
            res = self.session.get(self.target_url, timeout=10)
            html = res.text.lower()

            # 1. SQL Injection
            sqli = self.session.get(self.target_url, params={"id": "' OR 1=1--"})
            if "sql syntax" in sqli.text.lower():
                results.append(self.log_it("A03 - Injection (SQLi)"))

            # 2. Reflected XSS
            xss = self.session.get(self.target_url, params={"q": "<script>alert(1)</script>"})
            if "<script>alert(1)</script>" in xss.text:
                results.append(self.log_it("A03 - Injection (XSS)"))

            # 3. Broken Access Control (exposed admin)
            if self.session.get(f"{self.target_url}/admin").status_code == 200:
                results.append(self.log_it("A01 - Broken Access Control"))

            # 4. Security Misconfiguration (missing CSP header)
            if "content-security-policy" not in res.headers:
                results.append(self.log_it("A05 - Security Misconfiguration"))

            # 5. Cryptographic / sensitive file exposure (.env)
            if self.session.get(f"{self.target_url}/.env").status_code == 200:
                results.append(self.log_it("A02 - Cryptographic Failures"))

            # 6. Insecure Design (directory traversal)
            trav = self.session.get(self.target_url, params={"f": "../../etc/passwd"})
            if "root:x:0:0" in trav.text:
                results.append(self.log_it("A04 - Insecure Design"))

            # 7. SSRF (cloud metadata exposure)
            ssrf = self.session.get(
                self.target_url,
                params={"u": "http://169.254.169.254/latest/meta-data/"},
            )
            if "instance-id" in ssrf.text:
                results.append(self.log_it("A10 - Server-Side Request Forgery (SSRF)"))

            # 8. Identification and Authentication Failures
            if "password" in html and "login" in html:
                results.append(self.log_it("A07 - Identification and Authentication Failures"))

            # 9. Software and Data Integrity Failures
            if "pickle.loads" in html or "yaml.load" in html:
                results.append(self.log_it("A08 - Software and Data Integrity Failures"))

            # 10. Security Logging and Monitoring Failures
            debug = self.session.get(self.target_url + "/debug_test")
            if "traceback" in debug.text.lower():
                results.append(self.log_it("A09 - Security Logging and Monitoring Failures"))

        except requests.RequestException as e:
            print(f"Scan Error: {e}")

        return results
