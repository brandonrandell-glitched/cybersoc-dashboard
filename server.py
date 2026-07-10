"""
CyberSOC Dashboard — HTTP Server & API.
Serves the dashboard UI and provides API endpoints for threat data.
"""
import json
import os
import threading
import time
from datetime import datetime
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

DATA_FILE = Path(__file__).parent / "data" / "threat_data.json"
CONFIG_FILE = Path(__file__).parent / "config.json"
STATIC_DIR = Path(__file__).parent
PORT = int(os.environ.get("PORT", 8080))


class CyberSOCHandler(SimpleHTTPRequestHandler):
    """Custom handler that serves static files and API endpoints."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/"):
            self._handle_api(path, parsed)
        else:
            # Serve static files
            if path == "/":
                self.path = "/index.html"
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/config":
            self._handle_config_update()
        elif path == "/api/bookmark":
            self._handle_bookmark()
        elif path == "/api/refresh":
            self._handle_refresh()
        else:
            self.send_error(404)

    def _handle_api(self, path, parsed):
        """Route API requests."""
        try:
            if path == "/api/threats":
                self._serve_json(self._load_threats())
            elif path == "/api/health":
                data = self._load_threats()
                self._serve_json({
                    "status": "ok",
                    "version": "3.0.0",
                    "data_loaded": bool(data.get("cves")),
                    "total_cves": len(data.get("cves", [])),
                    "collected_at": data.get("collected_at"),
                    "uptime_seconds": int(time.time() - SERVER_START_TIME),
                })
            elif path == "/api/canada":
                data = self._load_threats()
                self._serve_json({
                    "sector_risk": data.get("canada_sector_risk", {}),
                    "cccs_alerts": data.get("cccs_alerts", []),
                })
            elif path.startswith("/api/cve/"):
                cve_id = path.replace("/api/cve/", "").upper()
                self._serve_cve_detail(cve_id)
            elif path == "/api/config":
                self._serve_json(self._load_config())
            elif path == "/api/glossary":
                self._serve_json(GLOSSARY)
            elif path == "/api/briefing":
                self._serve_json(self._generate_briefing())
            elif path.startswith("/api/education/"):
                cve_id = path.replace("/api/education/", "").upper()
                self._serve_education(cve_id)
            else:
                self._serve_json({"error": "Not found", "path": path}, status=404)
        except Exception as e:
            self._serve_json({"error": str(e)}, status=500)

    def _serve_cve_detail(self, cve_id):
        data = self._load_threats()
        for cve in data.get("cves", []):
            if cve["id"] == cve_id:
                self._serve_json(cve)
                return
        self.send_error(404, f"CVE {cve_id} not found")

    def _handle_config_update(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        try:
            new_config = json.loads(body)
            config = self._load_config()
            config.update(new_config)
            with open(CONFIG_FILE, "w") as f:
                json.dump(config, f, indent=2)
            self._serve_json({"success": True})
        except Exception as e:
            self._serve_json({"error": str(e)}, status=400)

    def _handle_bookmark(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        try:
            bookmark = json.loads(body)
            config = self._load_config()
            bookmarks = config.get("bookmarks", {})
            cve_id = bookmark.get("cve_id")
            status = bookmark.get("status")  # watching, needs_action, patched, not_affected, remove
            if status == "remove":
                bookmarks.pop(cve_id, None)
            else:
                bookmarks[cve_id] = {"status": status, "updated": datetime.now().isoformat()}
            config["bookmarks"] = bookmarks
            with open(CONFIG_FILE, "w") as f:
                json.dump(config, f, indent=2)
            self._serve_json({"success": True, "bookmarks": bookmarks})
        except Exception as e:
            self._serve_json({"error": str(e)}, status=400)

    def _handle_refresh(self):
        """Trigger a data refresh in a background thread."""
        def run_collector():
            from data_collector import collect_all
            collect_all(days=7)
        thread = threading.Thread(target=run_collector, daemon=True)
        thread.start()
        self._serve_json({"success": True, "message": "Data refresh started"})

    def _generate_briefing(self):
        """Generate a plain-English threat briefing organized by severity."""
        data = self._load_threats()
        cves = data.get("cves", [])
        news = data.get("news", [])
        ransomware = data.get("ransomware", {})
        sector_risk = data.get("canada_sector_risk", {})
        tl = data.get("threat_level", {})

        # Group CVEs by severity
        critical = [c for c in cves if c["cvss_score"] >= 9.0]
        high = [c for c in cves if 7.0 <= c["cvss_score"] < 9.0]
        medium = [c for c in cves if 4.0 <= c["cvss_score"] < 7.0]
        kev_cves = [c for c in cves if c.get("is_kev")]
        stack_cves = [c for c in cves if c.get("affects_my_stack")]

        # Build severity summaries
        def cve_summary(cve):
            products = ", ".join([f"{p['vendor']} {p['product']}" for p in cve.get("affected_products", [])[:2]]) or "Unknown"
            desc = cve.get("description", "")[:150]
            epss = cve.get("epss_score", 0) * 100
            flags = []
            if cve.get("is_kev"): flags.append("⚠️ ACTIVELY EXPLOITED")
            if cve.get("affects_my_stack"): flags.append("🎯 Affects your tech stack")
            if cve.get("sectors"): flags.append(f"🇨🇦 Impacts: {', '.join(s['label'] for s in cve['sectors'][:2])}")
            return {
                "id": cve["id"],
                "cvss": cve["cvss_score"],
                "epss_pct": round(epss, 1),
                "products": products,
                "description": desc,
                "flags": flags,
                "attack_techniques": cve.get("attack_techniques", [])[:3],
                "remediation": cve.get("remediation", {}).get("steps", [])[:2],
            }

        # Canada sector summary
        ca_summary = []
        for sid, info in sector_risk.items():
            if info.get("level") and info["level"] != "none":
                ca_summary.append({
                    "sector": info.get("label", sid),
                    "icon": info.get("icon", "📊"),
                    "level": info["level"],
                    "cve_count": info.get("count", 0),
                })

        # Ransomware summary
        victims = ransomware.get("recent_victims", [])
        ca_victims = [v for v in victims if v.get("is_canadian")]
        groups = {}
        for v in victims:
            g = v.get("group", "Unknown")
            groups[g] = groups.get(g, 0) + 1
        top_groups = sorted(groups.items(), key=lambda x: -x[1])[:5]

        return {
            "generated_at": datetime.now().isoformat(),
            "threat_level": tl,
            "threat_score": min(100, tl.get("score", 0) * 3),
            "executive_summary": f"Over the past {data.get('lookback_days', 7)} days, {len(cves)} new vulnerabilities were published. {len(critical)} are rated CRITICAL (CVSS ≥ 9.0), with {len(kev_cves)} confirmed to be actively exploited in the wild. {len(stack_cves)} vulnerabilities directly affect your technology stack.",
            "severity_breakdown": {
                "critical": {
                    "count": len(critical),
                    "summary": f"{len(critical)} critical vulnerabilities detected. These represent the highest risk — immediate patching or mitigation is recommended." if critical else "No critical vulnerabilities detected in this period.",
                    "items": [cve_summary(c) for c in critical[:10]],
                },
                "high": {
                    "count": len(high),
                    "summary": f"{len(high)} high-severity vulnerabilities detected. These should be prioritized in your next patch cycle." if high else "No high-severity vulnerabilities detected.",
                    "items": [cve_summary(c) for c in high[:10]],
                },
                "medium": {
                    "count": len(medium),
                    "summary": f"{len(medium)} medium-severity vulnerabilities detected. Monitor these and patch during regular maintenance windows." if medium else "No medium-severity vulnerabilities detected.",
                    "items": [cve_summary(c) for c in medium[:5]],
                },
            },
            "canada_exposure": ca_summary,
            "ransomware": {
                "total_victims": len(victims),
                "canadian_victims": len(ca_victims),
                "top_groups": [{"name": g, "count": c} for g, c in top_groups],
                "canadian_targets": [{"name": v["name"], "group": v["group"]} for v in ca_victims],
            },
            "key_recommendations": [
                "Immediately patch or mitigate all CISA KEV-listed vulnerabilities",
                "Prioritize CVEs affecting your technology stack (marked 'MY STACK')",
                "Review CCCS advisories for Canada-specific guidance",
                "Ensure offline backups are current for ransomware resilience",
                "Verify MFA is enabled on all critical and internet-facing systems",
            ],
            "news_highlights": [{"title": n["title"], "source": n["source"], "link": n.get("link", "")} for n in news[:8]],
        }

    def _serve_education(self, cve_id):
        """Generate deep-dive education content for a specific CVE."""
        data = self._load_threats()
        cve = None
        for c in data.get("cves", []):
            if c["id"] == cve_id:
                cve = c
                break
        if not cve:
            self.send_error(404, f"CVE {cve_id} not found")
            return

        # Build education content
        products = cve.get("affected_products", [])
        desc = cve.get("description", "")
        techniques = cve.get("attack_techniques", [])
        sectors = cve.get("sectors", [])
        remediation = cve.get("remediation", {})

        # Determine impact type from description
        impact_types = []
        desc_lower = desc.lower()
        if any(w in desc_lower for w in ["remote code execution", "rce", "arbitrary code"]):
            impact_types.append({"type": "Remote Code Execution", "severity": "critical", "explanation": "An attacker can run any code they want on the affected system remotely, without physical access. This could mean installing malware, stealing data, or completely taking over the machine."})
        if any(w in desc_lower for w in ["denial of service", "dos", "crash", "hang"]):
            impact_types.append({"type": "Denial of Service", "severity": "high", "explanation": "An attacker can crash or freeze the affected system, making it unavailable to legitimate users. For critical infrastructure, this could mean outages affecting thousands of people."})
        if any(w in desc_lower for w in ["information disclosure", "data leak", "sensitive data"]):
            impact_types.append({"type": "Information Disclosure", "severity": "high", "explanation": "An attacker can access sensitive information they shouldn't be able to see — passwords, personal data, internal configurations, or business-critical documents."})
        if any(w in desc_lower for w in ["privilege escalation", "elevation", "root", "admin"]):
            impact_types.append({"type": "Privilege Escalation", "severity": "critical", "explanation": "An attacker who already has limited access can upgrade themselves to administrator/root level. This turns a small breach into total system compromise."})
        if any(w in desc_lower for w in ["authentication bypass", "login bypass"]):
            impact_types.append({"type": "Authentication Bypass", "severity": "critical", "explanation": "An attacker can skip the login process entirely, gaining access without knowing any passwords. This completely undermines the security of the system."})
        if any(w in desc_lower for w in ["cross-site scripting", "xss"]):
            impact_types.append({"type": "Cross-Site Scripting (XSS)", "severity": "medium", "explanation": "An attacker can inject malicious scripts into web pages viewed by other users. This can steal session cookies, redirect users to malicious sites, or modify page content."})
        if any(w in desc_lower for w in ["sql injection", "sqli"]):
            impact_types.append({"type": "SQL Injection", "severity": "critical", "explanation": "An attacker can manipulate database queries to read, modify, or delete data in the backend database. This can expose entire customer databases or allow data tampering."})
        if not impact_types:
            impact_types.append({"type": "Security Vulnerability", "severity": "medium", "explanation": "This vulnerability could allow an attacker to compromise the security of the affected system in ways that may lead to data theft, service disruption, or unauthorized access."})

        # Customer/partner impact
        customer_impact = []
        if any(w in desc_lower for w in ["remote", "network", "internet", "web"]):
            customer_impact.append("Customers connecting to affected services over the internet could be exposed to attacks without any action on their part.")
        if any(w in desc_lower for w in ["data", "information", "credential", "password"]):
            customer_impact.append("Customer data stored on or processed by affected systems may be at risk of unauthorized access or theft.")
        if any(w in desc_lower for w in ["api", "service", "cloud"]):
            customer_impact.append("Partners integrating via APIs or shared services may inherit this vulnerability in their own environments.")
        if sectors:
            sector_names = ", ".join([s["label"] for s in sectors[:3]])
            customer_impact.append(f"Organizations in {sector_names} sectors using these products should assess their exposure immediately.")
        if not customer_impact:
            customer_impact.append("Organizations using the affected products should review their deployments and apply patches when available.")

        # Build defensive playbook
        playbook = {
            "immediate_actions": [],
            "short_term": [],
            "long_term": [],
        }
        if cve.get("is_kev"):
            playbook["immediate_actions"].append("🔴 This CVE is in CISA's Known Exploited Vulnerabilities catalog — active attacks are occurring NOW. Treat as emergency priority.")
        for step in remediation.get("steps", []):
            playbook["immediate_actions"].append(step)
        playbook["short_term"] = [
            "Scan all systems for affected product versions using vulnerability scanner",
            "Review network logs for indicators of compromise (IOCs) related to this CVE",
            "Notify affected teams and schedule emergency patch window if critical",
            "Test patches in staging environment before production rollout",
        ]
        playbook["long_term"] = remediation.get("best_practices", [])

        product_names = ", ".join([p["vendor"] + " " + p["product"] for p in products[:2]]) or "the affected software"
        plain_eng = f"A security flaw was discovered in {product_names}. " + (impact_types[0]["explanation"] if impact_types else "")
        education = {
            "cve_id": cve["id"],
            "title": f"Understanding {cve['id']}",
            "what_is_it": {
                "heading": "What Is This Vulnerability?",
                "description": desc,
                "plain_english": plain_eng,
            },
            "impact_types": impact_types,
            "severity_explained": {
                "cvss_score": cve["cvss_score"],
                "cvss_severity": cve.get("cvss_severity", ""),
                "cvss_vector": cve.get("cvss_vector", ""),
                "epss_score": cve.get("epss_score", 0),
                "epss_percentile": cve.get("epss_percentile", 0),
                "threat_score": _calculate_cve_threat_score(cve),
                "is_kev": cve.get("is_kev", False),
            },
            "why_it_matters": {
                "heading": "Why Does This Matter?",
                "points": customer_impact,
            },
            "who_is_affected": {
                "products": products[:5],
                "sectors": sectors,
                "affects_your_stack": cve.get("affects_my_stack", False),
                "stack_matches": cve.get("stack_matches", []),
            },
            "how_attacks_work": {
                "heading": "How Would An Attacker Exploit This?",
                "techniques": techniques,
            },
            "defensive_playbook": playbook,
            "references": cve.get("references", []),
            "org_responses": cve.get("org_responses", []),
        }

        self._serve_json(education)

    def _serve_json(self, data, status=200):
        response = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(response))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(response)

    def _load_threats(self):
        if DATA_FILE.exists():
            with open(DATA_FILE, "r") as f:
                return json.load(f)
        return {"cves": [], "cccs_alerts": [], "news": [], "ransomware": {}}

    def _load_config(self):
        if CONFIG_FILE.exists():
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        return {}

    def log_message(self, format, *args):
        """Suppress default request logging for cleaner output."""
        if "/api/" in str(args[0]):
            return  # Don't log API requests
        super().log_message(format, *args)

def _calculate_cve_threat_score(cve):
    """Calculate a 0-100 threat score for an individual CVE."""
    score = 0
    # CVSS contributes up to 40 points
    score += (cve.get("cvss_score", 0) / 10) * 40
    # EPSS contributes up to 30 points
    score += cve.get("epss_score", 0) * 30
    # KEV is +20
    if cve.get("is_kev"):
        score += 20
    # Stack match +5
    if cve.get("affects_my_stack"):
        score += 5
    # Canada sector impact +5
    if cve.get("sectors"):
        score += 5
    return min(100, round(score))


# Security glossary for education tooltips
GLOSSARY = {
    "CVSS": {
        "term": "Common Vulnerability Scoring System",
        "definition": "A standardized severity scoring system (0-10) that rates the potential impact of a vulnerability. Scores are based on factors like attack complexity, privileges required, and impact on confidentiality, integrity, and availability.",
        "ranges": "Critical: 9.0-10.0 | High: 7.0-8.9 | Medium: 4.0-6.9 | Low: 0.1-3.9",
    },
    "EPSS": {
        "term": "Exploit Prediction Scoring System",
        "definition": "A model that estimates the probability (0-100%) that a vulnerability will be exploited in the wild within the next 30 days. Unlike CVSS which rates severity, EPSS predicts real-world exploitation likelihood — making it better for prioritization.",
        "tip": "A CVE with CVSS 9.8 but EPSS 2% is theoretically severe but unlikely to be exploited soon. A CVE with CVSS 6.5 but EPSS 85% should be patched immediately.",
    },
    "KEV": {
        "term": "Known Exploited Vulnerabilities",
        "definition": "CISA's catalog of vulnerabilities that are confirmed to be actively exploited by threat actors in the wild. If a CVE is in the KEV catalog, it means real attacks are happening right now using this vulnerability.",
        "tip": "KEV entries are the highest priority items. CISA sets mandatory remediation deadlines for US federal agencies, but the list is valuable for all organizations.",
    },
    "CPE": {
        "term": "Common Platform Enumeration",
        "definition": "A structured naming scheme for identifying IT products, versions, and platforms. Used by the NVD to specify exactly which software versions are affected by a vulnerability.",
        "example": "cpe:2.3:a:apache:http_server:2.4.49 = Apache HTTP Server version 2.4.49",
    },
    "CVE": {
        "term": "Common Vulnerabilities and Exposures",
        "definition": "A unique identifier (e.g., CVE-2026-12345) assigned to a publicly disclosed security vulnerability. CVE IDs are the universal language for referencing specific vulnerabilities across tools, databases, and organizations.",
    },
    "ATT&CK": {
        "term": "MITRE ATT&CK Framework",
        "definition": "A knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world observations. It describes HOW attackers operate — from initial access through lateral movement to data exfiltration.",
        "tip": "Understanding which ATT&CK techniques map to a CVE helps you understand not just what's vulnerable, but how attackers would exploit it in practice.",
    },
    "IOC": {
        "term": "Indicators of Compromise",
        "definition": "Observable artifacts (IP addresses, domain names, file hashes, URLs) that indicate a system has been compromised. IOCs are used to detect and block known malicious infrastructure.",
    },
    "CCCS": {
        "term": "Canadian Centre for Cyber Security",
        "definition": "Canada's national authority on cybersecurity, part of the Communications Security Establishment (CSE). Issues alerts, advisories, and guidance specific to threats affecting Canadian organizations and infrastructure.",
    },
    "Zero-Day": {
        "term": "Zero-Day Vulnerability",
        "definition": "A vulnerability that is being actively exploited before the vendor has released a patch. Called 'zero-day' because developers have had zero days to fix it. These are the most dangerous because no patch exists yet.",
    },
    "RaaS": {
        "term": "Ransomware-as-a-Service",
        "definition": "A business model where ransomware developers sell or lease their malware tools to affiliates who carry out attacks. This lowers the barrier to entry for cybercriminals — attackers don't need to build their own ransomware.",
    },
}


SERVER_START_TIME = time.time()

def main():
    global SERVER_START_TIME
    SERVER_START_TIME = time.time()
    print(f"""
╔══════════════════════════════════════════════╗
║  🛡️  CyberSOC Dashboard Server v3.0         ║
╠══════════════════════════════════════════════╣
║  Dashboard: http://localhost:{PORT}            ║
║  API:       http://localhost:{PORT}/api/threats ║
║  Press Ctrl+C to stop                        ║
╚══════════════════════════════════════════════╝
""")

    if not DATA_FILE.exists():
        print("⚠️  No threat data found. Run data_collector.py first:")
        print("   python3 data_collector.py\n")
        print("   Starting server anyway — you can refresh via the dashboard.\n")

    server = HTTPServer(("", PORT), CyberSOCHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n👋 Server stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
