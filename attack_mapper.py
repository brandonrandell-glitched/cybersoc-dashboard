"""
ATT&CK Mapper — Maps CVE descriptions to MITRE ATT&CK techniques using
keyword-based matching. Provides technique IDs, tactic categories, and
links for learning.
"""

# Simplified ATT&CK technique database — maps keywords in CVE descriptions
# to techniques. Organized by tactic category.
TECHNIQUES = {
    # Initial Access
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "keywords": ["remote code execution", "rce", "public-facing", "web application",
                     "sql injection", "command injection", "web server", "http",
                     "apache", "nginx", "iis", "tomcat", "web interface"],
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1133": {
        "name": "External Remote Services",
        "tactic": "Initial Access",
        "keywords": ["vpn", "rdp", "remote desktop", "ssh", "remote access",
                     "citrix", "pulse secure", "fortinet", "ivanti", "gateway"],
        "url": "https://attack.mitre.org/techniques/T1133/",
    },
    "T1566": {
        "name": "Phishing",
        "tactic": "Initial Access",
        "keywords": ["phishing", "spear-phishing", "email attachment", "malicious link",
                     "social engineering"],
        "url": "https://attack.mitre.org/techniques/T1566/",
    },
    "T1195": {
        "name": "Supply Chain Compromise",
        "tactic": "Initial Access",
        "keywords": ["supply chain", "dependency", "package", "npm", "pypi",
                     "software update", "third-party", "vendor"],
        "url": "https://attack.mitre.org/techniques/T1195/",
    },
    # Execution
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ["command execution", "script execution", "powershell",
                     "bash", "cmd", "shell", "scripting", "code execution"],
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1203": {
        "name": "Exploitation for Client Execution",
        "tactic": "Execution",
        "keywords": ["client-side", "browser exploit", "pdf exploit", "office macro",
                     "document", "user interaction", "click"],
        "url": "https://attack.mitre.org/techniques/T1203/",
    },
    # Persistence
    "T1505": {
        "name": "Server Software Component",
        "tactic": "Persistence",
        "keywords": ["webshell", "web shell", "backdoor", "implant", "persistent access",
                     "server component", "plugin"],
        "url": "https://attack.mitre.org/techniques/T1505/",
    },
    # Privilege Escalation
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "keywords": ["privilege escalation", "local privilege", "elevation of privilege",
                     "root access", "admin access", "escalate", "kernel exploit",
                     "setuid", "sudo"],
        "url": "https://attack.mitre.org/techniques/T1068/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Privilege Escalation",
        "keywords": ["authentication bypass", "credential", "default password",
                     "hardcoded password", "valid account", "login bypass",
                     "authentication", "session hijack"],
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    # Defense Evasion
    "T1211": {
        "name": "Exploitation for Defense Evasion",
        "tactic": "Defense Evasion",
        "keywords": ["bypass", "evasion", "security bypass", "antivirus bypass",
                     "detection evasion", "sandbox escape", "container escape"],
        "url": "https://attack.mitre.org/techniques/T1211/",
    },
    # Credential Access
    "T1212": {
        "name": "Exploitation for Credential Access",
        "tactic": "Credential Access",
        "keywords": ["credential theft", "password", "hash", "token theft",
                     "kerberos", "ntlm", "credential dump", "key extraction",
                     "secret", "api key exposure"],
        "url": "https://attack.mitre.org/techniques/T1212/",
    },
    # Lateral Movement
    "T1210": {
        "name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "keywords": ["lateral movement", "remote service", "smb", "wmi",
                     "internal network", "pivot", "propagat"],
        "url": "https://attack.mitre.org/techniques/T1210/",
    },
    # Impact
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": ["ransomware", "encrypt", "ransom", "lockbit", "clop",
                     "blackcat", "data encrypted"],
        "url": "https://attack.mitre.org/techniques/T1486/",
    },
    "T1499": {
        "name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "keywords": ["denial of service", "dos", "ddos", "crash", "hang",
                     "resource exhaustion", "memory corruption", "buffer overflow",
                     "stack overflow", "heap overflow", "null pointer",
                     "use after free", "out of bounds"],
        "url": "https://attack.mitre.org/techniques/T1499/",
    },
    "T1565": {
        "name": "Data Manipulation",
        "tactic": "Impact",
        "keywords": ["data manipulation", "data tampering", "integrity",
                     "unauthorized modification", "file modification"],
        "url": "https://attack.mitre.org/techniques/T1565/",
    },
    # Collection
    "T1005": {
        "name": "Data from Local System",
        "tactic": "Collection",
        "keywords": ["information disclosure", "data leak", "sensitive data",
                     "file read", "arbitrary file read", "path traversal",
                     "directory traversal", "local file inclusion", "lfi"],
        "url": "https://attack.mitre.org/techniques/T1005/",
    },
    "T1557": {
        "name": "Adversary-in-the-Middle",
        "tactic": "Collection",
        "keywords": ["man-in-the-middle", "mitm", "intercept", "eavesdrop",
                     "ssl strip", "arp spoof", "dns spoof"],
        "url": "https://attack.mitre.org/techniques/T1557/",
    },
}

# Tactic color coding for the dashboard
TACTIC_COLORS = {
    "Initial Access": "#e53935",
    "Execution": "#d81b60",
    "Persistence": "#8e24aa",
    "Privilege Escalation": "#5e35b1",
    "Defense Evasion": "#3949ab",
    "Credential Access": "#1e88e5",
    "Lateral Movement": "#00897b",
    "Collection": "#43a047",
    "Impact": "#ff1744",
}


def map_cve_to_attack(cve_data: dict) -> list:
    """
    Maps a CVE to MITRE ATT&CK techniques based on description keyword matching.
    Returns list of matched techniques with IDs, names, tactics, and URLs.
    """
    description = ""
    descriptions = cve_data.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value", "").lower()
            break

    if not description:
        return []

    matched = []
    seen_ids = set()

    for tech_id, tech in TECHNIQUES.items():
        for keyword in tech["keywords"]:
            if keyword in description and tech_id not in seen_ids:
                matched.append({
                    "id": tech_id,
                    "name": tech["name"],
                    "tactic": tech["tactic"],
                    "tactic_color": TACTIC_COLORS.get(tech["tactic"], "#757575"),
                    "url": tech["url"],
                    "matched_keyword": keyword,
                })
                seen_ids.add(tech_id)
                break

    return matched
