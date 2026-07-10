"""
Data Collector — Scrapes and enriches threat intelligence from 6+ sources.
Combines NVD CVEs, CISA KEV, EPSS scores, CCCS alerts, security news RSS,
and optionally ransomware campaign data into a unified threat_data.json.
"""
import json
import time
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

import requests

from sector_mapper import map_cve_to_sectors, calculate_sector_risk, SECTORS
from attack_mapper import map_cve_to_attack

DATA_DIR = Path(__file__).parent / "data"
OUTPUT_FILE = DATA_DIR / "threat_data.json"
CONFIG_FILE = Path(__file__).parent / "config.json"

# Default personal tech stack (macOS consumer profile)
DEFAULT_STACK = [
    "apple", "macos", "mac_os", "darwin", "safari", "webkit",
    "google", "chrome", "chromium", "v8",
    "mozilla", "firefox",
    "microsoft", "office", "teams", "onedrive", "outlook",
    "zoom", "slack", "discord", "spotify",
    "docker", "python", "node.js", "npm", "git",
    "openssl", "curl", "wget", "ssh", "openssh",
    "aws", "azure", "gcp",
]


def load_config() -> dict:
    """Load user configuration (tech stack, preferences)."""
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    # Create default config
    config = {
        "tech_stack": DEFAULT_STACK,
        "sectors_of_interest": list(SECTORS.keys()),
        "bookmarks": {},
        "ransomware_api_key": None,
        "created_at": datetime.now().isoformat(),
    }
    save_config(config)
    return config


def save_config(config: dict):
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)


# ─────────────────────────────────────────────
# Source 1: NIST NVD — Recent CVEs
# ─────────────────────────────────────────────
def fetch_nvd_cves(days: int = 7, max_results: int = 100) -> list:
    """Fetch recent CVEs from the NVD API."""
    log("Fetching NVD CVEs...")
    end = datetime.utcnow()
    start = end - timedelta(days=days)

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT00:00:00.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT23:59:59.999"),
        "resultsPerPage": max_results,
    }

    try:
        resp = requests.get(url, params=params, timeout=30)
        resp.raise_for_status()
        data = resp.json()
        vulnerabilities = data.get("vulnerabilities", [])
        log(f"  ✓ NVD: {len(vulnerabilities)} CVEs fetched")
        return vulnerabilities
    except Exception as e:
        log(f"  ✗ NVD error: {e}")
        return []


# ─────────────────────────────────────────────
# Source 2: CISA KEV — Known Exploited Vulns
# ─────────────────────────────────────────────
def fetch_cisa_kev() -> dict:
    """Fetch the CISA Known Exploited Vulnerabilities catalog."""
    log("Fetching CISA KEV catalog...")
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        # Index by CVE ID for fast lookup
        kev_index = {}
        for v in vulns:
            kev_index[v["cveID"]] = {
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "action": v.get("requiredAction", ""),
                "ransomware_use": v.get("knownRansomwareCampaignUse", "Unknown"),
                "notes": v.get("notes", ""),
            }
        log(f"  ✓ CISA KEV: {len(kev_index)} entries indexed")
        return kev_index
    except Exception as e:
        log(f"  ✗ CISA KEV error: {e}")
        return {}


# ─────────────────────────────────────────────
# Source 3: EPSS — Exploit Probability Scores
# ─────────────────────────────────────────────
def fetch_epss_scores(cve_ids: list) -> dict:
    """Fetch EPSS scores for a list of CVE IDs."""
    log(f"Fetching EPSS scores for {len(cve_ids)} CVEs...")
    epss_index = {}

    # EPSS API supports batch queries (comma-separated)
    batch_size = 30
    for i in range(0, len(cve_ids), batch_size):
        batch = cve_ids[i : i + batch_size]
        url = "https://api.first.org/data/v1/epss"
        params = {"cve": ",".join(batch)}

        try:
            resp = requests.get(url, params=params, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            for entry in data.get("data", []):
                epss_index[entry["cve"]] = {
                    "score": float(entry.get("epss", 0)),
                    "percentile": float(entry.get("percentile", 0)),
                }
        except Exception as e:
            log(f"  ✗ EPSS batch error: {e}")

        if i + batch_size < len(cve_ids):
            time.sleep(1)  # Rate limiting

    log(f"  ✓ EPSS: {len(epss_index)} scores fetched")
    return epss_index


# ─────────────────────────────────────────────
# Source 4: CCCS — Canadian Cyber Security Alerts
# ─────────────────────────────────────────────
def fetch_cccs_alerts() -> list:
    """Fetch alerts from the Canadian Centre for Cyber Security RSS feed."""
    log("Fetching CCCS alerts...")
    urls = [
        "https://www.cyber.gc.ca/en/rss/alerts-advisories.xml",
        "https://www.cyber.gc.ca/api/alerts-advisories.xml",
    ]
    headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) CyberSOC/1.0"}

    try:
        resp = None
        for url in urls:
            try:
                resp = requests.get(url, headers=headers, timeout=15)
                if resp.status_code == 200:
                    break
            except Exception:
                continue
        if resp is None or resp.status_code != 200:
            log(f"  ⚠ CCCS: All feed URLs returned errors — continuing without CCCS data")
            return []
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        # Handle RSS/Atom namespace
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        alerts = []

        # Try Atom format first
        entries = root.findall(".//atom:entry", ns)
        if entries:
            for entry in entries[:30]:
                title = entry.findtext("atom:title", "", ns).strip()
                link_el = entry.find("atom:link", ns)
                link = link_el.get("href", "") if link_el is not None else ""
                updated = entry.findtext("atom:updated", "", ns).strip()
                summary = entry.findtext("atom:summary", "", ns).strip()

                # Determine severity from title prefix
                severity = "info"
                if title.startswith("AV") or "Alert" in title:
                    severity = "alert"
                elif "Advisory" in title:
                    severity = "advisory"

                # Extract CVE IDs from title/summary
                import re
                cve_refs = re.findall(r"CVE-\d{4}-\d{4,}", f"{title} {summary}")

                alerts.append({
                    "title": title,
                    "link": link,
                    "published": updated,
                    "summary": summary[:300],
                    "severity": severity,
                    "cve_references": list(set(cve_refs)),
                    "source": "cccs",
                })
        else:
            # Fall back to RSS 2.0 format
            items = root.findall(".//item")
            for item in items[:30]:
                title = item.findtext("title", "").strip()
                link = item.findtext("link", "").strip()
                pub_date = item.findtext("pubDate", "").strip()
                description = item.findtext("description", "").strip()

                import re
                cve_refs = re.findall(r"CVE-\d{4}-\d{4,}", f"{title} {description}")

                severity = "info"
                if "alert" in title.lower():
                    severity = "alert"
                elif "advisory" in title.lower():
                    severity = "advisory"

                alerts.append({
                    "title": title,
                    "link": link,
                    "published": pub_date,
                    "summary": description[:300],
                    "severity": severity,
                    "cve_references": list(set(cve_refs)),
                    "source": "cccs",
                })

        log(f"  ✓ CCCS: {len(alerts)} alerts fetched")
        return alerts
    except Exception as e:
        log(f"  ✗ CCCS error: {e}")
        return []


# ─────────────────────────────────────────────
# Source 5 & 6: Security News RSS Feeds
# ─────────────────────────────────────────────
def fetch_rss_feed(url: str, source_name: str) -> list:
    """Fetch and parse an RSS feed."""
    log(f"Fetching {source_name} RSS...")
    headers = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) CyberSOC/1.0"}
    try:
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        articles = []
        items = root.findall(".//item")
        for item in items[:20]:
            title = item.findtext("title", "").strip()
            link = item.findtext("link", "").strip()
            pub_date = item.findtext("pubDate", "").strip()
            description = item.findtext("description", "").strip()

            # Clean HTML tags from description
            import re
            clean_desc = re.sub(r"<[^>]+>", "", description)[:200]

            articles.append({
                "title": title,
                "link": link,
                "published": pub_date,
                "summary": clean_desc,
                "source": source_name,
            })

        log(f"  ✓ {source_name}: {len(articles)} articles fetched")
        return articles
    except Exception as e:
        log(f"  ✗ {source_name} error: {e}")
        return []


def fetch_security_news() -> list:
    """Fetch from all news RSS feeds."""
    feeds = [
        ("https://www.bleepingcomputer.com/feed/", "BleepingComputer"),
        ("https://thehackernews.com/feeds/posts/default?alt=rss", "TheHackerNews"),
    ]
    all_news = []
    for url, name in feeds:
        all_news.extend(fetch_rss_feed(url, name))
    return all_news


# ─────────────────────────────────────────────
# Source 7: Ransomware.live (Optional)
# ─────────────────────────────────────────────
def fetch_ransomware_data(api_key: Optional[str] = None) -> dict:
    """Fetch recent ransomware incidents. Works without API key using recent endpoint."""
    log("Fetching ransomware data...")

    result = {"groups": [], "recent_victims": []}

    try:
        # Fetch recent victims (public endpoint)
        url = "https://api.ransomware.live/v2/recentvictims"
        headers = {}
        if api_key:
            headers["api-key"] = api_key

        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            victims = resp.json()
            # Process recent victims
            for v in victims[:50]:
                victim = {
                    "name": v.get("post_title", v.get("victim", "Unknown")),
                    "group": v.get("group_name", "Unknown"),
                    "date": v.get("discovered", v.get("date", "")),
                    "country": v.get("country", ""),
                    "sector": v.get("activity", ""),
                    "url": v.get("post_url", ""),
                    "is_canadian": v.get("country", "").upper() in ("CA", "CANADA"),
                }
                result["recent_victims"].append(victim)

            canadian_count = sum(1 for v in result["recent_victims"] if v["is_canadian"])
            log(f"  ✓ Ransomware: {len(result['recent_victims'])} recent victims ({canadian_count} Canadian)")
        else:
            log(f"  ⚠ Ransomware API returned {resp.status_code} — continuing without ransomware data")

    except Exception as e:
        log(f"  ⚠ Ransomware data unavailable: {e}")

    return result


# ─────────────────────────────────────────────
# Enrichment Engine
# ─────────────────────────────────────────────
def enrich_cves(raw_cves: list, kev_index: dict, epss_index: dict,
                cccs_alerts: list, config: dict) -> list:
    """Enrich raw NVD CVEs with EPSS, KEV, CCCS, sectors, ATT&CK, and stack matching."""
    log("Enriching CVEs...")
    tech_stack = config.get("tech_stack", DEFAULT_STACK)

    # Build CCCS CVE reference index
    cccs_cve_index = {}
    for alert in cccs_alerts:
        for cve_id in alert.get("cve_references", []):
            cccs_cve_index[cve_id] = {
                "title": alert["title"],
                "link": alert["link"],
                "severity": alert["severity"],
            }

    enriched = []
    for vuln_wrapper in raw_cves:
        cve = vuln_wrapper.get("cve", {})
        cve_id = cve.get("id", "")

        # Extract description
        description = ""
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        # Extract CVSS score
        cvss_score = 0.0
        cvss_severity = "NONE"
        cvss_vector = ""
        metrics = cve.get("metrics", {})
        for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if version in metrics and metrics[version]:
                cvss_data = metrics[version][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore", 0.0)
                cvss_severity = cvss_data.get("baseSeverity", "NONE")
                cvss_vector = cvss_data.get("vectorString", "")
                break

        # Extract affected products from CPE
        affected_products = []
        for config_node in cve.get("configurations", []):
            for node in config_node.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) >= 6:
                        affected_products.append({
                            "vendor": parts[3].replace("_", " "),
                            "product": parts[4].replace("_", " "),
                            "version": parts[5] if parts[5] != "*" else "all",
                        })

        # Extract references
        references = []
        for ref in cve.get("references", []):
            references.append({
                "url": ref.get("url", ""),
                "source": ref.get("source", ""),
                "tags": ref.get("tags", []),
            })

        # ── Enrichment ──

        # EPSS
        epss = epss_index.get(cve_id, {"score": 0, "percentile": 0})

        # CISA KEV
        kev = kev_index.get(cve_id)
        is_kev = kev is not None

        # CCCS
        cccs = cccs_cve_index.get(cve_id)
        has_cccs = cccs is not None

        # Sector mapping
        sectors = map_cve_to_sectors(cve)

        # ATT&CK mapping
        attack_techniques = map_cve_to_attack(cve)

        # Tech stack match
        searchable = " ".join(
            [p.get("vendor", "") + " " + p.get("product", "") for p in affected_products]
            + [description.lower()]
        )
        stack_matches = [kw for kw in tech_stack if kw in searchable.lower()]
        affects_my_stack = len(stack_matches) > 0

        # Determine severity color
        if cvss_score >= 9.0:
            severity_color = "#ff1744"
        elif cvss_score >= 7.0:
            severity_color = "#ff9100"
        elif cvss_score >= 4.0:
            severity_color = "#ffc400"
        else:
            severity_color = "#00e676"

        # Build remediation guidance
        remediation = _build_remediation(kev, cccs, references, affected_products)

        # Organizational responses
        org_responses = []
        if has_cccs:
            org_responses.append({
                "org": "🇨🇦 CCCS",
                "action": f"Advisory issued: {cccs['title']}",
                "link": cccs["link"],
            })
        if is_kev:
            org_responses.append({
                "org": "🇺🇸 CISA",
                "action": f"Added to KEV. Remediate by {kev['due_date']}. {kev['action']}",
                "link": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            })
        # Check for vendor patch in references
        patch_refs = [r for r in references if "Patch" in r.get("tags", [])]
        if patch_refs:
            org_responses.append({
                "org": "🏢 Vendor",
                "action": "Patch available",
                "link": patch_refs[0]["url"],
            })

        enriched.append({
            "id": cve_id,
            "description": description,
            "published": cve.get("published", ""),
            "modified": cve.get("lastModified", ""),
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cvss_vector": cvss_vector,
            "severity_color": severity_color,
            "epss_score": epss["score"],
            "epss_percentile": epss["percentile"],
            "is_kev": is_kev,
            "kev_details": kev,
            "has_cccs_advisory": has_cccs,
            "cccs_advisory": cccs,
            "affected_products": affected_products[:10],
            "sectors": sectors,
            "attack_techniques": attack_techniques,
            "affects_my_stack": affects_my_stack,
            "stack_matches": stack_matches,
            "org_responses": org_responses,
            "remediation": remediation,
            "references": references[:5],
        })

    # Sort: KEV first, then by CVSS score descending
    enriched.sort(key=lambda x: (
        -int(x["is_kev"]),
        -int(x["affects_my_stack"]),
        -x["cvss_score"],
        -x["epss_score"],
    ))

    log(f"  ✓ Enriched {len(enriched)} CVEs")
    return enriched


def _build_remediation(kev, cccs, references, products) -> dict:
    """Build remediation guidance for a CVE."""
    steps = []
    best_practices = []

    if kev:
        steps.append(f"⚠️ CISA requires action by {kev.get('due_date', 'N/A')}: {kev.get('action', 'Apply updates')}")

    # Check for patch references
    for ref in references:
        tags = ref.get("tags", [])
        if "Patch" in tags:
            steps.append(f"🔧 Apply vendor patch: {ref['url']}")
        elif "Mitigation" in tags:
            steps.append(f"🛡️ Apply mitigation: {ref['url']}")

    if not steps:
        if products:
            vendor = products[0].get("vendor", "vendor")
            steps.append(f"🔧 Check {vendor} for available patches or updates")
        steps.append("🔍 Monitor vendor security advisories for patches")

    # CCCS best practices (from NCTA 2025-2026)
    best_practices = [
        "Enable multi-factor authentication (MFA) on all critical accounts",
        "Segment networks to isolate critical systems from general IT",
        "Maintain offline backups and test restoration procedures",
        "Monitor for indicators of compromise (IOCs) from CCCS/CISA feeds",
        "Conduct regular incident response exercises",
    ]

    return {"steps": steps, "best_practices": best_practices}


# ─────────────────────────────────────────────
# Main Collection Pipeline
# ─────────────────────────────────────────────
def collect_all(days: int = 7) -> dict:
    """Run the full collection and enrichment pipeline."""
    log(f"\n{'='*50}")
    log(f"🛡️  CyberSOC Data Collector")
    log(f"    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"    Lookback: {days} days")
    log(f"{'='*50}\n")

    config = load_config()

    # Phase 1: Fetch from all sources
    raw_cves = fetch_nvd_cves(days=days)
    time.sleep(2)  # Rate limiting for NVD
    kev_index = fetch_cisa_kev()
    time.sleep(1)

    # Get CVE IDs for EPSS lookup
    cve_ids = [v.get("cve", {}).get("id", "") for v in raw_cves if v.get("cve", {}).get("id")]
    epss_index = fetch_epss_scores(cve_ids) if cve_ids else {}
    time.sleep(1)

    cccs_alerts = fetch_cccs_alerts()
    time.sleep(1)

    news = fetch_security_news()

    # Ransomware (optional)
    ransomware = fetch_ransomware_data(config.get("ransomware_api_key"))

    # Phase 2: Enrich
    enriched_cves = enrich_cves(raw_cves, kev_index, epss_index, cccs_alerts, config)

    # Phase 3: Calculate Canada sector risk
    sector_cves = {s: [] for s in SECTORS}
    for cve in enriched_cves:
        for sector in cve.get("sectors", []):
            sid = sector["sector"]
            if sid in sector_cves:
                sector_cves[sid].append(cve["cvss_score"])
    sector_risk = calculate_sector_risk(sector_cves)

    # Phase 4: Calculate threat level
    threat_level = _calculate_threat_level(enriched_cves)

    # Phase 5: Severity breakdown
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for cve in enriched_cves:
        if cve["cvss_score"] >= 9.0:
            severity_counts["critical"] += 1
        elif cve["cvss_score"] >= 7.0:
            severity_counts["high"] += 1
        elif cve["cvss_score"] >= 4.0:
            severity_counts["medium"] += 1
        else:
            severity_counts["low"] += 1

    # Assemble output
    output = {
        "collected_at": datetime.now().isoformat(),
        "lookback_days": days,
        "threat_level": threat_level,
        "severity_counts": severity_counts,
        "total_cves": len(enriched_cves),
        "kev_count": sum(1 for c in enriched_cves if c["is_kev"]),
        "stack_affected": sum(1 for c in enriched_cves if c["affects_my_stack"]),
        "canada_sector_risk": {
            sid: {**SECTORS[sid], **risk}
            for sid, risk in sector_risk.items()
        },
        "cves": enriched_cves,
        "cccs_alerts": cccs_alerts,
        "news": news,
        "ransomware": ransomware,
    }

    # Save to disk
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    log(f"\n{'='*50}")
    log(f"✅ Collection complete!")
    log(f"   Total CVEs: {len(enriched_cves)}")
    log(f"   KEV entries: {output['kev_count']}")
    log(f"   Affects your stack: {output['stack_affected']}")
    log(f"   CCCS alerts: {len(cccs_alerts)}")
    log(f"   News articles: {len(news)}")
    log(f"   Ransomware victims: {len(ransomware.get('recent_victims', []))}")
    log(f"   Threat level: {threat_level['level'].upper()}")
    log(f"   Saved to: {OUTPUT_FILE}")
    log(f"{'='*50}\n")

    return output


def _calculate_threat_level(cves: list) -> dict:
    """Calculate overall threat level from enriched CVEs."""
    if not cves:
        return {"level": "low", "score": 0, "reason": "No CVEs found"}

    critical_count = sum(1 for c in cves if c["cvss_score"] >= 9.0)
    kev_count = sum(1 for c in cves if c["is_kev"])
    high_epss = sum(1 for c in cves if c["epss_score"] > 0.5)

    score = (critical_count * 3) + (kev_count * 5) + (high_epss * 2)

    if score >= 20 or kev_count >= 3:
        level = "critical"
        reason = f"{critical_count} critical CVEs, {kev_count} actively exploited"
    elif score >= 10 or kev_count >= 1:
        level = "high"
        reason = f"{critical_count} critical CVEs, {kev_count} in KEV"
    elif score >= 5:
        level = "elevated"
        reason = f"{critical_count} critical, {high_epss} high exploit probability"
    else:
        level = "low"
        reason = "No significant threats detected"

    return {"level": level, "score": score, "reason": reason}


def log(msg: str):
    """Print log message with timestamp."""
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", file=sys.stderr)


# ─────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberSOC Data Collector")
    parser.add_argument("--days", type=int, default=7, help="Lookback period in days (default: 7)")
    args = parser.parse_args()
    collect_all(days=args.days)
