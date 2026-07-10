"""
Sector Mapper — Maps CVE affected products (CPE data) to Canada's 6 critical
infrastructure sectors as defined by the NCTA 2025-2026.
"""

# Canada Critical Infrastructure Sectors (per NCTA 2025-2026)
SECTORS = {
    "energy": {
        "label": "Energy & Utilities",
        "icon": "⚡",
        "keywords": [
            "scada", "ics", "plc", "hmi", "rtu", "dcs", "modbus", "dnp3",
            "siemens", "schneider", "abb", "honeywell", "emerson", "ge_digital",
            "rockwell", "allen-bradley", "wonderware", "osisoft", "pi_server",
            "power_grid", "smart_grid", "smart_meter", "substation", "transformer",
            "pipeline", "oil", "gas", "petroleum", "refinery", "turbine",
            "solar_inverter", "wind_turbine", "energy_management",
            "openscada", "inductive_automation", "ignition",
        ],
    },
    "healthcare": {
        "label": "Healthcare",
        "icon": "🏥",
        "keywords": [
            "epic", "cerner", "meditech", "allscripts", "athenahealth",
            "ehr", "emr", "pacs", "dicom", "hl7", "fhir",
            "medical_device", "infusion_pump", "ventilator", "patient_monitor",
            "philips", "medtronic", "baxter", "bd_alaris", "ge_healthcare",
            "radiology", "laboratory", "pharmacy", "telehealth",
            "hospital", "clinical", "health_information",
        ],
    },
    "finance": {
        "label": "Finance",
        "icon": "💰",
        "keywords": [
            "banking", "payment", "swift", "pci_dss", "atm",
            "trading", "financial", "credit_card", "debit",
            "blockchain", "cryptocurrency", "wallet",
            "fis", "fiserv", "jack_henry", "temenos",
            "authentication", "oauth", "saml", "identity",
            "active_directory", "azure_ad", "entra", "okta", "auth0",
            "ssl", "tls", "certificate", "pki",
        ],
    },
    "transportation": {
        "label": "Transportation",
        "icon": "🚂",
        "keywords": [
            "transportation", "railway", "rail", "aviation", "airport",
            "air_traffic", "maritime", "shipping", "port", "vessel",
            "fleet_management", "gps", "telematics", "logistics",
            "autonomous_vehicle", "connected_car", "v2x",
            "traffic_control", "signal_control",
        ],
    },
    "water": {
        "label": "Water Systems",
        "icon": "💧",
        "keywords": [
            "water_treatment", "wastewater", "water_utility",
            "water_scada", "chlorination", "filtration",
            "pump_station", "reservoir", "water_distribution",
            "municipal_water", "drinking_water",
        ],
    },
    "manufacturing": {
        "label": "Manufacturing",
        "icon": "🏭",
        "keywords": [
            "manufacturing", "industrial", "factory", "production",
            "mes", "erp", "sap", "oracle_erp",
            "cnc", "robot", "automation", "assembly",
            "supply_chain", "inventory", "warehouse",
            "3d_print", "additive_manufacturing",
            "industrial_iot", "iiot", "edge_computing",
        ],
    },
}

# High-profile vendors/products that broadly affect Canadian infrastructure
BROAD_IMPACT_PRODUCTS = {
    "microsoft": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "windows": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "linux": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "apache": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "cisco": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "fortinet": ["energy", "healthcare", "finance", "transportation", "manufacturing"],
    "palo_alto": ["energy", "healthcare", "finance", "transportation"],
    "vmware": ["energy", "healthcare", "finance", "manufacturing"],
    "citrix": ["healthcare", "finance", "manufacturing"],
    "ivanti": ["healthcare", "finance", "manufacturing"],
    "sophos": ["healthcare", "finance", "manufacturing"],
}


def map_cve_to_sectors(cve_data: dict) -> list:
    """
    Maps a CVE to Canadian critical infrastructure sectors based on
    CPE product names, descriptions, and known vendor mappings.
    
    Returns list of dicts: [{"sector": "energy", "label": "...", "icon": "...", "confidence": "high|medium"}]
    """
    matched_sectors = {}

    # Extract searchable text from CVE
    description = ""
    descriptions = cve_data.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value", "").lower()
            break

    # Extract CPE product names
    cpe_products = []
    configurations = cve_data.get("configurations", [])
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                cpe_str = match.get("criteria", "")
                parts = cpe_str.split(":")
                if len(parts) >= 5:
                    vendor = parts[3].replace("_", " ").lower()
                    product = parts[4].replace("_", " ").lower()
                    cpe_products.append(vendor)
                    cpe_products.append(product)
                    cpe_products.append(f"{vendor}_{product}")

    searchable = " ".join(cpe_products) + " " + description

    # Check sector-specific keywords
    for sector_id, sector_info in SECTORS.items():
        for keyword in sector_info["keywords"]:
            normalized = keyword.replace("_", " ")
            if normalized in searchable or keyword in searchable:
                if sector_id not in matched_sectors:
                    matched_sectors[sector_id] = {
                        "sector": sector_id,
                        "label": sector_info["label"],
                        "icon": sector_info["icon"],
                        "confidence": "high",
                        "matched_keyword": keyword,
                    }
                break

    # Check broad-impact vendors
    for vendor, sectors in BROAD_IMPACT_PRODUCTS.items():
        normalized = vendor.replace("_", " ")
        if normalized in searchable or vendor in searchable:
            for sector_id in sectors:
                if sector_id not in matched_sectors:
                    matched_sectors[sector_id] = {
                        "sector": sector_id,
                        "label": SECTORS[sector_id]["label"],
                        "icon": SECTORS[sector_id]["icon"],
                        "confidence": "medium",
                        "matched_keyword": f"broad:{vendor}",
                    }

    return list(matched_sectors.values())


def calculate_sector_risk(sector_cves: dict) -> dict:
    """
    Given a dict of {sector_id: [list of CVE severity scores]},
    returns risk level per sector.
    """
    risk_levels = {}
    for sector_id, scores in sector_cves.items():
        if not scores:
            risk_levels[sector_id] = {"level": "none", "score": 0, "count": 0}
            continue

        max_score = max(scores)
        avg_score = sum(scores) / len(scores)
        count = len(scores)

        # Risk calculation: weighted by max severity and volume
        risk_score = (max_score * 0.6) + (avg_score * 0.2) + (min(count / 10, 1) * 2)

        if risk_score >= 8:
            level = "critical"
        elif risk_score >= 6:
            level = "high"
        elif risk_score >= 4:
            level = "medium"
        else:
            level = "low"

        risk_levels[sector_id] = {
            "level": level,
            "score": round(risk_score, 1),
            "count": count,
            "max_cvss": max_score,
            "avg_cvss": round(avg_score, 1),
        }

    # Fill in sectors with no CVEs
    for sector_id in SECTORS:
        if sector_id not in risk_levels:
            risk_levels[sector_id] = {"level": "none", "score": 0, "count": 0}

    return risk_levels
