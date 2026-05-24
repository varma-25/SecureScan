HEADER_PENALTIES = {
    "Content-Security-Policy": 20,
    "X-Frame-Options": 15,
    "Strict-Transport-Security": 15,
    "X-XSS-Protection": 10,
}

PORT_PENALTIES = {
    21: 15,
    3306: 20,
    8080: 5,
}

VULNERABILITY_PENALTIES = {
    "Missing HTTPS": 20,
    "Server Header Exposed": 5,
    "X-Powered-By Header Exposed": 10,
    "Cookies Missing Secure Flag": 15,
    "Cookies Missing HttpOnly Flag": 10,
    "Directory Exposure: /admin": 10,
    "Directory Exposure: /backup": 15,
    "Directory Exposure: /.git": 20,
    "Directory Exposure: /robots.txt": 5,
    "Directory Exposure: /login": 5,
}

SEVERITY_PENALTIES = {
    "Low": 5,
    "Medium": 10,
    "High": 15,
}


def _determine_severity(score):
    if score >= 80:
        return "Low Risk", "low"
    if score >= 50:
        return "Medium Risk", "medium"
    return "High Risk", "high"


def _build_header_status_map(header_results):
    return {result["header"]: result["status"] for result in header_results}


def _build_port_status_map(port_results):
    port_statuses = {}
    for result in port_results:
        port_statuses[int(result["port"])] = result["status"]
    return port_statuses


def _penalty_for_vulnerability(vulnerability):
    name = vulnerability["name"]
    if name in VULNERABILITY_PENALTIES:
        return VULNERABILITY_PENALTIES[name]

    return SEVERITY_PENALTIES.get(vulnerability["severity"], 5)


def calculate_security_overview(header_results, port_results, vulnerability_results=None):
    score = 100
    findings = []
    vulnerability_results = vulnerability_results or []

    header_statuses = _build_header_status_map(header_results)
    port_statuses = _build_port_status_map(port_results)

    for header_name, penalty in HEADER_PENALTIES.items():
        if header_statuses.get(header_name) == "Missing":
            score -= penalty
            findings.append(
                {
                    "category": "Header",
                    "title": f"Missing {header_name}",
                    "penalty": penalty,
                }
            )

    if port_statuses.get(21) == "Open":
        score -= PORT_PENALTIES[21]
        findings.append(
            {
                "category": "Port",
                "title": "Open FTP service on port 21",
                "penalty": PORT_PENALTIES[21],
            }
        )

    if port_statuses.get(3306) == "Open":
        score -= PORT_PENALTIES[3306]
        findings.append(
            {
                "category": "Port",
                "title": "Open MySQL service on port 3306",
                "penalty": PORT_PENALTIES[3306],
            }
        )

    if port_statuses.get(80) == "Open" and port_statuses.get(443) != "Open":
        score -= 15
        findings.append(
            {
                "category": "Port",
                "title": "HTTP is open without HTTPS",
                "penalty": 15,
            }
        )

    if port_statuses.get(8080) == "Open":
        score -= PORT_PENALTIES[8080]
        findings.append(
            {
                "category": "Port",
                "title": "Open alternative HTTP service on port 8080",
                "penalty": PORT_PENALTIES[8080],
            }
        )

    for vulnerability in vulnerability_results:
        penalty = _penalty_for_vulnerability(vulnerability)
        score -= penalty
        findings.append(
            {
                "category": "Vulnerability",
                "title": vulnerability["name"],
                "penalty": penalty,
            }
        )

    score = max(score, 0)
    severity, severity_class = _determine_severity(score)

    return {
        "score": score,
        "severity": severity,
        "severity_class": severity_class,
        "findings_count": len(findings),
        "findings": findings,
    }
