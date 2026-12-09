def _finding(scanner, title, severity, description, remediation):
    return {
        "scanner": scanner,
        "title": str(title or "Unknown finding"),
        "severity": str(severity or "LOW").upper(),
        "description": str(description or ""),
        "remediation": str(remediation or "Review and apply vendor guidance."),
    }


def normalize_sonarqube(report):
    if not isinstance(report, dict):
        return []
    severity_map = {"BLOCKER": "CRITICAL", "CRITICAL": "CRITICAL", "MAJOR": "HIGH",
                    "MINOR": "MEDIUM", "INFO": "LOW"}
    return [
        _finding(
            "SonarQube",
            item.get("rule"),
            severity_map.get(str(item.get("severity", "")).upper(), "MEDIUM"),
            item.get("message"),
            "Fix the source issue identified at "
            f"{item.get('component', 'unknown source')}",
        )
        for item in report.get("issues", [])
    ]


def normalize_trivy(report):
    if not isinstance(report, dict):
        return []
    findings = []
    for result in report.get("Results", []):
        for vulnerability in result.get("Vulnerabilities", []) or []:
            findings.append(_finding(
                "Trivy",
                vulnerability.get("VulnerabilityID"),
                vulnerability.get("Severity"),
                vulnerability.get("Description"),
                vulnerability.get("FixedVersion")
                and f"Upgrade to fixed version {vulnerability['FixedVersion']}."
                or "Upgrade the affected package or use a patched alternative.",
            ))
    return findings


def normalize_zap(report):
    if not isinstance(report, dict):
        return []
    findings = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            risk_code = str(alert.get("riskcode", "0"))
            severity = {"3": "HIGH", "2": "MEDIUM", "1": "LOW"}.get(risk_code, "LOW")
            findings.append(_finding(
                "OWASP ZAP",
                alert.get("name"),
                severity,
                alert.get("desc"),
                alert.get("solution"),
            ))
    return findings

