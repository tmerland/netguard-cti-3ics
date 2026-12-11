"""Pôle 4 — Modèle de scoring de risque composite (CVSS + EPSS + KEV + Criticité)."""

from __future__ import annotations

from collections import Counter
from typing import Any

CRITICALITY_WEIGHT: dict[str, float] = {
    "critical": 15.0,
    "high": 11.0,
    "medium": 7.0,
    "low": 3.0,
}


def compute_finding_score(finding: dict[str, Any]) -> tuple[float, str, dict[str, float]]:
    """Calcule un score composite borné [0, 100] et une priorité P0..P4."""
    cvss = max(0.0, min(10.0, float(finding.get("cvss_v3", 0.0))))
    epss = max(0.0, min(1.0, float(finding.get("epss", 0.0))))
    in_kev = bool(finding.get("in_kev", False))
    crit = (finding.get("host_criticality") or "medium").lower()
    zone = (finding.get("zone") or "").lower()

    cvss_pts = (cvss / 10.0) * 45.0
    epss_pts = epss * 20.0
    kev_pts = 20.0 if in_kev else 0.0
    exposure_pts = CRITICALITY_WEIGHT.get(crit, 7.0)
    if zone == "dmz" and exposure_pts < 15.0:
        exposure_pts = min(15.0, exposure_pts + 2.0)

    total = round(min(100.0, max(0.0, cvss_pts + epss_pts + kev_pts + exposure_pts)), 1)

    if total >= 85.0 or (in_kev and cvss >= 7.0):
        priority = "P0"
    elif total >= 70.0:
        priority = "P1"
    elif total >= 50.0:
        priority = "P2"
    elif total >= 30.0:
        priority = "P3"
    else:
        priority = "P4"

    breakdown = {
        "cvss_pts": round(cvss_pts, 1),
        "epss_pts": round(epss_pts, 1),
        "kev_pts": round(kev_pts, 1),
        "exposure_pts": round(exposure_pts, 1),
    }
    return total, priority, breakdown


def _posture_grade(posture_score: float) -> str:
    if posture_score >= 90:
        return "A"
    if posture_score >= 75:
        return "B"
    if posture_score >= 60:
        return "C"
    if posture_score >= 40:
        return "D"
    if posture_score >= 25:
        return "E"
    return "F"


def score_and_aggregate(scan_data: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Enrichit chaque vulnérabilité avec son score, calcule le risque par hôte et le score global."""
    scored_findings: list[dict[str, Any]] = []
    for item in findings:
        enriched = dict(item)
        score, priority, breakdown = compute_finding_score(enriched)
        enriched["risk_score"] = score
        enriched["priority"] = priority
        enriched["score_breakdown"] = breakdown
        scored_findings.append(enriched)

    scored_findings.sort(key=lambda f: (-f["risk_score"], -f["cvss_v3"], f["host_ip"], f["cve_id"]))

    by_host: dict[str, list[dict[str, Any]]] = {}
    for f in scored_findings:
        by_host.setdefault(f["host_ip"], []).append(f)

    hosts_enriched: list[dict[str, Any]] = []
    total_ports = 0
    for host in scan_data.get("hosts", []):
        ip = host["ip"]
        h_findings = by_host.get(ip, [])
        total_ports += len(host.get("ports", []))

        max_score = max((f["risk_score"] for f in h_findings), default=0.0)
        kev_count = sum(1 for f in h_findings if f["in_kev"])
        # Bonus de densité si plusieurs failles distinctes sur le même hôte
        density_bonus = min(10.0, max(0, len(h_findings) - 1) * 2.5)
        host_risk = round(min(100.0, max_score + (density_bonus if h_findings else 0.0)), 1)

        if host_risk >= 85 or kev_count > 0:
            risk_level = "CRITICAL" if host_risk >= 80 else "HIGH"
        elif host_risk >= 65:
            risk_level = "HIGH"
        elif host_risk >= 40:
            risk_level = "MEDIUM"
        elif host_risk > 0:
            risk_level = "LOW"
        else:
            risk_level = "SAFE"

        h_copy = dict(host)
        h_copy["vuln_count"] = len(h_findings)
        h_copy["kev_count"] = kev_count
        h_copy["p0_count"] = sum(1 for f in h_findings if f["priority"] == "P0")
        h_copy["host_risk_score"] = host_risk
        h_copy["risk_level"] = risk_level
        h_copy["top_cve"] = h_findings[0]["cve_id"] if h_findings else None
        hosts_enriched.append(h_copy)

    hosts_enriched.sort(key=lambda h: (-h["host_risk_score"], -h["vuln_count"], h["ip"]))

    severity_counts = Counter(f["severity"] for f in scored_findings)
    priority_counts = Counter(f["priority"] for f in scored_findings)
    cwe_counts = Counter((f["cwe_id"], f["cwe_name"]) for f in scored_findings)
    match_counts = Counter(f["match_level"] for f in scored_findings)

    # Calcul du score de posture globale (100 = parfaitement sain, 0 = compromis)
    if not hosts_enriched:
        posture_score = 100.0
    else:
        avg_host_risk = sum(h["host_risk_score"] for h in hosts_enriched) / len(hosts_enriched)
        kev_penalty = min(20.0, sum(1 for f in scored_findings if f["in_kev"]) * 3.0)
        posture_score = round(max(5.0, 100.0 - avg_host_risk * 0.85 - kev_penalty), 1)

    remediation_plan: list[dict[str, Any]] = []
    seen_rem: set[tuple[str, str]] = set()
    for f in scored_findings:
        key = (f["cve_id"], f["detected_product"])
        if key in seen_rem:
            continue
        seen_rem.add(key)
        affected_hosts = sorted({x["hostname"] for x in scored_findings if x["cve_id"] == f["cve_id"]})
        remediation_plan.append(
            {
                "priority": f["priority"],
                "cve_id": f["cve_id"],
                "risk_score": f["risk_score"],
                "in_kev": f["in_kev"],
                "product": f["detected_product"],
                "affected_hosts": affected_hosts,
                "action": f["remediation"],
            }
        )

    return {
        "scan_meta": {
            "scan_id": scan_data.get("scan_id", "unknown"),
            "target": scan_data.get("target", ""),
            "scanner": scan_data.get("scanner", ""),
            "scan_profile": scan_data.get("scan_profile", ""),
            "timestamp": scan_data.get("timestamp", ""),
        },
        "summary": {
            "total_hosts": len(hosts_enriched),
            "total_ports": total_ports,
            "total_findings": len(scored_findings),
            "kev_findings": sum(1 for f in scored_findings if f["in_kev"]),
            "p0_findings": priority_counts.get("P0", 0),
            "p1_findings": priority_counts.get("P1", 0),
            "posture_score": posture_score,
            "posture_grade": _posture_grade(posture_score),
            "severity_distribution": {
                "CRITICAL": severity_counts.get("CRITICAL", 0),
                "HIGH": severity_counts.get("HIGH", 0),
                "MEDIUM": severity_counts.get("MEDIUM", 0),
                "LOW": severity_counts.get("LOW", 0),
            },
            "priority_distribution": {
                p: priority_counts.get(p, 0) for p in ("P0", "P1", "P2", "P3", "P4")
            },
            "match_distribution": {
                "cpe_exact": match_counts.get("cpe_exact", 0),
                "product_version": match_counts.get("product_version", 0),
                "banner_keyword": match_counts.get("banner_keyword", 0),
            },
            "top_cwes": [
                {"cwe_id": cid, "cwe_name": cname, "count": cnt}
                for (cid, cname), cnt in cwe_counts.most_common(6)
            ],
        },
        "hosts": hosts_enriched,
        "findings": scored_findings,
        "remediation_plan": remediation_plan[:12],
    }
