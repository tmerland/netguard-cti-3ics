"""Pôle 3 — Algorithme de matching hybride 3 niveaux (CPE, Produit/Version, Bannière)."""

from __future__ import annotations

import re
from typing import Any

from .cti_collector import CTICollector, OpenCTIConnector

# Table de normalisation des produits détectés par Nmap / bannières TCP vers (vendor, product)
PRODUCT_ALIASES: dict[str, tuple[str, str]] = {
    "apache": ("apache", "http_server"),
    "apache httpd": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "http_server": ("apache", "http_server"),
    "openssh": ("openbsd", "openssh"),
    "sshd": ("openbsd", "openssh"),
    "nginx": ("f5", "nginx"),
    "redis": ("redis", "redis"),
    "redis key-value store": ("redis", "redis"),
    "postgresql": ("postgresql", "postgresql"),
    "postgresql db": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "samba": ("samba", "samba"),
    "samba smbd": ("samba", "samba"),
    "smbd": ("samba", "samba"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "openssl": ("openssl", "openssl"),
    "grafana": ("grafana", "grafana"),
    "sudo": ("sudo_project", "sudo"),
    "sudo-web-admin": ("sudo_project", "sudo"),
}

_VERSION_TOKEN_RE = re.compile(r"(\d+|[a-zA-Z]+)")


def normalize_cpe_23(cpe: str) -> str:
    """Normalise un identifiant CPE 2.2 ou 2.3 vers le format canonique CPE 2.3."""
    val = (cpe or "").strip()
    if not val:
        return ""
    if val.startswith("cpe:/"):
        parts = val[5:].split(":")
        part = parts[0] if len(parts) > 0 and parts[0] else "a"
        vendor = parts[1] if len(parts) > 1 and parts[1] else "*"
        product = parts[2] if len(parts) > 2 and parts[2] else "*"
        version = parts[3] if len(parts) > 3 and parts[3] else "*"
        return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    if val.startswith("cpe:2.3:"):
        segs = val.split(":")
        while len(segs) < 13:
            segs.append("*")
        return ":".join(segs[:13])
    return val


def infer_cpe(service_name: str, product: str, version: str) -> tuple[str | None, float]:
    """Infère un CPE 2.3 probable quand le scanner n'en fournit pas directement."""
    candidates = [product, service_name]
    for cand in candidates:
        key = (cand or "").strip().lower()
        if not key:
            continue
        for alias, (vendor, prod) in PRODUCT_ALIASES.items():
            if alias == key or alias in key:
                ver = version.strip() if version else "*"
                return f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*", 0.85 if version else 0.65
    return None, 0.0


def _tokenize_version(ver: str) -> list[tuple[int, int | str]]:
    """Découpe une chaîne de version ('8.2p1', '1.1.1k', '2.4.49') pour comparaison ordonnée."""
    tokens: list[tuple[int, int | str]] = []
    for raw in _VERSION_TOKEN_RE.findall((ver or "").lower()):
        if raw.isdigit():
            tokens.append((0, int(raw)))
        else:
            # 'p' dans OpenSSH (8.2p1) ou suffixe lettre OpenSSL (1.1.1k)
            tokens.append((1, raw))
    return tokens


def compare_versions(v1: str, v2: str) -> int:
    """Compare deux versions. Retourne -1 si v1 < v2, 0 si égal, 1 si v1 > v2."""
    t1 = _tokenize_version(v1)
    t2 = _tokenize_version(v2)
    max_len = max(len(t1), len(t2))
    for idx in range(max_len):
        a = t1[idx] if idx < len(t1) else (0, 0)
        b = t2[idx] if idx < len(t2) else (0, 0)
        if a[0] == b[0]:
            if a[1] < b[1]:
                return -1
            if a[1] > b[1]:
                return 1
        else:
            # Numérique vs texte : un token texte après un entier (ex. 1.1.1k vs 1.1.1) est > base
            return 1 if a[0] > b[0] else -1
    return 0


def version_in_range(
    detected: str,
    start_inc: str | None = None,
    end_inc: str | None = None,
    end_exc: str | None = None,
) -> bool:
    """Vérifie si la version détectée appartient à l'intervalle vulnérable."""
    if not detected or detected == "*":
        return False
    if start_inc and compare_versions(detected, start_inc) < 0:
        return False
    if end_inc and compare_versions(detected, end_inc) > 0:
        return False
    if end_exc and compare_versions(detected, end_exc) >= 0:
        return False
    return bool(start_inc or end_inc or end_exc)


def _extract_cpe_vendor_product_version(cpe: str) -> tuple[str, str, str]:
    norm = normalize_cpe_23(cpe)
    parts = norm.split(":")
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        return parts[3].lower(), parts[4].lower(), parts[5]
    return "", "", ""


def match_scan_to_cti(
    scan_data: dict[str, Any],
    collector: CTICollector,
    live_cti: bool = False,
) -> list[dict[str, Any]]:
    """Corrèle chaque service détecté avec les CVE CTI selon un pipeline à 3 niveaux."""
    kb_entries = collector.load_local_kb()

    # Si mode live activé, enrichir depuis NVD sur les CPE/mots-clés principaux (max 4 requêtes pour rester rapide)
    merged_cti = list(kb_entries)
    if live_cti:
        seen_cves = {c["cve_id"] for c in merged_cti}
        queried = 0
        for host in scan_data.get("hosts", []):
            for port in host.get("ports", []):
                if queried >= 4:
                    break
                cpe = normalize_cpe_23(port.get("cpe", ""))
                prod = port.get("product", "")
                if cpe and "*" not in cpe.split(":")[5:6]:
                    nvd_res = collector.search_nvd_cves(cpe_name=cpe, live=True)
                    queried += 1
                elif prod:
                    nvd_res = collector.search_nvd_cves(keyword=f"{prod} {port.get('version', '')}".strip(), live=True)
                    queried += 1
                else:
                    nvd_res = []
                for item in nvd_res:
                    if item["cve_id"] not in seen_cves:
                        merged_cti.append(item)
                        seen_cves.add(item["cve_id"])

        opencti = OpenCTIConnector()
        if opencti.is_configured:
            collector.last_status["opencti"] = "connected"

    kev_set = collector.fetch_cisa_kev(live=live_cti)
    epss_map = collector.fetch_epss([c["cve_id"] for c in merged_cti], live=live_cti)

    findings: list[dict[str, Any]] = []
    dedup_keys: set[tuple[str, int, str]] = set()

    for host in scan_data.get("hosts", []):
        host_ip = host.get("ip", "")
        hostname = host.get("hostname", host_ip)
        zone = host.get("zone", "LAN")
        criticality = host.get("criticality", "medium")

        for port_info in host.get("ports", []):
            port_num = int(port_info.get("port", 0))
            proto = port_info.get("protocol", "tcp")
            svc = port_info.get("service", "unknown")
            product = port_info.get("product", "")
            version = port_info.get("version", "")
            banner = " ".join(
                str(x) for x in (port_info.get("banner", ""), port_info.get("extrainfo", ""), product, version) if x
            )
            raw_cpe = normalize_cpe_23(port_info.get("cpe", ""))

            cpe_vendor, cpe_product, cpe_ver = _extract_cpe_vendor_product_version(raw_cpe)
            inferred_cpe = ""
            if not cpe_product:
                inferred_cpe, _ = infer_cpe(svc, product, version)
                if inferred_cpe:
                    cpe_vendor, cpe_product, cpe_ver = _extract_cpe_vendor_product_version(inferred_cpe)

            effective_cpe = raw_cpe or inferred_cpe or ""
            effective_ver = version or (cpe_ver if cpe_ver != "*" else "")

            for cve in merged_cti:
                cve_id = cve["cve_id"]
                cve_vendor = (cve.get("vendor") or "").lower()
                cve_product = (cve.get("product") or "").lower()

                match_level = ""
                confidence = 0.0
                reason = ""

                # Niveau 1 : CPE exact + plage de version
                if raw_cpe and cpe_vendor == cve_vendor and cpe_product == cve_product:
                    if version_in_range(
                        effective_ver,
                        cve.get("version_start_inc"),
                        cve.get("version_end_inc"),
                        cve.get("version_end_exc"),
                    ):
                        match_level = "cpe_exact"
                        confidence = 0.95
                        reason = f"CPE exact ({effective_cpe}) dans la plage vulnérable [{cve.get('version_start_inc') or '*'} .. {cve.get('version_end_inc') or cve.get('version_end_exc') or '*'}]"

                # Niveau 2 : Produit normalisé + plage de version
                if not match_level and cpe_product == cve_product and effective_ver:
                    if version_in_range(
                        effective_ver,
                        cve.get("version_start_inc"),
                        cve.get("version_end_inc"),
                        cve.get("version_end_exc"),
                    ):
                        match_level = "product_version"
                        confidence = 0.85
                        reason = f"Produit normalisé '{cve_product}' v{effective_ver} correspond à la plage vulnérable"

                # Niveau 3 : Heuristique bannière / extrainfo (ex: sudo 1.9.12p1 mentionné dans banner)
                if not match_level and cve_product and cve_product in banner.lower():
                    m_ver = re.search(rf"{re.escape(cve_product)}[ /_-]*v?([0-9]+(?:\.[0-9]+)+(?:[a-z]\d*)?)", banner, re.I)
                    if m_ver and version_in_range(
                        m_ver.group(1),
                        cve.get("version_start_inc"),
                        cve.get("version_end_inc"),
                        cve.get("version_end_exc"),
                    ):
                        match_level = "banner_keyword"
                        confidence = 0.55
                        effective_ver = effective_ver or m_ver.group(1)
                        reason = f"Correspondance bannière/extrainfo ('{cve_product} {m_ver.group(1)}') — vérification manuelle recommandée"

                if not match_level:
                    continue

                dedup_key = (host_ip, port_num, cve_id)
                if dedup_key in dedup_keys:
                    continue
                dedup_keys.add(dedup_key)

                in_kev = bool(cve.get("in_kev")) or (cve_id in kev_set)
                epss_val = float(epss_map.get(cve_id, cve.get("epss", 0.0)))

                findings.append(
                    {
                        "finding_id": f"{host_ip}:{port_num}:{cve_id}",
                        "host_ip": host_ip,
                        "hostname": hostname,
                        "zone": zone,
                        "host_criticality": criticality,
                        "port": port_num,
                        "protocol": proto,
                        "service": svc,
                        "detected_product": product or cve_product,
                        "detected_version": effective_ver or "?",
                        "cpe": effective_cpe,
                        "cve_id": cve_id,
                        "cwe_id": cve.get("cwe_id", "CWE-Unknown"),
                        "cwe_name": cve.get("cwe_name", "Non classifié"),
                        "cvss_v3": float(cve.get("cvss_v3", 5.0)),
                        "cvss_vector": cve.get("cvss_vector", ""),
                        "severity": (cve.get("severity") or "MEDIUM").upper(),
                        "epss": round(epss_val, 4),
                        "in_kev": in_kev,
                        "match_level": match_level,
                        "match_confidence": confidence,
                        "match_reason": reason,
                        "summary": cve.get("summary", ""),
                        "remediation": cve.get("remediation", ""),
                        "references": cve.get("references", []),
                    }
                )

    return findings
