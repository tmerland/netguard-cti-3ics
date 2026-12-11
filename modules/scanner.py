"""Pôle 1 — Scan réseau, parsing Nmap XML et cartographie d'actifs."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
from typing import Any
import xml.etree.ElementTree as ET

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEMO_SCAN_PATH = DATA_DIR / "demo_scan.json"

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

DEFAULT_TCP_PORTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "vsftpd"),
    22: ("ssh", "OpenSSH"),
    23: ("telnet", "telnetd"),
    25: ("smtp", "Postfix"),
    53: ("domain", "BIND"),
    80: ("http", "HTTP Server"),
    110: ("pop3", "Dovecot"),
    139: ("netbios-ssn", "Samba"),
    143: ("imap", "Dovecot"),
    443: ("https", "TLS/HTTPS"),
    445: ("microsoft-ds", "Samba"),
    3000: ("http", "Grafana/Web"),
    3306: ("mysql", "MySQL"),
    5055: ("http", "Web App"),
    5432: ("postgresql", "PostgreSQL"),
    6379: ("redis", "Redis"),
    8000: ("http", "HTTP Alt"),
    8080: ("http-proxy", "HTTP Proxy"),
    8443: ("https-alt", "HTTPS Alt"),
    9090: ("http", "Admin Web"),
}


def is_nmap_available() -> bool:
    """Retourne True si le binaire nmap est accessible dans le PATH."""
    return shutil.which("nmap") is not None


def validate_target(target: str) -> str:
    """Valide strictement une cible réseau (IPv4, CIDR /24..32 ou hostname simple).

    Lève ValueError sur toute entrée contenant des caractères shell ou CIDR trop large.
    """
    cleaned = (target or "").strip()
    if not cleaned or len(cleaned) > 253:
        raise ValueError("Cible invalide : chaîne vide ou trop longue.")

    # Vérifie d'abord IPv4 simple ou CIDR restreint (/24 à /32)
    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Plage CIDR invalide : {cleaned}") from exc
        if net.version != 4 or net.prefixlen < 24:
            raise ValueError("Seules les plages IPv4 /24 à /32 sont autorisées pour le scan.")
        return str(net)

    try:
        ip = ipaddress.ip_address(cleaned)
        if ip.version != 4:
            raise ValueError("Seules les adresses IPv4 sont supportées.")
        return str(ip)
    except ValueError:
        pass

    if not _HOSTNAME_RE.match(cleaned):
        raise ValueError(
            "Cible refusée : seuls une IPv4, un CIDR /24..32 ou un nom d'hôte alphanumérique simple sont autorisés."
        )
    return cleaned


def _normalize_cpe_string(raw_cpe: str) -> str:
    """Convertit un CPE 2.2 (cpe:/a:vendor:product:ver) en CPE 2.3 si nécessaire."""
    cpe = (raw_cpe or "").strip()
    if not cpe:
        return ""
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
        while len(parts) < 13:
            parts.append("*")
        return ":".join(parts[:13])
    if cpe.startswith("cpe:/"):
        body = cpe[5:]
        segs = body.split(":")
        part = segs[0] if len(segs) > 0 and segs[0] else "a"
        vendor = segs[1] if len(segs) > 1 and segs[1] else "*"
        product = segs[2] if len(segs) > 2 and segs[2] else "*"
        version = segs[3] if len(segs) > 3 and segs[3] else "*"
        return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    return cpe


def _infer_zone_and_criticality(ip: str, hostname: str, ports: list[dict[str, Any]]) -> tuple[str, str]:
    host_l = (hostname or "").lower()
    port_nums = {p["port"] for p in ports}
    if any(k in host_l for k in ("gw", "fw", "firewall", "router", "bastion")):
        return "Infra", "critical"
    if any(k in host_l for k in ("db", "sql", "postgres", "mysql", "nas", "files")):
        return "Serveurs", "critical"
    if any(k in host_l for k in ("web", "dmz", "api", "proxy")) or 80 in port_nums or 443 in port_nums:
        return "DMZ", "high"
    if ip.startswith("127.") or "localhost" in host_l:
        return "Localhost", "medium"
    return "Serveurs" if len(port_nums) >= 2 else "Postes", "medium"


def parse_nmap_xml(xml_content: str) -> dict[str, Any]:
    """Parse un export XML Nmap (-oX) avec xml.etree.ElementTree."""
    if not xml_content or not xml_content.strip():
        raise ValueError("Le contenu XML Nmap est vide.")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise ValueError(f"XML Nmap invalide : {exc}") from exc

    if root.tag != "nmaprun":
        raise ValueError("Document XML non reconnu : racine <nmaprun> attendue.")

    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "up") if status_el is not None else "up"
        if state != "up":
            continue

        ip = ""
        mac = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip:
                ip = addr_el.attrib.get("addr", "")
            elif atype == "mac":
                mac = addr_el.attrib.get("addr", "")

        if not ip:
            continue

        hostname = ip
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None and hn_el.attrib.get("name"):
                hostname = hn_el.attrib["name"]

        os_name = "Unknown"
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None and osmatch.attrib.get("name"):
                os_name = osmatch.attrib["name"]

        ports_list: list[dict[str, Any]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                st_el = port_el.find("state")
                if st_el is None or st_el.attrib.get("state") != "open":
                    continue
                port_num = int(port_el.attrib.get("portid", "0"))
                proto = port_el.attrib.get("protocol", "tcp")
                svc_el = port_el.find("service")
                svc_name = "unknown"
                product = ""
                version = ""
                extrainfo = ""
                cpe = ""
                if svc_el is not None:
                    svc_name = svc_el.attrib.get("name", "unknown")
                    product = svc_el.attrib.get("product", "")
                    version = svc_el.attrib.get("version", "")
                    extrainfo = svc_el.attrib.get("extrainfo", "")
                    cpe_el = svc_el.find("cpe")
                    if cpe_el is not None and cpe_el.text:
                        cpe = _normalize_cpe_string(cpe_el.text)

                banner = " ".join(part for part in (product, version, extrainfo) if part).strip()
                ports_list.append(
                    {
                        "port": port_num,
                        "protocol": proto,
                        "state": "open",
                        "service": svc_name,
                        "product": product,
                        "version": version,
                        "extrainfo": extrainfo,
                        "banner": banner,
                        "cpe": cpe,
                    }
                )

        zone, criticality = _infer_zone_and_criticality(ip, hostname, ports_list)
        hosts.append(
            {
                "ip": ip,
                "hostname": hostname,
                "mac": mac,
                "os": os_name,
                "zone": zone,
                "criticality": criticality,
                "status": "up",
                "ports": ports_list,
            }
        )

    return {
        "scan_id": f"nmap-import-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "target": root.attrib.get("args", "nmap-xml-import"),
        "scanner": "nmap-xml",
        "scan_profile": "imported-xml",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hosts": hosts,
    }


def run_nmap_scan(target: str, profile: str = "quick") -> dict[str, Any]:
    """Exécute Nmap en mode -sV -oX - sans shell=True après validation stricte."""
    safe_target = validate_target(target)
    if not is_nmap_available():
        raise RuntimeError("Nmap n'est pas installé sur cette machine (utilisez le mode TCP fallback ou import XML).")

    cmd = ["nmap", "-sV", "--version-light", "-oX", "-"]
    if profile == "quick":
        cmd.extend(["-F", "-T4"])
    elif profile == "standard":
        cmd.extend(["--top-ports", "200", "-T4"])
    else:
        cmd.extend(["-F"])
    cmd.append(safe_target)

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90, check=False, shell=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"Échec Nmap (code {proc.returncode}) : {proc.stderr.strip()}")

    parsed = parse_nmap_xml(proc.stdout)
    parsed["target"] = safe_target
    parsed["scanner"] = "nmap"
    parsed["scan_profile"] = profile
    return parsed


def _parse_banner(banner: str, fallback_service: str, fallback_product: str) -> tuple[str, str]:
    text = (banner or "").strip()
    if not text:
        return fallback_product, ""

    patterns = [
        (r"SSH-[\d.]+-OpenSSH[_/ ]([0-9]+(?:\.[0-9]+)*(?:p\d+)?)", "OpenSSH"),
        (r"Apache/([0-9]+\.[0-9]+\.[0-9]+)", "Apache httpd"),
        (r"nginx/([0-9]+\.[0-9]+\.[0-9]+)", "nginx"),
        (r"vsFTPd\s+([0-9]+\.[0-9]+\.[0-9]+)", "vsftpd"),
        (r"Redis.*v=([0-9]+\.[0-9]+\.[0-9]+)", "Redis"),
        (r"PostgreSQL\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "PostgreSQL"),
    ]
    for pat, prod in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return prod, m.group(1)

    if fallback_service in ("http", "https", "http-proxy"):
        m_srv = re.search(r"Server:\s*([^\r\n]+)", text, re.IGNORECASE)
        if m_srv:
            srv_line = m_srv.group(1).strip()
            parts = srv_line.split("/", 1)
            if len(parts) == 2:
                ver_match = re.match(r"([0-9]+(?:\.[0-9]+)+)", parts[1])
                return parts[0].strip(), ver_match.group(1) if ver_match else ""
            return srv_line, ""
    return fallback_product, ""


def _probe_tcp_port(ip: str, port: int, timeout: float = 0.6) -> dict[str, Any] | None:
    svc, default_prod = DEFAULT_TCP_PORTS.get(port, ("unknown", ""))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((ip, port)) != 0:
            return None
        banner = ""
        try:
            if port in (80, 3000, 5055, 8000, 8080, 9090):
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii", errors="ignore"))
            elif port == 6379:
                sock.sendall(b"INFO server\r\n")
            raw = sock.recv(1024)
            banner = raw.decode("utf-8", errors="ignore").strip()
        except OSError:
            banner = ""

        product, version = _parse_banner(banner, svc, default_prod)
        first_line = banner.splitlines()[0][:120] if banner else ""
        return {
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": svc,
            "product": product,
            "version": version,
            "extrainfo": "TCP fallback banner probe",
            "banner": first_line,
            "cpe": "",
        }
    except OSError:
        return None
    finally:
        sock.close()


def run_tcp_fallback_scan(target: str, ports: list[int] | None = None) -> dict[str, Any]:
    """Scan TCP concurrent pure stdlib (sans Nmap ni privilèges root)."""
    safe_target = validate_target(target)
    port_list = ports or list(DEFAULT_TCP_PORTS.keys())

    # Résolution des IPs (CIDR limité à 32 hôtes max en fallback rapide)
    ips: list[str] = []
    if "/" in safe_target:
        net = ipaddress.ip_network(safe_target, strict=False)
        ips = [str(ip) for ip in list(net.hosts())[:32]]
    else:
        try:
            ips = [str(ipaddress.ip_address(safe_target))]
        except ValueError:
            ips = [socket.gethostbyname(safe_target)]

    hosts: list[dict[str, Any]] = []
    for ip in ips:
        open_ports: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = {pool.submit(_probe_tcp_port, ip, p): p for p in port_list}
            for fut in as_completed(futures):
                res = fut.result()
                if res is not None:
                    open_ports.append(res)

        if open_ports or len(ips) == 1:
            open_ports.sort(key=lambda x: x["port"])
            try:
                resolved_name = socket.gethostbyaddr(ip)[0]
            except OSError:
                resolved_name = safe_target if len(ips) == 1 else ip
            zone, criticality = _infer_zone_and_criticality(ip, resolved_name, open_ports)
            hosts.append(
                {
                    "ip": ip,
                    "hostname": resolved_name,
                    "mac": "",
                    "os": "Détection OS limitée (mode TCP sans Nmap)",
                    "zone": zone,
                    "criticality": criticality,
                    "status": "up",
                    "ports": open_ports,
                }
            )

    return {
        "scan_id": f"tcp-fallback-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "target": safe_target,
        "scanner": "tcp-fallback",
        "scan_profile": "connect-banner-grab",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hosts": hosts,
    }


def load_demo_scan() -> dict[str, Any]:
    """Charge le scénario de lab 3ICS pré-enregistré."""
    with DEMO_SCAN_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def get_sample_nmap_xml() -> str:
    """Retourne un petit XML Nmap réaliste pour tester l'import XML en un clic."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX lab-sample.xml 10.10.20.10 10.10.20.40" start="1765445400">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="10.10.20.10" addrtype="ipv4"/>
    <address addr="00:50:56:A1:10:02" addrtype="mac"/>
    <hostnames><hostname name="web-dmz-01.lab.3ics" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49" extrainfo="(Ubuntu)">
          <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.3p1">
          <cpe>cpe:/a:openbsd:openssh:9.3p1</cpe>
        </service>
      </port>
    </ports>
    <os><osmatch name="Ubuntu 22.04 LTS (Linux 5.15)" accuracy="98"/></os>
  </host>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="10.10.20.40" addrtype="ipv4"/>
    <hostnames><hostname name="nas-files-01.lab.3ics" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Samba smbd" version="4.5.9">
          <cpe>cpe:/a:samba:samba:4.5.9</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="21">
        <state state="open" reason="syn-ack"/>
        <service name="ftp" product="vsftpd" version="2.3.4">
          <cpe>cpe:/a:vsftpd_project:vsftpd:2.3.4</cpe>
        </service>
      </port>
    </ports>
    <os><osmatch name="Ubuntu 20.04 LTS" accuracy="95"/></os>
  </host>
</nmaprun>
"""
