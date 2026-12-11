window.NETGUARD_DEMO_FALLBACK = {
  "scan_meta": {
    "scan_id": "demo-3ics-lab-2026",
    "target": "10.10.20.0/24",
    "scanner": "nmap-demo-lab",
    "scan_profile": "service-version-discovery",
    "timestamp": "2026-12-11T10:30:00Z"
  },
  "summary": {
    "total_hosts": 7,
    "total_ports": 15,
    "total_findings": 23,
    "kev_findings": 7,
    "p0_findings": 7,
    "p1_findings": 5,
    "posture_score": 5.0,
    "posture_grade": "F",
    "severity_distribution": {
      "CRITICAL": 8,
      "HIGH": 14,
      "MEDIUM": 1,
      "LOW": 0
    },
    "priority_distribution": {
      "P0": 7,
      "P1": 5,
      "P2": 8,
      "P3": 3,
      "P4": 0
    },
    "match_distribution": {
      "cpe_exact": 22,
      "product_version": 1,
      "banner_keyword": 0
    },
    "top_cwes": [
      {
        "cwe_id": "CWE-94",
        "cwe_name": "Code Injection",
        "count": 4
      },
      {
        "cwe_id": "CWE-362",
        "cwe_name": "Race Condition (regreSSHion)",
        "count": 3
      },
      {
        "cwe_id": "CWE-400",
        "cwe_name": "HTTP/2 Rapid Reset DoS",
        "count": 2
      },
      {
        "cwe_id": "CWE-193",
        "cwe_name": "Off-by-one Error",
        "count": 2
      },
      {
        "cwe_id": "CWE-269",
        "cwe_name": "Improper Privilege Management",
        "count": 2
      },
      {
        "cwe_id": "CWE-22",
        "cwe_name": "Path Traversal / RCE",
        "count": 1
      }
    ]
  },
  "hosts": [
    {
      "ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "mac": "00:50:56:a1:10:02",
      "os": "Ubuntu 22.04 LTS (Linux 5.15)",
      "zone": "DMZ",
      "criticality": "critical",
      "status": "up",
      "ports": [
        {
          "port": 80,
          "protocol": "tcp",
          "state": "open",
          "service": "http",
          "product": "Apache httpd",
          "version": "2.4.49",
          "extrainfo": "(Ubuntu)",
          "banner": "Apache/2.4.49 (Ubuntu)",
          "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        },
        {
          "port": 443,
          "protocol": "tcp",
          "state": "open",
          "service": "https",
          "product": "OpenSSL",
          "version": "1.1.1k",
          "extrainfo": "TLS termination",
          "banner": "OpenSSL/1.1.1k",
          "cpe": "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"
        },
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "9.3p1",
          "extrainfo": "Ubuntu",
          "banner": "SSH-2.0-OpenSSH_9.3p1",
          "cpe": "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 5,
      "kev_count": 2,
      "p0_count": 2,
      "host_risk_score": 100.0,
      "risk_level": "CRITICAL",
      "top_cve": "CVE-2021-42013"
    },
    {
      "ip": "10.10.20.20",
      "hostname": "app-api-02.lab.3ics",
      "mac": "00:50:56:a1:20:03",
      "os": "Debian 12 (Bookworm)",
      "zone": "DMZ",
      "criticality": "high",
      "status": "up",
      "ports": [
        {
          "port": 8080,
          "protocol": "tcp",
          "state": "open",
          "service": "http-proxy",
          "product": "nginx",
          "version": "1.18.0",
          "extrainfo": "HTTP/2 enabled",
          "banner": "nginx/1.18.0",
          "cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
        },
        {
          "port": 6379,
          "protocol": "tcp",
          "state": "open",
          "service": "redis",
          "product": "Redis key-value store",
          "version": "6.0.16",
          "extrainfo": "Debian package",
          "banner": "Redis server v=6.0.16",
          "cpe": "cpe:2.3:a:redis:redis:6.0.16:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 3,
      "kev_count": 2,
      "p0_count": 2,
      "host_risk_score": 100.0,
      "risk_level": "CRITICAL",
      "top_cve": "CVE-2022-0543"
    },
    {
      "ip": "10.10.20.40",
      "hostname": "nas-files-01.lab.3ics",
      "mac": "00:50:56:a1:40:05",
      "os": "Ubuntu 20.04 LTS",
      "zone": "Serveurs",
      "criticality": "high",
      "status": "up",
      "ports": [
        {
          "port": 445,
          "protocol": "tcp",
          "state": "open",
          "service": "microsoft-ds",
          "product": "Samba smbd",
          "version": "4.5.9",
          "extrainfo": "workgroup: 3ICS",
          "banner": "Samba 4.5.9",
          "cpe": "cpe:2.3:a:samba:samba:4.5.9:*:*:*:*:*:*:*"
        },
        {
          "port": 21,
          "protocol": "tcp",
          "state": "open",
          "service": "ftp",
          "product": "vsftpd",
          "version": "2.3.4",
          "extrainfo": "Anonymous FTP allowed",
          "banner": "220 (vsFTPd 2.3.4)",
          "cpe": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 2,
      "kev_count": 1,
      "p0_count": 1,
      "host_risk_score": 97.0,
      "risk_level": "CRITICAL",
      "top_cve": "CVE-2017-7494"
    },
    {
      "ip": "10.10.20.1",
      "hostname": "gw-firewall.lab.3ics",
      "mac": "00:50:56:a1:01:01",
      "os": "pfSense / FreeBSD 14.0",
      "zone": "Infra",
      "criticality": "critical",
      "status": "up",
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.9p1",
          "extrainfo": "protocol 2.0",
          "banner": "SSH-2.0-OpenSSH_8.9p1",
          "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
        },
        {
          "port": 443,
          "protocol": "tcp",
          "state": "open",
          "service": "https",
          "product": "nginx",
          "version": "1.20.0",
          "extrainfo": "TLSv1.3",
          "banner": "nginx/1.20.0",
          "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 4,
      "kev_count": 1,
      "p0_count": 1,
      "host_risk_score": 95.1,
      "risk_level": "CRITICAL",
      "top_cve": "CVE-2023-44487"
    },
    {
      "ip": "10.10.20.105",
      "hostname": "workstation-admin.lab.3ics",
      "mac": "00:50:56:a1:99:07",
      "os": "Ubuntu 24.04 Desktop",
      "zone": "Postes",
      "criticality": "medium",
      "status": "up",
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "9.6p1",
          "extrainfo": "Ubuntu",
          "banner": "SSH-2.0-OpenSSH_9.6p1",
          "cpe": "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"
        },
        {
          "port": 3000,
          "protocol": "tcp",
          "state": "open",
          "service": "http",
          "product": "Grafana",
          "version": "8.2.0",
          "extrainfo": "Monitoring UI",
          "banner": "Grafana v8.2.0",
          "cpe": "cpe:2.3:a:grafana:grafana:8.2.0:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 2,
      "kev_count": 1,
      "p0_count": 1,
      "host_risk_score": 82.7,
      "risk_level": "CRITICAL",
      "top_cve": "CVE-2021-43798"
    },
    {
      "ip": "10.10.20.30",
      "hostname": "db-core-01.lab.3ics",
      "mac": "00:50:56:a1:30:04",
      "os": "Debian 12 (Bookworm)",
      "zone": "Serveurs",
      "criticality": "critical",
      "status": "up",
      "ports": [
        {
          "port": 5432,
          "protocol": "tcp",
          "state": "open",
          "service": "postgresql",
          "product": "PostgreSQL DB",
          "version": "14.5",
          "extrainfo": "9.6 or later",
          "banner": "PostgreSQL 14.5",
          "cpe": "cpe:2.3:a:postgresql:postgresql:14.5:*:*:*:*:*:*:*"
        },
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.4p1",
          "extrainfo": "Debian",
          "banner": "SSH-2.0-OpenSSH_8.4p1",
          "cpe": "cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*"
        }
      ],
      "vuln_count": 4,
      "kev_count": 0,
      "p0_count": 0,
      "host_risk_score": 79.4,
      "risk_level": "HIGH",
      "top_cve": "CVE-2023-38408"
    },
    {
      "ip": "10.10.20.50",
      "hostname": "bastion-ssh.lab.3ics",
      "mac": "00:50:56:a1:50:06",
      "os": "Debian 11 (Bullseye)",
      "zone": "Infra",
      "criticality": "critical",
      "status": "up",
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.2p1",
          "extrainfo": "Ubuntu 4ubuntu0.5",
          "banner": "SSH-2.0-OpenSSH_8.2p1",
          "cpe": "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"
        },
        {
          "port": 9090,
          "protocol": "tcp",
          "state": "open",
          "service": "http",
          "product": "sudo-web-admin",
          "version": "1.9.12",
          "extrainfo": "sudo 1.9.12p1 local agent",
          "banner": "Admin Proxy (sudo 1.9.12p1)",
          "cpe": ""
        }
      ],
      "vuln_count": 3,
      "kev_count": 0,
      "p0_count": 0,
      "host_risk_score": 76.9,
      "risk_level": "HIGH",
      "top_cve": "CVE-2023-38408"
    }
  ],
  "findings": [
    {
      "finding_id": "10.10.20.10:80:CVE-2021-42013",
      "host_ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "critical",
      "port": 80,
      "protocol": "tcp",
      "service": "http",
      "detected_product": "Apache httpd",
      "detected_version": "2.4.49",
      "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-42013",
      "cwe_id": "CWE-22",
      "cwe_name": "Path Traversal / RCE",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.975,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*) dans la plage vulnérable [2.4.49 .. 2.4.50]",
      "summary": "Contournement du correctif de CVE-2021-41773 dans Apache HTTP Server 2.4.49 et 2.4.50 menant à une exécution de code à distance non authentifiée.",
      "remediation": "Mettre à jour vers Apache HTTP Server 2.4.51 ou supérieur et désactiver les scripts CGI non nécessaires.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-42013"
      ],
      "risk_score": 98.6,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 19.5,
        "kev_pts": 20.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.20:6379:CVE-2022-0543",
      "host_ip": "10.10.20.20",
      "hostname": "app-api-02.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "high",
      "port": 6379,
      "protocol": "tcp",
      "service": "redis",
      "detected_product": "Redis key-value store",
      "detected_version": "6.0.16",
      "cpe": "cpe:2.3:a:redis:redis:6.0.16:*:*:*:*:*:*:*",
      "cve_id": "CVE-2022-0543",
      "cwe_id": "CWE-862",
      "cwe_name": "Lua Sandbox Escape",
      "cvss_v3": 10.0,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.971,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:redis:redis:6.0.16:*:*:*:*:*:*:*) dans la plage vulnérable [5.0.0 .. 6.2.7]",
      "summary": "Évasion de la sandbox Lua sur paquets Redis Debian/Ubuntu permettant l'exécution de code arbitraire à distance via eval.",
      "remediation": "Appliquer le patch Redis >= 6.2.7, restreindre l'écoute à 127.0.0.1/VLAN privé et exiger ACL + mot de passe.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2022-0543"
      ],
      "risk_score": 97.4,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 45.0,
        "epss_pts": 19.4,
        "kev_pts": 20.0,
        "exposure_pts": 13.0
      }
    },
    {
      "finding_id": "10.10.20.40:445:CVE-2017-7494",
      "host_ip": "10.10.20.40",
      "hostname": "nas-files-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "high",
      "port": 445,
      "protocol": "tcp",
      "service": "microsoft-ds",
      "detected_product": "Samba smbd",
      "detected_version": "4.5.9",
      "cpe": "cpe:2.3:a:samba:samba:4.5.9:*:*:*:*:*:*:*",
      "cve_id": "CVE-2017-7494",
      "cwe_id": "CWE-426",
      "cwe_name": "Untrusted Search Path (SambaCry)",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.968,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:samba:samba:4.5.9:*:*:*:*:*:*:*) dans la plage vulnérable [3.5.0 .. 4.6.4]",
      "summary": "Vulnérabilité SambaCry permettant à un client ayant accès en écriture sur un partage de charger une bibliothèque partagée sur le serveur.",
      "remediation": "Mettre à jour Samba vers >= 4.6.4 (ou >= 4.19 LTS) et désactiver SMBv1 / nt pipe support = no.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2017-7494"
      ],
      "risk_score": 94.5,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 19.4,
        "kev_pts": 20.0,
        "exposure_pts": 11.0
      }
    },
    {
      "finding_id": "10.10.20.10:80:CVE-2021-41773",
      "host_ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "critical",
      "port": 80,
      "protocol": "tcp",
      "service": "http",
      "detected_product": "Apache httpd",
      "detected_version": "2.4.49",
      "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-41773",
      "cwe_id": "CWE-22",
      "cwe_name": "Path Traversal",
      "cvss_v3": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      "severity": "HIGH",
      "epss": 0.974,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*) dans la plage vulnérable [2.4.49 .. 2.4.49]",
      "summary": "Faille de traversée de chemin dans Apache HTTP Server 2.4.49 permettant la lecture de fichiers arbitraires et l'exécution de code à distance si mod_cgi est activé.",
      "remediation": "Mettre à jour Apache HTTP Server vers >= 2.4.51 immédiatement et vérifier la directive Require all denied.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
      ],
      "risk_score": 88.2,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 33.8,
        "epss_pts": 19.5,
        "kev_pts": 20.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.1:443:CVE-2023-44487",
      "host_ip": "10.10.20.1",
      "hostname": "gw-firewall.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 443,
      "protocol": "tcp",
      "service": "https",
      "detected_product": "nginx",
      "detected_version": "1.20.0",
      "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-44487",
      "cwe_id": "CWE-400",
      "cwe_name": "HTTP/2 Rapid Reset DoS",
      "cvss_v3": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "severity": "HIGH",
      "epss": 0.941,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*) dans la plage vulnérable [1.9.5 .. 1.25.3]",
      "summary": "Le protocole HTTP/2 permet un déni de service massif via l'annulation rapide de flux (RST_STREAM).",
      "remediation": "Mettre à jour nginx (>= 1.25.3 / correctif distro) et appliquer http2_max_concurrent_streams et keepalive_requests.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-44487"
      ],
      "risk_score": 87.6,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 33.8,
        "epss_pts": 18.8,
        "kev_pts": 20.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.20:8080:CVE-2023-44487",
      "host_ip": "10.10.20.20",
      "hostname": "app-api-02.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "high",
      "port": 8080,
      "protocol": "tcp",
      "service": "http-proxy",
      "detected_product": "nginx",
      "detected_version": "1.18.0",
      "cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-44487",
      "cwe_id": "CWE-400",
      "cwe_name": "HTTP/2 Rapid Reset DoS",
      "cvss_v3": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "severity": "HIGH",
      "epss": 0.941,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*) dans la plage vulnérable [1.9.5 .. 1.25.3]",
      "summary": "Le protocole HTTP/2 permet un déni de service massif via l'annulation rapide de flux (RST_STREAM).",
      "remediation": "Mettre à jour nginx (>= 1.25.3 / correctif distro) et appliquer http2_max_concurrent_streams et keepalive_requests.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-44487"
      ],
      "risk_score": 85.6,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 33.8,
        "epss_pts": 18.8,
        "kev_pts": 20.0,
        "exposure_pts": 13.0
      }
    },
    {
      "finding_id": "10.10.20.105:3000:CVE-2021-43798",
      "host_ip": "10.10.20.105",
      "hostname": "workstation-admin.lab.3ics",
      "zone": "Postes",
      "host_criticality": "medium",
      "port": 3000,
      "protocol": "tcp",
      "service": "http",
      "detected_product": "Grafana",
      "detected_version": "8.2.0",
      "cpe": "cpe:2.3:a:grafana:grafana:8.2.0:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-43798",
      "cwe_id": "CWE-22",
      "cwe_name": "Directory Traversal",
      "cvss_v3": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      "severity": "HIGH",
      "epss": 0.972,
      "in_kev": true,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:grafana:grafana:8.2.0:*:*:*:*:*:*:*) dans la plage vulnérable [8.0.0 .. 8.3.1]",
      "summary": "Traversée de répertoire non authentifiée dans Grafana 8.x permettant de lire des fichiers sensibles (/etc/passwd, grafana.db) via /public/plugins/.",
      "remediation": "Mettre à jour Grafana vers >= 8.3.1 (ou >= 11.x) et restreindre l'accès au port 3000 via VPN/pare-feu.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-43798"
      ],
      "risk_score": 80.2,
      "priority": "P0",
      "score_breakdown": {
        "cvss_pts": 33.8,
        "epss_pts": 19.4,
        "kev_pts": 20.0,
        "exposure_pts": 7.0
      }
    },
    {
      "finding_id": "10.10.20.40:21:CVE-2011-2523",
      "host_ip": "10.10.20.40",
      "hostname": "nas-files-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "high",
      "port": 21,
      "protocol": "tcp",
      "service": "ftp",
      "detected_product": "vsftpd",
      "detected_version": "2.3.4",
      "cpe": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
      "cve_id": "CVE-2011-2523",
      "cwe_id": "CWE-506",
      "cwe_name": "Embedded Malicious Code (Backdoor)",
      "cvss_v3": 10.0,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.964,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*) dans la plage vulnérable [2.3.4 .. 2.3.4]",
      "summary": "L'archive compromise de vsftpd 2.3.4 contient une porte dérobée ouvrant un shell root sur le port 6200 lorsqu'un nom d'utilisateur contient ':)'.",
      "remediation": "Remplacer immédiatement vsftpd 2.3.4 par une version officielle saine (>= 3.0.5) ou migrer vers SFTP.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"
      ],
      "risk_score": 75.3,
      "priority": "P1",
      "score_breakdown": {
        "cvss_pts": 45.0,
        "epss_pts": 19.3,
        "kev_pts": 0.0,
        "exposure_pts": 11.0
      }
    },
    {
      "finding_id": "10.10.20.1:22:CVE-2023-38408",
      "host_ip": "10.10.20.1",
      "hostname": "gw-firewall.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.9p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-38408",
      "cwe_id": "CWE-94",
      "cwe_name": "Code Injection",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.642,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*) dans la plage vulnérable [5.5p1 .. 9.3p2]",
      "summary": "Exécution de code à distance via le forwarding de ssh-agent avec chargement de bibliothèques partagées PKCS#11 dans OpenSSH < 9.3p2.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.3p2 et désactiver AllowAgentForwarding sur les bastions.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-38408"
      ],
      "risk_score": 71.9,
      "priority": "P1",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 12.8,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.10:22:CVE-2023-38408",
      "host_ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "9.3p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-38408",
      "cwe_id": "CWE-94",
      "cwe_name": "Code Injection",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.642,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*) dans la plage vulnérable [5.5p1 .. 9.3p2]",
      "summary": "Exécution de code à distance via le forwarding de ssh-agent avec chargement de bibliothèques partagées PKCS#11 dans OpenSSH < 9.3p2.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.3p2 et désactiver AllowAgentForwarding sur les bastions.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-38408"
      ],
      "risk_score": 71.9,
      "priority": "P1",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 12.8,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.30:22:CVE-2023-38408",
      "host_ip": "10.10.20.30",
      "hostname": "db-core-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.4p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-38408",
      "cwe_id": "CWE-94",
      "cwe_name": "Code Injection",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.642,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*) dans la plage vulnérable [5.5p1 .. 9.3p2]",
      "summary": "Exécution de code à distance via le forwarding de ssh-agent avec chargement de bibliothèques partagées PKCS#11 dans OpenSSH < 9.3p2.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.3p2 et désactiver AllowAgentForwarding sur les bastions.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-38408"
      ],
      "risk_score": 71.9,
      "priority": "P1",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 12.8,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.50:22:CVE-2023-38408",
      "host_ip": "10.10.20.50",
      "hostname": "bastion-ssh.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.2p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-38408",
      "cwe_id": "CWE-94",
      "cwe_name": "Code Injection",
      "cvss_v3": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "CRITICAL",
      "epss": 0.642,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*) dans la plage vulnérable [5.5p1 .. 9.3p2]",
      "summary": "Exécution de code à distance via le forwarding de ssh-agent avec chargement de bibliothèques partagées PKCS#11 dans OpenSSH < 9.3p2.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.3p2 et désactiver AllowAgentForwarding sur les bastions.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-38408"
      ],
      "risk_score": 71.9,
      "priority": "P1",
      "score_breakdown": {
        "cvss_pts": 44.1,
        "epss_pts": 12.8,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.1:22:CVE-2024-6387",
      "host_ip": "10.10.20.1",
      "hostname": "gw-firewall.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.9p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2024-6387",
      "cwe_id": "CWE-362",
      "cwe_name": "Race Condition (regreSSHion)",
      "cvss_v3": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.785,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*) dans la plage vulnérable [8.5p1 .. 9.8p1]",
      "summary": "Condition de concurrence dans le gestionnaire SIGALRM de sshd (regreSSHion) permettant une RCE root sans authentification sur les systèmes glibc.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.8p1 ou définir LoginGraceTime 0 en mesure d'atténuation temporaire.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"
      ],
      "risk_score": 67.2,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 36.4,
        "epss_pts": 15.7,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.10:22:CVE-2024-6387",
      "host_ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "9.3p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2024-6387",
      "cwe_id": "CWE-362",
      "cwe_name": "Race Condition (regreSSHion)",
      "cvss_v3": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.785,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*) dans la plage vulnérable [8.5p1 .. 9.8p1]",
      "summary": "Condition de concurrence dans le gestionnaire SIGALRM de sshd (regreSSHion) permettant une RCE root sans authentification sur les systèmes glibc.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.8p1 ou définir LoginGraceTime 0 en mesure d'atténuation temporaire.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"
      ],
      "risk_score": 67.2,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 36.4,
        "epss_pts": 15.7,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.10:443:CVE-2022-0778",
      "host_ip": "10.10.20.10",
      "hostname": "web-dmz-01.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "critical",
      "port": 443,
      "protocol": "tcp",
      "service": "https",
      "detected_product": "OpenSSL",
      "detected_version": "1.1.1k",
      "cpe": "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*",
      "cve_id": "CVE-2022-0778",
      "cwe_id": "CWE-835",
      "cwe_name": "Infinite Loop",
      "cvss_v3": 7.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "severity": "HIGH",
      "epss": 0.892,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*) dans la plage vulnérable [1.1.1 .. 1.1.1n]",
      "summary": "Boucle infinie dans BN_mod_sqrt() lors de l'analyse d'un certificat X.509 forgé provoquant un déni de service.",
      "remediation": "Mettre à jour OpenSSL vers >= 1.1.1n ou migrer vers OpenSSL 3.0.x.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2022-0778"
      ],
      "risk_score": 66.6,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 33.8,
        "epss_pts": 17.8,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.1:443:CVE-2021-23017",
      "host_ip": "10.10.20.1",
      "hostname": "gw-firewall.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 443,
      "protocol": "tcp",
      "service": "https",
      "detected_product": "nginx",
      "detected_version": "1.20.0",
      "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-23017",
      "cwe_id": "CWE-193",
      "cwe_name": "Off-by-one Error",
      "cvss_v3": 7.7,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.621,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*) dans la plage vulnérable [0.6.18 .. 1.20.1]",
      "summary": "Erreur off-by-one dans le résolveur DNS de nginx permettant à un attaquant forgeant des réponses UDP d'écraser 1 octet sur le tas (DoS / RCE).",
      "remediation": "Mettre à jour nginx vers >= 1.20.1 ou >= 1.21.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
      ],
      "risk_score": 62.1,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 34.6,
        "epss_pts": 12.4,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.20:8080:CVE-2021-23017",
      "host_ip": "10.10.20.20",
      "hostname": "app-api-02.lab.3ics",
      "zone": "DMZ",
      "host_criticality": "high",
      "port": 8080,
      "protocol": "tcp",
      "service": "http-proxy",
      "detected_product": "nginx",
      "detected_version": "1.18.0",
      "cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-23017",
      "cwe_id": "CWE-193",
      "cwe_name": "Off-by-one Error",
      "cvss_v3": 7.7,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.621,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*) dans la plage vulnérable [0.6.18 .. 1.20.1]",
      "summary": "Erreur off-by-one dans le résolveur DNS de nginx permettant à un attaquant forgeant des réponses UDP d'écraser 1 octet sur le tas (DoS / RCE).",
      "remediation": "Mettre à jour nginx vers >= 1.20.1 ou >= 1.21.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
      ],
      "risk_score": 60.1,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 34.6,
        "epss_pts": 12.4,
        "kev_pts": 0.0,
        "exposure_pts": 13.0
      }
    },
    {
      "finding_id": "10.10.20.105:22:CVE-2024-6387",
      "host_ip": "10.10.20.105",
      "hostname": "workstation-admin.lab.3ics",
      "zone": "Postes",
      "host_criticality": "medium",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "9.6p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2024-6387",
      "cwe_id": "CWE-362",
      "cwe_name": "Race Condition (regreSSHion)",
      "cvss_v3": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.785,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*) dans la plage vulnérable [8.5p1 .. 9.8p1]",
      "summary": "Condition de concurrence dans le gestionnaire SIGALRM de sshd (regreSSHion) permettant une RCE root sans authentification sur les systèmes glibc.",
      "remediation": "Mettre à jour OpenSSH vers >= 9.8p1 ou définir LoginGraceTime 0 en mesure d'atténuation temporaire.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"
      ],
      "risk_score": 59.1,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 36.4,
        "epss_pts": 15.7,
        "kev_pts": 0.0,
        "exposure_pts": 7.0
      }
    },
    {
      "finding_id": "10.10.20.30:5432:CVE-2023-39417",
      "host_ip": "10.10.20.30",
      "hostname": "db-core-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "critical",
      "port": 5432,
      "protocol": "tcp",
      "service": "postgresql",
      "detected_product": "PostgreSQL DB",
      "detected_version": "14.5",
      "cpe": "cpe:2.3:a:postgresql:postgresql:14.5:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-39417",
      "cwe_id": "CWE-89",
      "cwe_name": "SQL Injection in Extension Scripts",
      "cvss_v3": 8.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.145,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:postgresql:postgresql:14.5:*:*:*:*:*:*:*) dans la plage vulnérable [14.0 .. 14.9]",
      "summary": "Injection SQL lors de l'installation ou mise à jour d'extensions PostgreSQL via @extschema@ non échappé.",
      "remediation": "Mettre à jour PostgreSQL vers >= 14.9 et restreindre les droits CREATE EXTENSION.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-39417"
      ],
      "risk_score": 57.5,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 39.6,
        "epss_pts": 2.9,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.50:9090:CVE-2023-22809",
      "host_ip": "10.10.20.50",
      "hostname": "bastion-ssh.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 9090,
      "protocol": "tcp",
      "service": "http",
      "detected_product": "sudo-web-admin",
      "detected_version": "1.9.12",
      "cpe": "cpe:2.3:a:sudo_project:sudo:1.9.12:*:*:*:*:*:*:*",
      "cve_id": "CVE-2023-22809",
      "cwe_id": "CWE-269",
      "cwe_name": "Privilege Escalation via sudoedit",
      "cvss_v3": 7.8,
      "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.118,
      "in_kev": false,
      "match_level": "product_version",
      "match_confidence": 0.85,
      "match_reason": "Produit normalisé 'sudo' v1.9.12 correspond à la plage vulnérable",
      "summary": "Élévation de privilèges locale dans sudoedit permettant à un utilisateur autorisé d'éditer des fichiers arbitraires via SUDO_EDITOR.",
      "remediation": "Mettre à jour sudo vers >= 1.9.12p2 et restreindre les règles sudoedit.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-22809"
      ],
      "risk_score": 52.5,
      "priority": "P2",
      "score_breakdown": {
        "cvss_pts": 35.1,
        "epss_pts": 2.4,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.30:22:CVE-2021-41617",
      "host_ip": "10.10.20.30",
      "hostname": "db-core-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.4p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-41617",
      "cwe_id": "CWE-269",
      "cwe_name": "Improper Privilege Management",
      "cvss_v3": 7.0,
      "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.045,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*) dans la plage vulnérable [6.2 .. 8.8p1]",
      "summary": "sshd n'initialise pas correctement les groupes supplémentaires lorsqu'il exécute AuthorizedKeysCommand ou AuthorizedPrincipalsCommand.",
      "remediation": "Mettre à jour OpenSSH vers >= 8.8p1.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41617"
      ],
      "risk_score": 47.4,
      "priority": "P3",
      "score_breakdown": {
        "cvss_pts": 31.5,
        "epss_pts": 0.9,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.50:22:CVE-2021-41617",
      "host_ip": "10.10.20.50",
      "hostname": "bastion-ssh.lab.3ics",
      "zone": "Infra",
      "host_criticality": "critical",
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "detected_product": "OpenSSH",
      "detected_version": "8.2p1",
      "cpe": "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*",
      "cve_id": "CVE-2021-41617",
      "cwe_id": "CWE-269",
      "cwe_name": "Improper Privilege Management",
      "cvss_v3": 7.0,
      "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
      "severity": "HIGH",
      "epss": 0.045,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*) dans la plage vulnérable [6.2 .. 8.8p1]",
      "summary": "sshd n'initialise pas correctement les groupes supplémentaires lorsqu'il exécute AuthorizedKeysCommand ou AuthorizedPrincipalsCommand.",
      "remediation": "Mettre à jour OpenSSH vers >= 8.8p1.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41617"
      ],
      "risk_score": 47.4,
      "priority": "P3",
      "score_breakdown": {
        "cvss_pts": 31.5,
        "epss_pts": 0.9,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    },
    {
      "finding_id": "10.10.20.30:5432:CVE-2022-41862",
      "host_ip": "10.10.20.30",
      "hostname": "db-core-01.lab.3ics",
      "zone": "Serveurs",
      "host_criticality": "critical",
      "port": 5432,
      "protocol": "tcp",
      "service": "postgresql",
      "detected_product": "PostgreSQL DB",
      "detected_version": "14.5",
      "cpe": "cpe:2.3:a:postgresql:postgresql:14.5:*:*:*:*:*:*:*",
      "cve_id": "CVE-2022-41862",
      "cwe_id": "CWE-200",
      "cwe_name": "Exposure of Sensitive Information",
      "cvss_v3": 4.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:L",
      "severity": "MEDIUM",
      "epss": 0.032,
      "in_kev": false,
      "match_level": "cpe_exact",
      "match_confidence": 0.95,
      "match_reason": "CPE exact (cpe:2.3:a:postgresql:postgresql:14.5:*:*:*:*:*:*:*) dans la plage vulnérable [12.0 .. 14.7]",
      "summary": "Fuite de mémoire non initialisée du client libpq lorsqu'un serveur Kerberos malveillant rejette le nom d'hôte.",
      "remediation": "Mettre à jour PostgreSQL et libpq vers >= 14.7.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2022-41862"
      ],
      "risk_score": 37.2,
      "priority": "P3",
      "score_breakdown": {
        "cvss_pts": 21.6,
        "epss_pts": 0.6,
        "kev_pts": 0.0,
        "exposure_pts": 15.0
      }
    }
  ],
  "remediation_plan": [
    {
      "priority": "P0",
      "cve_id": "CVE-2021-42013",
      "risk_score": 98.6,
      "in_kev": true,
      "product": "Apache httpd",
      "affected_hosts": [
        "web-dmz-01.lab.3ics"
      ],
      "action": "Mettre à jour vers Apache HTTP Server 2.4.51 ou supérieur et désactiver les scripts CGI non nécessaires."
    },
    {
      "priority": "P0",
      "cve_id": "CVE-2022-0543",
      "risk_score": 97.4,
      "in_kev": true,
      "product": "Redis key-value store",
      "affected_hosts": [
        "app-api-02.lab.3ics"
      ],
      "action": "Appliquer le patch Redis >= 6.2.7, restreindre l'écoute à 127.0.0.1/VLAN privé et exiger ACL + mot de passe."
    },
    {
      "priority": "P0",
      "cve_id": "CVE-2017-7494",
      "risk_score": 94.5,
      "in_kev": true,
      "product": "Samba smbd",
      "affected_hosts": [
        "nas-files-01.lab.3ics"
      ],
      "action": "Mettre à jour Samba vers >= 4.6.4 (ou >= 4.19 LTS) et désactiver SMBv1 / nt pipe support = no."
    },
    {
      "priority": "P0",
      "cve_id": "CVE-2021-41773",
      "risk_score": 88.2,
      "in_kev": true,
      "product": "Apache httpd",
      "affected_hosts": [
        "web-dmz-01.lab.3ics"
      ],
      "action": "Mettre à jour Apache HTTP Server vers >= 2.4.51 immédiatement et vérifier la directive Require all denied."
    },
    {
      "priority": "P0",
      "cve_id": "CVE-2023-44487",
      "risk_score": 87.6,
      "in_kev": true,
      "product": "nginx",
      "affected_hosts": [
        "app-api-02.lab.3ics",
        "gw-firewall.lab.3ics"
      ],
      "action": "Mettre à jour nginx (>= 1.25.3 / correctif distro) et appliquer http2_max_concurrent_streams et keepalive_requests."
    },
    {
      "priority": "P0",
      "cve_id": "CVE-2021-43798",
      "risk_score": 80.2,
      "in_kev": true,
      "product": "Grafana",
      "affected_hosts": [
        "workstation-admin.lab.3ics"
      ],
      "action": "Mettre à jour Grafana vers >= 8.3.1 (ou >= 11.x) et restreindre l'accès au port 3000 via VPN/pare-feu."
    },
    {
      "priority": "P1",
      "cve_id": "CVE-2011-2523",
      "risk_score": 75.3,
      "in_kev": false,
      "product": "vsftpd",
      "affected_hosts": [
        "nas-files-01.lab.3ics"
      ],
      "action": "Remplacer immédiatement vsftpd 2.3.4 par une version officielle saine (>= 3.0.5) ou migrer vers SFTP."
    },
    {
      "priority": "P1",
      "cve_id": "CVE-2023-38408",
      "risk_score": 71.9,
      "in_kev": false,
      "product": "OpenSSH",
      "affected_hosts": [
        "bastion-ssh.lab.3ics",
        "db-core-01.lab.3ics",
        "gw-firewall.lab.3ics",
        "web-dmz-01.lab.3ics"
      ],
      "action": "Mettre à jour OpenSSH vers >= 9.3p2 et désactiver AllowAgentForwarding sur les bastions."
    },
    {
      "priority": "P2",
      "cve_id": "CVE-2024-6387",
      "risk_score": 67.2,
      "in_kev": false,
      "product": "OpenSSH",
      "affected_hosts": [
        "gw-firewall.lab.3ics",
        "web-dmz-01.lab.3ics",
        "workstation-admin.lab.3ics"
      ],
      "action": "Mettre à jour OpenSSH vers >= 9.8p1 ou définir LoginGraceTime 0 en mesure d'atténuation temporaire."
    },
    {
      "priority": "P2",
      "cve_id": "CVE-2022-0778",
      "risk_score": 66.6,
      "in_kev": false,
      "product": "OpenSSL",
      "affected_hosts": [
        "web-dmz-01.lab.3ics"
      ],
      "action": "Mettre à jour OpenSSL vers >= 1.1.1n ou migrer vers OpenSSL 3.0.x."
    },
    {
      "priority": "P2",
      "cve_id": "CVE-2021-23017",
      "risk_score": 62.1,
      "in_kev": false,
      "product": "nginx",
      "affected_hosts": [
        "app-api-02.lab.3ics",
        "gw-firewall.lab.3ics"
      ],
      "action": "Mettre à jour nginx vers >= 1.20.1 ou >= 1.21.0."
    },
    {
      "priority": "P2",
      "cve_id": "CVE-2023-39417",
      "risk_score": 57.5,
      "in_kev": false,
      "product": "PostgreSQL DB",
      "affected_hosts": [
        "db-core-01.lab.3ics"
      ],
      "action": "Mettre à jour PostgreSQL vers >= 14.9 et restreindre les droits CREATE EXTENSION."
    }
  ],
  "cti_status": {
    "kb": "local",
    "kev": "local_kb",
    "epss": "local_kb",
    "nvd": "local",
    "opencti": "not_configured"
  },
  "environment": {
    "nmap_available": false,
    "live_cti_requested": false
  }
};
