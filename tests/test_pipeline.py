"""Suite de tests unitaires pour NetGuard CTI (100% Python stdlib)."""

from __future__ import annotations

import unittest

from modules.cti_collector import CTICollector
from modules.matcher import compare_versions, match_scan_to_cti, normalize_cpe_23
from modules.pipeline import run_analysis
from modules.reporter import generate_html_report, generate_markdown_report
from modules.scanner import (
    get_sample_nmap_xml,
    load_demo_scan,
    parse_nmap_xml,
    validate_target,
)
from modules.scoring import compute_finding_score


class NetGuardPipelineTests(unittest.TestCase):
    def test_validate_target_rejects_command_injection(self) -> None:
        self.assertEqual(validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_target("10.10.20.0/24"), "10.10.20.0/24")
        self.assertEqual(validate_target("10.42.224.0/20"), "10.42.224.0/20")
        self.assertEqual(validate_target("web-dmz-01.lab.3ics"), "web-dmz-01.lab.3ics")

        for malicious in ("127.0.0.1; rm -rf /", "127.0.0.1 && id", "$(whoami)", "10.0.0.0/99", ""):
            with self.assertRaises(ValueError):
                validate_target(malicious)

    def test_parse_nmap_xml_and_cpe_normalization(self) -> None:
        xml = get_sample_nmap_xml()
        parsed = parse_nmap_xml(xml)
        self.assertEqual(len(parsed["hosts"]), 2)
        first_host = parsed["hosts"][0]
        self.assertEqual(first_host["ip"], "10.10.20.10")
        port80 = first_host["ports"][0]
        self.assertEqual(port80["port"], 80)
        self.assertTrue(port80["cpe"].startswith("cpe:2.3:a:apache:http_server:2.4.49:"))

        self.assertEqual(
            normalize_cpe_23("cpe:/a:openbsd:openssh:8.2p1"),
            "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*",
        )

    def test_version_comparison_edge_cases(self) -> None:
        self.assertEqual(compare_versions("2.4.49", "2.4.50"), -1)
        self.assertEqual(compare_versions("8.2p1", "8.8p1"), -1)
        self.assertEqual(compare_versions("9.8p1", "9.3p2"), 1)
        self.assertEqual(compare_versions("1.1.1k", "1.1.1n"), -1)
        self.assertEqual(compare_versions("14.5", "14.5"), 0)

    def test_matching_and_scoring_on_demo_scan(self) -> None:
        demo = load_demo_scan()
        analysis = run_analysis(demo, live_cti=False)
        summary = analysis["summary"]

        self.assertEqual(summary["total_hosts"], 7)
        self.assertGreaterEqual(summary["total_findings"], 15)
        self.assertGreaterEqual(summary["kev_findings"], 5)
        self.assertGreaterEqual(summary["p0_findings"], 5)
        self.assertGreaterEqual(summary["posture_score"], 0.0)
        self.assertLessEqual(summary["posture_score"], 100.0)

        # Vérifie que les niveaux de confiance attendus sont présents
        levels = {f["match_level"] for f in analysis["findings"]}
        self.assertIn("cpe_exact", levels)
        self.assertIn("product_version", levels)

    def test_composite_score_bounds_and_kev_escalation(self) -> None:
        score, prio, _ = compute_finding_score(
            {
                "cvss_v3": 7.5,
                "epss": 0.95,
                "in_kev": True,
                "host_criticality": "critical",
                "zone": "DMZ",
            }
        )
        self.assertEqual(prio, "P0")
        self.assertGreaterEqual(score, 85.0)
        self.assertLessEqual(score, 100.0)

        low_score, low_prio, _ = compute_finding_score(
            {
                "cvss_v3": 2.0,
                "epss": 0.01,
                "in_kev": False,
                "host_criticality": "low",
                "zone": "Postes",
            }
        )
        self.assertEqual(low_prio, "P4")
        self.assertGreaterEqual(low_score, 0.0)

    def test_banner_keyword_matching(self) -> None:
        custom_scan = {
            "scan_id": "banner-test",
            "target": "10.10.20.99",
            "hosts": [
                {
                    "ip": "10.10.20.99",
                    "hostname": "legacy-box",
                    "zone": "Serveurs",
                    "criticality": "high",
                    "ports": [
                        {
                            "port": 8081,
                            "protocol": "tcp",
                            "service": "custom",
                            "product": "custom-agent",
                            "version": "",
                            "banner": "embedded grafana v8.2.0 proxy",
                            "cpe": "",
                        }
                    ],
                }
            ],
        }
        findings = match_scan_to_cti(custom_scan, collector=CTICollector(), live_cti=False)
        self.assertTrue(any(f["cve_id"] == "CVE-2021-43798" and f["match_level"] == "banner_keyword" for f in findings))

    def test_report_generation(self) -> None:
        analysis = run_analysis(load_demo_scan(), live_cti=False)
        md = generate_markdown_report(analysis)
        html = generate_html_report(analysis)

        self.assertIn("# Rapport d'Analyse Automatisée des Vulnérabilités CTI", md)
        self.assertIn("CVE-2021-42013", md)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("CVE-2022-0543", html)


if __name__ == "__main__":
    unittest.main()
