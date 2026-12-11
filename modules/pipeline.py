"""Orchestrateur du pipeline complet : Scan -> CTI -> Matching -> Scoring."""

from __future__ import annotations

from typing import Any

from .cti_collector import CTICollector
from .matcher import match_scan_to_cti
from .scanner import is_nmap_available
from .scoring import score_and_aggregate


def run_analysis(scan_data: dict[str, Any], live_cti: bool = False) -> dict[str, Any]:
    """Exécute la corrélation CTI et le scoring sur un résultat de scan normalisé."""
    collector = CTICollector()
    findings = match_scan_to_cti(scan_data, collector=collector, live_cti=live_cti)
    result = score_and_aggregate(scan_data, findings)
    result["cti_status"] = dict(collector.last_status)
    result["environment"] = {
        "nmap_available": is_nmap_available(),
        "live_cti_requested": live_cti,
    }
    return result
