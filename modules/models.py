"""Contrats de données JSON partagés entre les 5 pôles du projet 3ICS."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PortService:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    banner: str = ""
    cpe: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HostRecord:
    ip: str
    hostname: str = ""
    mac: str = ""
    os: str = "Unknown"
    zone: str = "LAN"
    criticality: str = "medium"
    status: str = "up"
    ports: list[PortService] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ports"] = [p.to_dict() for p in self.ports]
        return data


@dataclass
class VulnerabilityFinding:
    finding_id: str
    host_ip: str
    hostname: str
    zone: str
    host_criticality: str
    port: int
    protocol: str
    service: str
    detected_product: str
    detected_version: str
    cpe: str
    cve_id: str
    cwe_id: str
    cwe_name: str
    cvss_v3: float
    cvss_vector: str
    severity: str
    epss: float
    in_kev: bool
    match_level: str
    match_confidence: float
    match_reason: str
    summary: str
    remediation: str
    references: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    priority: str = "P4"
    score_breakdown: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
