"""Pôle 2 — Collecteur CTI (NVD, CISA KEV, FIRST EPSS, OpenCTI) + Cache SQLite."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_KB_PATH = DATA_DIR / "cti_fallback_kb.json"
DEFAULT_CACHE_DB = DATA_DIR / "cti_cache.db"
CACHE_TTL_SECONDS = 24 * 3600

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class OpenCTIConnector:
    """Connecteur extensible vers une instance OpenCTI (GraphQL API).

    Permet au Pôle 2 de brancher un serveur OpenCTI Docker local sans modifier le pipeline.
    """

    def __init__(self, url: str | None = None, token: str | None = None) -> None:
        self.url = (url or os.environ.get("OPENCTI_URL", "")).rstrip("/")
        self.token = token or os.environ.get("OPENCTI_TOKEN", "")

    @property
    def is_configured(self) -> bool:
        return bool(self.url and self.token)

    def query_vulnerabilities(self, search: str, limit: int = 10) -> list[dict[str, Any]]:
        """Interroge les objets Vulnerability dans OpenCTI via GraphQL."""
        if not self.is_configured:
            return []

        query = """
        query SearchVulns($search: String, $first: Int) {
          vulnerabilities(search: $search, first: $first) {
            edges {
              node {
                name
                description
                x_opencti_base_score
                x_opencti_base_severity
              }
            }
          }
        }
        """
        payload = json.dumps({"query": query, "variables": {"search": search, "first": limit}}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.url}/graphql",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
                "User-Agent": "NetGuard-CTI-3ICS/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return []

        edges = data.get("data", {}).get("vulnerabilities", {}).get("edges", [])
        results: list[dict[str, Any]] = []
        for edge in edges:
            node = edge.get("node", {})
            cve_id = node.get("name", "")
            if cve_id.startswith("CVE-"):
                results.append(
                    {
                        "cve_id": cve_id,
                        "cvss_v3": float(node.get("x_opencti_base_score") or 5.0),
                        "severity": (node.get("x_opencti_base_severity") or "MEDIUM").upper(),
                        "summary": node.get("description") or "",
                        "source": "opencti",
                    }
                )
        return results


class CTICollector:
    """Agrège les flux CTI publics avec cache SQLite local et fallback hors ligne."""

    def __init__(self, kb_path: Path | None = None, cache_db: Path | None = None) -> None:
        self.kb_path = kb_path or DEFAULT_KB_PATH
        self.cache_db = cache_db or DEFAULT_CACHE_DB
        self._kb_records: list[dict[str, Any]] | None = None
        self.last_status: dict[str, str] = {
            "kb": "local",
            "kev": "local",
            "epss": "local",
            "nvd": "local",
            "opencti": "not_configured",
        }
        self._init_cache()

    def _init_cache(self) -> None:
        self.cache_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.cache_db) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at REAL NOT NULL)"
            )
            conn.commit()

    def _get_cache(self, key: str, ttl: int = CACHE_TTL_SECONDS) -> Any | None:
        with sqlite3.connect(self.cache_db) as conn:
            row = conn.execute("SELECT payload, updated_at FROM cache WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        payload_str, updated_at = row
        if (time.time() - float(updated_at)) > ttl:
            return None
        try:
            return json.loads(payload_str)
        except json.JSONDecodeError:
            return None

    def _set_cache(self, key: str, value: Any) -> None:
        with sqlite3.connect(self.cache_db) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache (key, payload, updated_at) VALUES (?, ?, ?)",
                (key, json.dumps(value), time.time()),
            )
            conn.commit()

    def load_local_kb(self) -> list[dict[str, Any]]:
        if self._kb_records is None:
            with self.kb_path.open("r", encoding="utf-8") as fh:
                self._kb_records = json.load(fh)
        return list(self._kb_records)

    def _http_get_json(self, url: str, headers: dict[str, str] | None = None, timeout: float = 6.0) -> Any:
        req_headers = {"User-Agent": "NetGuard-CTI-3ICS/1.0"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_cisa_kev(self, live: bool = False) -> set[str]:
        """Retourne l'ensemble des CVE présentes dans le catalogue CISA KEV."""
        local_kevs = {item["cve_id"] for item in self.load_local_kb() if item.get("in_kev")}
        cached = self._get_cache("cisa_kev_set")
        if cached is not None and not live:
            self.last_status["kev"] = "cache"
            return local_kevs | set(cached)
        if not live:
            self.last_status["kev"] = "local_kb"
            return local_kevs

        if cached is not None:
            self.last_status["kev"] = "cache"
            return local_kevs | set(cached)

        try:
            data = self._http_get_json(CISA_KEV_URL, timeout=6.0)
            kev_ids = [v.get("cveID", "") for v in data.get("vulnerabilities", []) if v.get("cveID")]
            self._set_cache("cisa_kev_set", kev_ids)
            self.last_status["kev"] = f"live ({len(kev_ids)} KEV)"
            return local_kevs | set(kev_ids)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            self.last_status["kev"] = "fallback_local"
            return local_kevs

    def fetch_epss(self, cve_ids: list[str], live: bool = False) -> dict[str, float]:
        """Récupère les scores EPSS (probabilité d'exploitation à 30j) depuis FIRST.org."""
        scores: dict[str, float] = {
            item["cve_id"]: float(item.get("epss", 0.0)) for item in self.load_local_kb()
        }
        unique_ids = sorted({c for c in cve_ids if c})
        if not unique_ids:
            return scores

        cache_key = "epss:" + ",".join(unique_ids[:40])
        cached = self._get_cache(cache_key)
        if cached is not None:
            scores.update({k: float(v) for k, v in cached.items()})
            self.last_status["epss"] = "cache"
            return scores

        if not live:
            self.last_status["epss"] = "local_kb"
            return scores

        try:
            query = urllib.parse.urlencode({"cve": ",".join(unique_ids[:40])})
            data = self._http_get_json(f"{FIRST_EPSS_URL}?{query}", timeout=6.0)
            fetched = {
                row["cve"]: round(float(row["epss"]), 4)
                for row in data.get("data", [])
                if "cve" in row and "epss" in row
            }
            self._set_cache(cache_key, fetched)
            scores.update(fetched)
            self.last_status["epss"] = f"live ({len(fetched)} scores)"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError, OSError):
            self.last_status["epss"] = "fallback_local"
        return scores

    def _parse_nvd_item(self, vuln_wrap: dict[str, Any], product_hint: str = "") -> dict[str, Any] | None:
        cve = vuln_wrap.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            return None

        descriptions = cve.get("descriptions", [])
        summary = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        if not summary and descriptions:
            summary = descriptions[0].get("value", "")

        metrics = cve.get("metrics", {})
        cvss_score = 5.0
        cvss_vector = ""
        severity = "MEDIUM"
        for metric_key in ("cvssMetricV31", "cvssMetricV30"):
            m_list = metrics.get(metric_key) or []
            if m_list:
                cvss_data = m_list[0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore") or 5.0)
                cvss_vector = cvss_data.get("vectorString", "")
                severity = (cvss_data.get("baseSeverity") or "MEDIUM").upper()
                break

        cwe_id = "CWE-Unknown"
        weaknesses = cve.get("weaknesses") or []
        if weaknesses:
            w_descs = weaknesses[0].get("description") or []
            if w_descs:
                cwe_id = w_descs[0].get("value", "CWE-Unknown")

        cpe_prefix = ""
        v_start_inc = None
        v_end_exc = None
        v_end_inc = None
        for cfg in cve.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if match.get("vulnerable"):
                        crit = match.get("criteria", "")
                        parts = crit.split(":")
                        if len(parts) >= 5:
                            cpe_prefix = ":".join(parts[:5]) + ":"
                        v_start_inc = match.get("versionStartIncluding")
                        v_end_exc = match.get("versionEndExcluding")
                        v_end_inc = match.get("versionEndIncluding")
                        break
                if cpe_prefix:
                    break
            if cpe_prefix:
                break

        vendor = cpe_prefix.split(":")[3] if cpe_prefix.count(":") >= 4 else "*"
        product = cpe_prefix.split(":")[4] if cpe_prefix.count(":") >= 5 else product_hint
        refs = [r.get("url", "") for r in (cve.get("references") or [])[:3] if r.get("url")]

        return {
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product,
            "cpe_prefix": cpe_prefix,
            "version_start_inc": v_start_inc,
            "version_end_inc": v_end_inc,
            "version_end_exc": v_end_exc,
            "cvss_v3": cvss_score,
            "cvss_vector": cvss_vector,
            "severity": severity,
            "epss": 0.15,
            "in_kev": False,
            "cwe_id": cwe_id,
            "cwe_name": cwe_id,
            "summary": summary[:380],
            "remediation": f"Appliquer les correctifs éditeur pour {cve_id} et restreindre l'exposition réseau du service.",
            "references": refs or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
        }

    def search_nvd_cves(
        self,
        cpe_name: str | None = None,
        keyword: str | None = None,
        live: bool = False,
        api_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Interroge NVD API v2.0 (avec cache SQLite) ou la KB locale en fallback."""
        kb = self.load_local_kb()
        if not live:
            self.last_status["nvd"] = "local_kb"
            return kb

        params: dict[str, str] = {"resultsPerPage": "10"}
        if cpe_name:
            params["cpeName"] = cpe_name
        elif keyword:
            params["keywordSearch"] = keyword
        else:
            return kb

        cache_key = "nvd:" + urllib.parse.urlencode(sorted(params.items()))
        cached = self._get_cache(cache_key)
        if cached is not None:
            self.last_status["nvd"] = "cache"
            return self._merge_kb_and_nvd(kb, cached)

        key = api_key or os.environ.get("NVD_API_KEY", "")
        headers = {"apiKey": key} if key else {}
        try:
            url = f"{NVD_API_URL}?{urllib.parse.urlencode(params)}"
            raw = self._http_get_json(url, headers=headers, timeout=7.0)
            parsed = []
            for item in raw.get("vulnerabilities", []):
                entry = self._parse_nvd_item(item, product_hint=keyword or "")
                if entry:
                    parsed.append(entry)
            self._set_cache(cache_key, parsed)
            self.last_status["nvd"] = f"live ({len(parsed)} résultats)"
            return self._merge_kb_and_nvd(kb, parsed)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            self.last_status["nvd"] = "fallback_local"
            return kb

    @staticmethod
    def _merge_kb_and_nvd(kb: list[dict[str, Any]], extra: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_id = {item["cve_id"]: item for item in kb}
        for item in extra:
            if item["cve_id"] not in by_id:
                by_id[item["cve_id"]] = item
        return list(by_id.values())
