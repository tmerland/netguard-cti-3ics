"""Pôle 4 — Génération de rapports de vulnérabilités (Markdown & HTML imprimable PDF)."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any


def generate_markdown_report(analysis: dict[str, Any]) -> str:
    """Génère un rapport technique et exécutif complet au format Markdown."""
    meta = analysis.get("scan_meta", {})
    summary = analysis.get("summary", {})
    hosts = analysis.get("hosts", [])
    findings = analysis.get("findings", [])
    rem_plan = analysis.get("remediation_plan", [])

    lines: list[str] = [
        "# Rapport d'Analyse Automatisée des Vulnérabilités CTI — NetGuard 3ICS",
        "",
        f"- **Cible analysée :** `{meta.get('target', 'N/A')}`",
        f"- **Scanner / Profil :** `{meta.get('scanner', 'N/A')}` (`{meta.get('scan_profile', 'N/A')}`)",
        f"- **Horodatage :** `{meta.get('timestamp', datetime.now(timezone.utc).isoformat())}`",
        f"- **Score de posture globale :** **{summary.get('posture_score', 0)} / 100** (Grade **{summary.get('posture_grade', 'N/A')}**)",
        "",
        "## 1. Synthèse exécutive",
        "",
        f"| Indicateur | Valeur |",
        f"|---|---|",
        f"| Machines actives détectées | {summary.get('total_hosts', 0)} |",
        f"| Ports / services ouverts | {summary.get('total_ports', 0)} |",
        f"| Vulnérabilités CVE corrélées | {summary.get('total_findings', 0)} |",
        f"| Exploitées activement (CISA KEV) | {summary.get('kev_findings', 0)} |",
        f"| Urgences immédiates (P0 / P1) | {summary.get('p0_findings', 0)} P0 / {summary.get('p1_findings', 0)} P1 |",
        "",
        "## 2. Cartographie des actifs & niveau de risque",
        "",
        "| Hôte | IP | Zone | OS | Ports ouverts | Vulnérabilités | Risque /100 |",
        "|---|---|---|---|---|---|---|",
    ]

    for h in hosts:
        ports_str = ", ".join(f"{p['port']}/{p['service']}" for p in h.get("ports", [])) or "Aucun"
        lines.append(
            f"| `{h.get('hostname', h['ip'])}` | `{h['ip']}` | {h.get('zone', '-')} | {h.get('os', '-')} | "
            f"{ports_str} | {h.get('vuln_count', 0)} (KEV: {h.get('kev_count', 0)}) | **{h.get('host_risk_score', 0)}** ({h.get('risk_level', 'SAFE')}) |"
        )

    lines.extend([
        "",
        "## 3. Vulnérabilités priorisées (CVSS + EPSS + CISA KEV)",
        "",
        "| Priorité | CVE | Hôte | Service / Version | CVSS | EPSS | KEV | Score /100 | Niveau Match |",
        "|---|---|---|---|---|---|---|---|---|",
    ])

    for f in findings:
        kev_flag = "OUI" if f.get("in_kev") else "Non"
        lines.append(
            f"| **{f['priority']}** | `{f['cve_id']}` | `{f['hostname']}` ({f['port']}) | "
            f"{f['detected_product']} `{f['detected_version']}` | {f['cvss_v3']} ({f['severity']}) | "
            f"{round(f['epss'] * 100, 1)}% | {kev_flag} | **{f['risk_score']}** | `{f['match_level']}` |"
        )

    lines.extend([
        "",
        "## 4. Plan de remédiation recommandé",
        "",
    ])

    for idx, item in enumerate(rem_plan, start=1):
        kev_badge = " [CISA KEV]" if item.get("in_kev") else ""
        hosts_list = ", ".join(f"`{h}`" for h in item.get("affected_hosts", []))
        lines.append(
            f"{idx}. **[{item['priority']}] {item['cve_id']}{kev_badge}** — *{item['product']}* "
            f"(Score {item['risk_score']}/100) sur {hosts_list}\n"
            f"   - Action : {item['action']}"
        )

    lines.append("")
    return "\n".join(lines)


def generate_html_report(analysis: dict[str, Any]) -> str:
    """Génère un rapport HTML autonome prêt pour impression ou export PDF."""
    meta = analysis.get("scan_meta", {})
    summary = analysis.get("summary", {})
    hosts = analysis.get("hosts", [])
    findings = analysis.get("findings", [])
    rem_plan = analysis.get("remediation_plan", [])

    host_rows = "".join(
        f"""<tr>
          <td><strong>{escape(str(h.get('hostname', h['ip'])))}</strong><br><small>{escape(str(h['ip']))}</small></td>
          <td>{escape(str(h.get('zone', '-')))}</td>
          <td>{escape(str(h.get('os', '-')))}</td>
          <td>{escape(', '.join(f"{p['port']}/{p['service']}" for p in h.get('ports', [])) or 'Aucun')}</td>
          <td>{h.get('vuln_count', 0)} (KEV: {h.get('kev_count', 0)})</td>
          <td><span class="badge badge-{escape(str(h.get('risk_level', 'SAFE')).lower())}">{h.get('host_risk_score', 0)} / 100</span></td>
        </tr>"""
        for h in hosts
    )

    finding_rows = "".join(
        f"""<tr>
          <td><span class="prio prio-{escape(str(f['priority']).lower())}">{escape(str(f['priority']))}</span></td>
          <td><strong>{escape(str(f['cve_id']))}</strong><br><small>{escape(str(f['cwe_id']))}</small></td>
          <td>{escape(str(f['hostname']))}<br><small>{escape(str(f['host_ip']))}:{f['port']}</small></td>
          <td>{escape(str(f['detected_product']))} <code>{escape(str(f['detected_version']))}</code></td>
          <td>{f['cvss_v3']} ({escape(str(f['severity']))})</td>
          <td>{round(float(f['epss']) * 100, 1)}%</td>
          <td>{'<span class="kev">KEV</span>' if f.get('in_kev') else 'Non'}</td>
          <td><strong>{f['risk_score']}</strong></td>
        </tr>"""
        for f in findings
    )

    rem_items = "".join(
        f"""<li>
          <strong>[{escape(str(r['priority']))}] {escape(str(r['cve_id']))}</strong>
          {'<span class="kev">CISA KEV</span>' if r.get('in_kev') else ''}
          — <em>{escape(str(r['product']))}</em> (Score {r['risk_score']}/100)
          <div>Cibles : {escape(', '.join(r.get('affected_hosts', [])))}</div>
          <div>Action : {escape(str(r.get('action', '')))}</div>
        </li>"""
        for r in rem_plan
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <title>Rapport CTI NetGuard 3ICS — {escape(str(meta.get('target', '')))}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 1080px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px; }}
    h1 {{ margin-top: 0; font-size: 24px; color: #0f172a; border-bottom: 2px solid #0ea5e9; padding-bottom: 12px; }}
    h2 {{ margin-top: 28px; font-size: 18px; color: #1e293b; }}
    .meta {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 13px; color: #475569; margin-bottom: 24px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }}
    .kpi .label {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
    .kpi .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }}
    th, td {{ border-bottom: 1px solid #e2e8f0; padding: 10px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: 600; color: #334155; }}
    code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
    .badge, .prio, .kev {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .badge-critical, .prio-p0, .kev {{ background: #fee2e2; color: #b91c1c; }}
    .badge-high, .prio-p1 {{ background: #ffedd5; color: #c2410c; }}
    .badge-medium, .prio-p2 {{ background: #fef9c3; color: #a16207; }}
    .badge-low, .prio-p3, .prio-p4 {{ background: #dcfce7; color: #15803d; }}
    .badge-safe {{ background: #e0f2fe; color: #0369a1; }}
    ol.rem {{ padding-left: 20px; }}
    ol.rem li {{ margin-bottom: 12px; font-size: 13px; }}
    .print-bar {{ text-align: right; margin-bottom: 16px; }}
    .print-btn {{ background: #0284c7; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
    @media print {{ body {{ background: #fff; padding: 0; }} .container {{ border: none; padding: 0; }} .print-bar {{ display: none; }} }}
  </style>
</head>
<body>
  <div class="container">
    <div class="print-bar"><button class="print-btn" onclick="window.print()">Imprimer / Exporter en PDF</button></div>
    <h1>Rapport de Vulnérabilités CTI — NetGuard 3ICS</h1>
    <div class="meta">
      <span><strong>Cible :</strong> {escape(str(meta.get('target', 'N/A')))}</span>
      <span><strong>Scanner :</strong> {escape(str(meta.get('scanner', 'N/A')))}</span>
      <span><strong>Date :</strong> {escape(str(meta.get('timestamp', '')))}</span>
    </div>
    <div class="kpis">
      <div class="kpi"><div class="label">Posture Globale</div><div class="val">{summary.get('posture_score', 0)}/100 ({escape(str(summary.get('posture_grade', 'N/A')))})</div></div>
      <div class="kpi"><div class="label">Machines Actives</div><div class="val">{summary.get('total_hosts', 0)}</div></div>
      <div class="kpi"><div class="label">CVE Détectées</div><div class="val">{summary.get('total_findings', 0)}</div></div>
      <div class="kpi"><div class="label">CISA KEV</div><div class="val">{summary.get('kev_findings', 0)}</div></div>
      <div class="kpi"><div class="label">Urgences P0 / P1</div><div class="val">{summary.get('p0_findings', 0)} / {summary.get('p1_findings', 0)}</div></div>
    </div>
    <h2>1. Cartographie des hôtes</h2>
    <table>
      <thead><tr><th>Hôte</th><th>Zone</th><th>OS</th><th>Services ouverts</th><th>Vulns</th><th>Risque</th></tr></thead>
      <tbody>{host_rows}</tbody>
    </table>
    <h2>2. Vulnérabilités corrélées</h2>
    <table>
      <thead><tr><th>Prio</th><th>CVE / CWE</th><th>Machine</th><th>Composant</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Score</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
    <h2>3. Plan de remédiation priorisé</h2>
    <ol class="rem">{rem_items}</ol>
  </div>
</body>
</html>"""
