"""Générateur reproductible des livrables de rendu (PDF A4, Word .docx et exemple HTML).

Usage :
    python3 docs/build_report.py
"""

from __future__ import annotations

from html import escape
from pathlib import Path
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.pipeline import run_analysis
from modules.reporter import generate_html_report
from modules.scanner import load_demo_scan

RENDU_DIR = ROOT_DIR / "rendu"
CHROME_BIN = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def build_technical_report_html(analysis: dict) -> str:
    """Construit le HTML A4 complet du rapport technique conforme au sujet 3ICS."""
    summary = analysis["summary"]
    hosts = analysis["hosts"]
    findings = analysis["findings"]
    sev = summary["severity_distribution"]
    prio = summary["priority_distribution"]

    host_rows = "\n".join(
        f"""<tr>
          <td><strong>{escape(h['hostname'])}</strong><br><span class="mono">{escape(h['ip'])}</span></td>
          <td>{escape(h['zone'])}</td>
          <td>{escape(h['os'])}</td>
          <td class="mono">{escape(', '.join(f"{p['port']}/{p['service']}" for p in h['ports']))}</td>
          <td>{h['vuln_count']} (KEV : {h['kev_count']})</td>
          <td><strong>{h['host_risk_score']}/100</strong> ({escape(h['risk_level'])})</td>
        </tr>"""
        for h in hosts
    )

    top_findings_rows = "\n".join(
        f"""<tr>
          <td><strong>{escape(f['priority'])}</strong></td>
          <td class="mono"><strong>{escape(f['cve_id'])}</strong><br>{escape(f['cwe_id'])}</td>
          <td>{escape(f['hostname'].split('.')[0])} ({f['port']})</td>
          <td>{escape(f['detected_product'])} {escape(f['detected_version'])}</td>
          <td>{f['cvss_v3']} ({escape(f['severity'])})</td>
          <td>{round(f['epss'] * 100, 1)}%</td>
          <td>{'<strong>OUI</strong>' if f['in_kev'] else 'Non'}</td>
          <td><strong>{f['risk_score']}</strong></td>
        </tr>"""
        for f in findings[:10]
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <title>Rapport Technique — NetGuard CTI (Projet 3ICS)</title>
  <style>
    @page {{
      size: A4;
      margin: 18mm 16mm 18mm 16mm;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      font-size: 10.5pt;
      line-height: 1.5;
      margin: 0;
    }}
    .cover {{
      border: 1px solid #cbd5e1;
      border-top: 6px solid #0284c7;
      border-radius: 8px;
      padding: 28px 26px;
      margin-bottom: 20px;
      background: #f8fafc;
    }}
    .school {{
      font-size: 10pt;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: #0284c7;
      margin-bottom: 8px;
    }}
    h1.doc-title {{
      font-size: 20pt;
      line-height: 1.2;
      margin: 6px 0 10px 0;
      color: #0f172a;
    }}
    .subtitle {{
      font-size: 11.5pt;
      color: #334155;
      margin-bottom: 18px;
    }}
    .meta-box {{
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 12px 14px;
      font-size: 9.8pt;
    }}
    h2 {{
      font-size: 13.5pt;
      color: #0f172a;
      border-bottom: 2px solid #0284c7;
      padding-bottom: 4px;
      margin-top: 22px;
      margin-bottom: 10px;
      page-break-after: avoid;
    }}
    h3 {{
      font-size: 11pt;
      color: #1e293b;
      margin-top: 14px;
      margin-bottom: 6px;
      page-break-after: avoid;
    }}
    p {{ margin: 0 0 8px 0; text-align: justify; }}
    ul, ol {{ margin: 4px 0 10px 0; padding-left: 20px; }}
    li {{ margin-bottom: 4px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 10px 0 14px 0;
      font-size: 9.2pt;
    }}
    th, td {{
      border: 1px solid #cbd5e1;
      padding: 6px 8px;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #e2e8f0;
      font-weight: 700;
      color: #0f172a;
    }}
    .mono, code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 8.8pt;
    }}
    code {{
      background: #f1f5f9;
      padding: 1px 4px;
      border-radius: 3px;
    }}
    pre {{
      background: #f8fafc;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 8.5pt;
      white-space: pre-wrap;
      margin: 8px 0 12px 0;
    }}
    .callout {{
      border-left: 4px solid #0284c7;
      background: #f0f9ff;
      padding: 10px 12px;
      margin: 10px 0;
      font-size: 9.8pt;
    }}
    .warn {{
      border-left: 4px solid #dc2626;
      background: #fef2f2;
      padding: 10px 12px;
      margin: 10px 0;
      font-size: 9.8pt;
    }}
    .kpi-table td {{
      text-align: center;
      background: #f8fafc;
    }}
    .kpi-val {{
      font-size: 14pt;
      font-weight: 700;
      color: #0284c7;
    }}
    .page-break {{ page-break-before: always; }}
  </style>
</head>
<body>
  <div class="cover">
    <div class="school">Institution des Chartreux · Cursus 3ICS · Année 2026–2027</div>
    <h1 class="doc-title">Projet 3ICS : Analyse automatisée des vulnérabilités d'une infrastructure réseau à partir de la Cyber Threat Intelligence (CTI)</h1>
    <div class="subtitle">Rapport technique — Architecture, choix d'implémentation, résultats de corrélation et analyse critique de l'IAG (Solution <strong>NetGuard CTI</strong>)</div>
    <div class="meta-box">
      <p><strong>Équipe projet :</strong> Thibault Merland (Lead Intégration, QA &amp; Architecture) &amp; [Coéquipier 1 — Pôle 1], [Coéquipier 2 — Pôle 2], [Coéquipier 3 — Pôle 3], [Coéquipier 4 — Pôle 4], [Coéquipier 5 — Pôle 5]</p>
      <p><strong>Dépôt GitHub :</strong> <span class="mono">https://github.com/tmerland/netguard-cti-3ics</span></p>
      <p style="margin-bottom:0;"><strong>Stack retenue :</strong> Python 3 (100 % bibliothèque standard, validé sur Python 3.15.2), SQLite, HTML/CSS/SVG/JS natifs</p>
    </div>
  </div>

  <h2>1. Contexte, problématique et objectifs</h2>
  <p>Dans les systèmes d'information modernes, la multiplication des services exposés et la cadence quotidienne de publication de nouvelles vulnérabilités rendent la corrélation manuelle entre l'inventaire réseau et les bases de connaissances CTI (Cyber Threat Intelligence) lente, sujette aux oublis et difficilement reproductible. L'objectif du projet <strong>NetGuard CTI</strong> est d'automatiser l'ensemble de cette chaîne : de la découverte réseau jusqu'à la priorisation opérationnelle des correctifs.</p>
  <p>Le projet couvre l'intégralité des objectifs obligatoires et des bonus prévus dans le cahier des charges :</p>
  <ul>
    <li><strong>Objectif 1 — Cartographie réseau automatisée :</strong> identification des hôtes actifs, ports ouverts, protocoles, produits, versions logicielles et empreintes CPE.</li>
    <li><strong>Objectif 2 — Collecte CTI multi-sources :</strong> interrogation des référentiels publics (NVD API v2.0, CISA KEV, FIRST EPSS, CWE, CPE) avec prise en charge OpenCTI GraphQL et cache local SQLite.</li>
    <li><strong>Objectif 3 — Pipeline de matching :</strong> mise en correspondance structurée entre composants détectés et vulnérabilités connues avec calcul d'un niveau de confiance.</li>
    <li><strong>Bonus 1 — Scoring de risque composite :</strong> priorisation <code>P0</code> à <code>P4</code> combinant CVSS v3, probabilité d'exploitation EPSS, statut CISA KEV et criticité de l'actif.</li>
    <li><strong>Bonus 2 — Rapports &amp; Interface Web SOC :</strong> visualisation topologique interactive SVG, explorateur CVE/CWE/CPE et export automatique HTML/PDF, Markdown et JSON.</li>
  </ul>
  <div class="warn">
    <strong>Cadre légal et éthique (Article 323-1 du Code pénal) :</strong> toute phase de scan actif est strictement restreinte à la boucle locale (<code>127.0.0.1</code>) ou à un laboratoire isolé autorisé. Le module <code>scanner.py</code> applique une validation syntaxique stricte des cibles et limite les plages CIDR aux masques <code>/24</code> à <code>/32</code>.
  </div>

  <h2>2. Démarche projet et organisation de l'équipe</h2>
  <p>Afin de permettre un travail parallèle sans blocages ni conflits de fusion Git, l'architecture a été découpée dès le départ autour de <strong>contrats de données JSON explicites</strong> définis dans <code>modules/models.py</code>. Chaque pôle dispose de ses propres fichiers et de sa propre branche Git :</p>
  <table>
    <thead>
      <tr>
        <th>Pôle</th>
        <th>Responsable</th>
        <th>Périmètre technique</th>
        <th>Fichiers &amp; Branche</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Pôle 1</strong></td>
        <td>[Coéquipier 1]</td>
        <td>Scan réseau, validation de cible, parseur XML Nmap, fallback TCP et lab cible</td>
        <td><code>modules/scanner.py</code>, <code>data/demo_scan.json</code><br><span class="mono">feat/pole1-scanner-lab</span></td>
      </tr>
      <tr>
        <td><strong>Pôle 2</strong></td>
        <td>[Coéquipier 2]</td>
        <td>Collecte CTI (NVD v2, CISA KEV, EPSS), cache SQLite 24h et connecteur OpenCTI</td>
        <td><code>modules/cti_collector.py</code>, <code>data/cti_fallback_kb.json</code><br><span class="mono">feat/pole2-cti-collector</span></td>
      </tr>
      <tr>
        <td><strong>Pôle 3</strong></td>
        <td>[Coéquipier 3]</td>
        <td>Normalisation CPE 2.2 → 2.3, table d'alias produits, matching à 3 niveaux</td>
        <td><code>modules/matcher.py</code><br><span class="mono">feat/pole3-matcher</span></td>
      </tr>
      <tr>
        <td><strong>Pôle 4</strong></td>
        <td>[Coéquipier 4]</td>
        <td>Modèle de scoring composite CVSS+EPSS+KEV, agrégation hôtes, exports HTML/MD</td>
        <td><code>modules/scoring.py</code>, <code>modules/reporter.py</code><br><span class="mono">feat/pole4-scoring-reports</span></td>
      </tr>
      <tr>
        <td><strong>Pôle 5</strong></td>
        <td>[Coéquipier 5]</td>
        <td>Serveur API REST, console web SOC, topologie SVG interactive, guide démo</td>
        <td><code>server.py</code>, <code>web/*</code><br><span class="mono">feat/pole5-web-soc</span></td>
      </tr>
      <tr>
        <td><strong>Lead / QA</strong></td>
        <td>Thibault Merland</td>
        <td>Orchestration pipeline, tests unitaires, lanceurs 1-clic, intégration Git &amp; rapport IAG</td>
        <td><code>modules/pipeline.py</code>, <code>tests/</code>, <code>docs/</code><br><span class="mono">main</span></td>
      </tr>
    </tbody>
  </table>

  <h2>3. Choix techniques et architecture de la solution</h2>
  <h3>3.1 Choix d'une pile « Zéro dépendance » (Python stdlib + Front natif)</h3>
  <p>Le backend repose intégralement sur la <strong>bibliothèque standard Python</strong> (<code>http.server</code>, <code>sqlite3</code>, <code>xml.etree.ElementTree</code>, <code>urllib.request</code>, <code>concurrent.futures</code>, <code>subprocess</code>). Ce choix garantit une exécution immédiate sur macOS, Windows et Linux — y compris sur les versions récentes comme <strong>Python 3.15.2</strong> — sans compilation de paquets natifs, sans environnement virtuel fragile et sans dossier <code>node_modules</code>.</p>

  <h3>3.2 Pipeline de traitement en 4 étages</h3>
  <ol>
    <li><strong>Acquisition réseau (<code>scanner.py</code>) :</strong> prend en charge trois sources unifiées au même format JSON : (a) <code>nmap -sV -oX -</code> exécuté avec <code>shell=False</code> après contrôle par regex dans <code>validate_target()</code>, (b) un scanner TCP concurrent stdlib avec banner grabbing léger lorsque Nmap est absent, et (c) l'import de fichiers XML Nmap existants.</li>
    <li><strong>Enrichissement CTI &amp; résilience hors-ligne (<code>cti_collector.py</code>) :</strong> interroge NVD API v2.0 (avec support optionnel de <code>NVD_API_KEY</code>), le catalogue CISA KEV et l'API FIRST EPSS. Les réponses sont mises en cache dans SQLite (<code>data/cti_cache.db</code>, TTL de 24 h). En cas d'absence de connectivité Internet (démonstration en salle ou réseau filtré), la base locale <code>data/cti_fallback_kb.json</code> assure un fonctionnement nominal immédiat. Un connecteur <code>OpenCTIConnector</code> (GraphQL) est prêt pour le branchement d'une instance Docker OpenCTI.</li>
    <li><strong>Corrélation hybride à 3 niveaux (<code>matcher.py</code>) :</strong> pour éviter les faux négatifs liés aux différences de nommage tout en limitant les faux positifs, chaque service détecté est évalué selon une hiérarchie explicite :
      <ul>
        <li><em>Niveau 1 — <code>cpe_exact</code> (confiance 0,95) :</em> correspondance directe vendeur/produit via CPE 2.3 normalisé et vérification de l'intervalle de versions vulnérables.</li>
        <li><em>Niveau 2 — <code>product_version</code> (confiance 0,85) :</em> inférence via <code>PRODUCT_ALIASES</code> (ex. <code>Apache httpd</code> → <code>apache:http_server</code>) et comparaison de versions tokenisée (gérant <code>8.2p1</code>, <code>1.1.1k</code>, <code>2.4.49</code>).</li>
        <li><em>Niveau 3 — <code>banner_keyword</code> (confiance 0,55) :</em> extraction heuristique de produit/version depuis la bannière brute lorsque le CPE est absent, signalée pour revue manuelle.</li>
      </ul>
    </li>
    <li><strong>Scoring composite et priorisation (<code>scoring.py</code>) :</strong> plutôt que de trier uniquement par CVSS, le score de risque sur 100 pondère la sévérité intrinsèque, la probabilité d'exploitation réelle et l'exposition métier :</li>
  </ol>
  <pre>Score_Risque = min(100, (CVSS_v3 / 10) * 45  +  EPSS * 20  +  (20 si CISA_KEV sinon 0)  +  Poids_Actif_Zone [3..15])
Priorités    : P0 (>= 85 ou KEV avec CVSS >= 7.0) · P1 (>= 70) · P2 (>= 50) · P3 (>= 30) · P4 (&lt; 30)</pre>

  <div class="page-break"></div>

  <h2>4. Résultats obtenus et validation</h2>
  <h3>4.1 Évaluation sur le scénario de laboratoire 3ICS (<code>10.10.20.0/24</code>)</h3>
  <p>Le scénario de référence simule une infrastructure segmentée en 4 zones (<code>Infra</code>, <code>DMZ</code>, <code>Serveurs</code>, <code>Postes</code>) comprenant 7 machines et 15 services exposés (Apache HTTP Server, OpenSSH, nginx, Redis, PostgreSQL, Samba, vsftpd, Grafana, OpenSSL, sudo). L'exécution complète du pipeline produit les métriques suivantes :</p>

  <table class="kpi-table">
    <tbody>
      <tr>
        <td><div class="kpi-val">{summary['total_hosts']}</div>Hôtes actifs</td>
        <td><div class="kpi-val">{summary['total_ports']}</div>Ports ouverts</td>
        <td><div class="kpi-val">{summary['total_findings']}</div>CVE corrélées</td>
        <td><div class="kpi-val">{summary['kev_findings']}</div>CISA KEV actives</td>
        <td><div class="kpi-val">{summary['p0_findings']} / {summary['p1_findings']}</div>Urgences P0 / P1</td>
        <td><div class="kpi-val">{summary['posture_score']}/100</div>Posture (Grade {escape(summary['posture_grade'])})</td>
      </tr>
    </tbody>
  </table>

  <p>Répartition par sévérité CVSS : <strong>{sev['CRITICAL']} Critiques</strong>, <strong>{sev['HIGH']} Élevées</strong>, <strong>{sev['MEDIUM']} Moyenne</strong>, <strong>{sev['LOW']} Faible</strong>. Répartition par priorité : <strong>{prio['P0']} P0</strong>, <strong>{prio['P1']} P1</strong>, <strong>{prio['P2']} P2</strong>, <strong>{prio['P3']} P3</strong>.</p>

  <h3>4.2 Cartographie des actifs analysés</h3>
  <table>
    <thead>
      <tr><th>Hôte &amp; IP</th><th>Zone</th><th>OS détecté</th><th>Services</th><th>CVE</th><th>Score / Niveau</th></tr>
    </thead>
    <tbody>{host_rows}</tbody>
  </table>

  <h3>4.3 Top 10 des vulnérabilités priorisées</h3>
  <table>
    <thead>
      <tr><th>Prio</th><th>CVE / CWE</th><th>Machine (Port)</th><th>Composant</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Score</th></tr>
    </thead>
    <tbody>{top_findings_rows}</tbody>
  </table>

  <h3>4.4 Validation logicielle automatisée</h3>
  <p>La suite de tests unitaires (<code>tests/test_pipeline.py</code>, exécutée via <code>python3 -m unittest discover -s tests -v</code>) valide <strong>7/7 scénarios critiques</strong> : rejet d'injections de commande dans <code>validate_target()</code>, parsing XML Nmap et conversion CPE 2.2 → 2.3, comparaison de versions hétérogènes, corrélation multi-niveaux (<code>cpe_exact</code>, <code>product_version</code>, <code>banner_keyword</code>), bornes du scoring composite avec escalade KEV en <code>P0</code>, et génération des rapports HTML et Markdown. L'API HTTP (<code>GET /</code>, <code>/api/health</code>, <code>/api/analysis/demo</code>, <code>POST /api/import/nmap-xml</code>, <code>POST /api/report</code>) et la syntaxe JavaScript (<code>node --check</code>) ont également été vérifiées avec succès.</p>

  <h2>5. Guide d'utilisation et démonstration rapide (Professeur)</h2>
  <div class="callout">
    <strong>Lancement en 1 clic :</strong> double-cliquez sur <code>LANCER_MAC.command</code> (macOS) ou <code>LANCER_WINDOWS.bat</code> (Windows), ou exécutez <code>python3 server.py --open</code>. Le serveur démarre localement (port <code>8765</code> ou suivant disponible) et ouvre automatiquement la console SOC dans le navigateur.
  </div>
  <ol>
    <li><strong>Cockpit SOC :</strong> présente immédiatement la jauge de posture globale, les 5 KPI, le Top CWE et le classement des machines les plus exposées sur le scénario lab 3ICS.</li>
    <li><strong>Topologie Réseau :</strong> graphe SVG interactif filtrable par zone avec inspection détaillée d'un nœud au clic (ports, CPE, vulnérabilités associées).</li>
    <li><strong>Scan &amp; Import Nmap :</strong> bouton <em>« Tester exemple XML »</em> pour rejouer un vrai export <code>nmap -sV -oX</code> en 1 clic, ou scan TCP local sûr sur <code>127.0.0.1</code> (avec case à cocher optionnelle <em>CTI Live</em>).</li>
    <li><strong>Rapports &amp; Équipe :</strong> export instantané en HTML/PDF, Markdown ou JSON, plus un bouton <em>« ? Guide Démo (30s) »</em> intégré en haut de l'interface.</li>
  </ol>

  <div class="page-break"></div>

  <h2>6. Utilisation de l'IAG et analyse critique des résultats</h2>

  <h3>6.1 Description des LLM utilisés et de leurs usages dans le projet</h3>
  <p>Conformément aux consignes du projet, l'équipe a utilisé l'Intelligence Artificielle Générative comme assistant d'ingénierie logicielle, documentaire et d'analyse, tout en conservant la maîtrise architecturale et la validation finale du code :</p>
  <table>
    <thead>
      <tr><th>Outil / Modèle</th><th>Usage principal dans le projet</th><th>Validation humaine effectuée</th></tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Gemini</strong> (via Google Antigravity IDE)</td>
        <td>Structuration modulaire en 5 pôles, prototypage du parseur XML Nmap, logique de comparaison de versions, conception de l'interface web SOC (SVG/CSS/JS) et génération du jeu de tests unitaires.</td>
        <td>Relecture ligne par ligne, exécution de <code>unittest</code>, audit sécurité anti-injection/XSS et vérification des endpoints HTTP réels.</td>
      </tr>
      <tr>
        <td><strong>LLM complémentaires</strong> (recherche documentaire)</td>
        <td>Synthèse des spécifications NVD API v2.0, format CPE 2.3 (NIST), interprétation des scores EPSS (FIRST) et rédaction structurée des correctifs.</td>
        <td>Vérification croisée systématique avec les documentations officielles NIST, CISA KEV et FIRST.org.</td>
      </tr>
    </tbody>
  </table>

  <h3>6.2 Exemples de prompts et méthodologie suivie</h3>
  <p>Notre méthodologie s'est appuyée sur un cycle strict en 4 étapes : <strong>(1) Contrats d'interface</strong> fixés manuellement dans <code>modules/models.py</code> → <strong>(2) Génération ciblée</strong> module par module → <strong>(3) Tests automatisés</strong> systématiques → <strong>(4) Audit de sécurité</strong>. Exemples de prompts utilisés :</p>
  <ul>
    <li><strong>Prompt d'architecture :</strong> <em>« Conçois une architecture Python 100 % bibliothèque standard (compatible Python 3.15 sans paquets compilés) découpée en 5 modules indépendants reliés par des contrats JSON pour une équipe de 5/6 étudiants. »</em></li>
    <li><strong>Prompt algorithmique (matching) :</strong> <em>« Écris un comparateur de versions sans dépendance externe capable d'ordonner correctement des versions OpenSSH (<code>8.2p1</code> vs <code>9.3p2</code>), OpenSSL (<code>1.1.1k</code> vs <code>1.1.1n</code>) et Apache (<code>2.4.49</code> vs <code>2.4.50</code>). »</em></li>
    <li><strong>Prompt de durcissement sécurité :</strong> <em>« Écris une fonction <code>validate_target()</code> stricte avant l'appel à <code>subprocess.run(..., shell=False)</code> et vérifie l'absence de faille XSS dans la génération de rapports HTML. »</em></li>
    <li><strong>Prompt d'interface :</strong> <em>« Développe une console SOC responsive sans framework JS externe incluant une topologie réseau SVG interactive et un fallback statique si l'utilisateur ouvre le HTML sans serveur. »</em></li>
  </ul>

  <h3>6.3 Analyse critique des réponses produites (erreurs, incohérences, hallucinations)</h3>
  <p>Plusieurs limites et défauts concrets ont été identifiés dans les premières propositions générées par les LLM, nécessitant une correction humaine :</p>
  <ol>
    <li><strong>Incompatibilité CPE 2.2 vs CPE 2.3 :</strong> le premier parseur proposé extrayait la balise <code>&lt;cpe&gt;</code> brute de Nmap (format CPE 2.2 <code>cpe:/a:apache:http_server:2.4.49</code>) sans la convertir en CPE 2.3 (<code>cpe:2.3:a:...</code>) attendu par la NVD, provoquant des échecs silencieux au niveau <code>cpe_exact</code>. <em>Correction :</em> ajout de <code>normalize_cpe_23()</code> dans <code>scanner.py</code> et <code>matcher.py</code>.</li>
    <li><strong>Piège de la comparaison lexicographique des versions :</strong> une comparaison naïve par chaînes de caractères considérait <code>"2.4.9" &gt; "2.4.49"</code> et échouait sur les suffixes <code>8.2p1</code> ou <code>1.1.1k</code>. <em>Correction :</em> implémentation d'une tokenisation typée (<code>_tokenize_version</code>) distinguant entiers et suffixes alphabétiques, couverte par test unitaire.</li>
    <li><strong>Dépendances obsolètes ou incompatibles Python 3.15 :</strong> certains exemples proposés importaient <code>python-nmap</code>, <code>packaging</code> ou <code>fastapi</code>/<code>pydantic</code>, alors que l'environnement Python 3.15 vierge de dépendance bloquait l'installation ou créait un poids inutile sur OneDrive. <em>Correction :</em> réécriture complète en stdlib pure (<code>ThreadingHTTPServer</code>, <code>urllib</code>, <code>sqlite3</code>).</li>
    <li><strong>Risques de sécurité dans le code généré :</strong> un brouillon initial passait la cible directement en argument sans filtrage CIDR ni protection de l'échappement HTML dans le rapport. <em>Correction :</em> regex stricte dans <code>validate_target()</code>, interdiction de <code>shell=True</code>, et échappement systématique via <code>html.escape()</code> dans <code>reporter.py</code> et <code>esc()</code> côté JavaScript.</li>
    <li><strong>Biais du scoring CVSS seul :</strong> une première formule basée uniquement sur CVSS classait <code>CVE-2023-39417</code> (CVSS 8.8, EPSS 14,5 %, hors KEV) devant <code>CVE-2021-41773</code> (CVSS 7.5, EPSS 97,4 %, activement exploitée dans CISA KEV). <em>Correction :</em> intégration explicite du couple EPSS + bonus CISA KEV + escalade automatique en <code>P0</code>.</li>
  </ol>

  <h3>6.4 Apport réel de l'IAG, limites et enjeux en cybersécurité</h3>
  <ul>
    <li><strong>Apports réels :</strong> accélération considérable du prototypage (parseurs XML, API HTTP stdlib, graphiques SVG, jeux de tests) et structuration claire pour répartir le travail d'équipe dès le premier jour.</li>
    <li><strong>Limites techniques :</strong> risque d'hallucination d'identifiants CVE/CWE, d'URLs d'APIs dépréciées (ex. NVD v1), ou de faux positifs si la logique de matching n'est pas rigoureusement testée sur des cas limites.</li>
    <li><strong>Enjeux critiques en cybersécurité :</strong>
      <ul>
        <li><em>Confidentialité :</em> ne jamais transmettre à un LLM cloud public des données sensibles d'entreprise (adresses IP internes réelles, bannières propriétaires, clés API NVD/OpenCTI).</li>
        <li><em>Responsabilité &amp; Human-in-the-Loop :</em> l'IA est un accélérateur d'analyse, jamais un décideur autonome ; chaque alerte de niveau <code>banner_keyword</code> (confiance 0,55) et chaque opération de remédiation en production doit être validée par un analyste humain avant exécution.</li>
      </ul>
    </li>
  </ul>
</body>
</html>
"""


def generate_docx_from_html(html_path: Path, docx_path: Path) -> None:
    """Convertit un HTML propre en .docx via /usr/bin/textutil (macOS)."""
    proc = subprocess.run(
        ["/usr/bin/textutil", "-convert", "docx", str(html_path), "-output", str(docx_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not docx_path.exists() or docx_path.stat().st_size == 0:
        raise RuntimeError(f"Échec conversion DOCX via textutil : {proc.stderr}")


def generate_pdf_from_html(html_path: Path, pdf_path: Path) -> None:
    """Génère un PDF A4 haute fidélité via Google Chrome Headless."""
    if not CHROME_BIN.exists():
        raise RuntimeError(f"Google Chrome introuvable : {CHROME_BIN}")
    cmd = [
        str(CHROME_BIN),
        "--headless",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_path.resolve().as_uri(),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not pdf_path.exists() or pdf_path.stat().st_size == 0:
        raise RuntimeError(f"Échec génération PDF via Chrome : {proc.stderr}")


def main() -> None:
    RENDU_DIR.mkdir(parents=True, exist_ok=True)
    analysis = run_analysis(load_demo_scan(), live_cti=False)

    # 1. Exemple de rapport généré par l'outil lui-même
    sample_html_path = RENDU_DIR / "Exemple_Rapport_Vulnerabilites_Lab.html"
    sample_html_path.write_text(generate_html_report(analysis), encoding="utf-8")

    # 2. Source HTML temporaire du rapport technique complet
    tmp_html_path = ROOT_DIR / "docs" / "rapport_technique.tmp.html"
    tmp_html_path.write_text(build_technical_report_html(analysis), encoding="utf-8")

    pdf_path = RENDU_DIR / "Rapport_Technique_NetGuard_CTI_3ICS.pdf"
    docx_path = RENDU_DIR / "Rapport_Technique_NetGuard_CTI_3ICS.docx"

    try:
        generate_pdf_from_html(tmp_html_path, pdf_path)
        generate_docx_from_html(tmp_html_path, docx_path)
    finally:
        if tmp_html_path.exists():
            tmp_html_path.unlink()

    print("Livrables générés dans rendu/ :")
    for p in (pdf_path, docx_path, sample_html_path):
        print(f" - {p.name} ({p.stat().st_size} octets)")


if __name__ == "__main__":
    main()
