# NetGuard CTI — Projet 3ICS (Institution des Chartreux)

> **Analyse automatisée des vulnérabilités d'une infrastructure réseau à partir de la Cyber Threat Intelligence (CTI)**  
> Dépôt officiel du rendu : [github.com/tmerland/netguard-cti-3ics](https://github.com/tmerland/netguard-cti-3ics)

---

## Livrables de rendu (prêts pour évaluation)

| Livrable | Fichier | Description |
|---|---|---|
| **Rapport technique (PDF)** | [`rendu/Rapport_Technique_NetGuard_CTI_3ICS.pdf`](rendu/Rapport_Technique_NetGuard_CTI_3ICS.pdf) | Dossier complet A4 incluant la section obligatoire **« Utilisation de l'IAG et analyse critique des résultats »** |
| **Rapport technique (Word)** | [`rendu/Rapport_Technique_NetGuard_CTI_3ICS.docx`](rendu/Rapport_Technique_NetGuard_CTI_3ICS.docx) | Version éditable Word (`.docx`) |
| **Exemple d'audit exporté** | [`rendu/Exemple_Rapport_Vulnerabilites_Lab.html`](rendu/Exemple_Rapport_Vulnerabilites_Lab.html) | Rapport généré automatiquement par l'outil sur le scénario lab 3ICS |
| **Code source complet** | [`server.py`](server.py), [`modules/`](modules/), [`web/`](web/) | Backend 100 % Python standard library + Console Web SOC |

---

## Prise en main rapide pour le professeur (30 secondes)

Aucune installation de dépendance (`pip install` / `npm install`) ni aucun `nmap` ou `docker` n'est requis pour tester l'outil. Seul **Python 3.10+** (testé sur **Python 3.15.2**) est nécessaire.

### Option 1 — Lancement en 1 clic (recommandé)
- **macOS :** double-cliquez sur **`LANCER_MAC.command`**
- **Windows :** double-cliquez sur **`LANCER_WINDOWS.bat`**
- **Linux :** exécutez **`./LANCER_LINUX.sh`**

Le serveur démarre automatiquement sur `http://127.0.0.1:8765` (ou le port libre suivant) et ouvre l'interface dans votre navigateur.

### Option 2 — En ligne de commande
```bash
git clone https://github.com/tmerland/netguard-cti-3ics.git
cd netguard-cti-3ics
python3 server.py --open
```

### Parcours de démonstration dans l'interface
Cliquez sur le bouton **`? Guide Démo (30s)`** en haut à droite de la console SOC, ou suivez ces 4 étapes :
1. **Cockpit SOC (préchargé) :** observez la posture globale (`5.0/100 · Grade F`), les 5 KPI, les graphiques CVSS/CWE et les machines exposées du scénario lab `10.10.20.0/24` (7 hôtes, 15 ports, 23 CVE, 7 CISA KEV).
2. **Topologie Réseau :** filtrez par zone (`DMZ`, `Serveurs`, `Infra`, `Postes`) et cliquez sur un nœud (ex. `web-dmz-01`) pour inspecter ses ports, son CPE 2.3 et ses vulnérabilités.
3. **Scan & Import Nmap :** cliquez sur **`Tester exemple XML`** puis **`Analyser le XML Nmap`** pour exécuter le pipeline sur un vrai export `nmap -sV -oX`, ou lancez un scan TCP local sûr sur `127.0.0.1` (avec option **CTI Live** vers NVD v2 + CISA KEV + FIRST EPSS).
4. **Rapports & Équipe :** exportez en 1 clic un rapport complet **HTML/PDF**, **Markdown (`.md`)** ou **JSON**.

---

## Architecture & Pipeline CTI

```text
[1. Scan / Import XML] ---> [2. Collecte CTI] ---> [3. Matching 3 niveaux] ---> [4. Scoring P0..P4 & UI SOC]
  modules/scanner.py         modules/cti_collector.py    modules/matcher.py         modules/scoring.py + reporter.py
  • Nmap -sV -oX             • NVD API v2.0              • cpe_exact (0.95)         • CVSS(45%) + EPSS(20%) + KEV(+20)
  • TCP fallback stdlib      • CISA KEV + FIRST EPSS     • product_version (0.85)   • Exports HTML/PDF, MD, JSON
  • Validation anti-inj.     • Cache SQLite + OpenCTI    • banner_keyword (0.55)    • Console Web SVG (web/)
```

---

## Répartition de l'équipe (5 pôles + Lead)

| Pôle | Périmètre | Fichiers |
|---|---|---|
| **Pôle 1** | Scan réseau, parseur Nmap XML, fallback TCP & Lab | [`modules/scanner.py`](modules/scanner.py), [`data/demo_scan.json`](data/demo_scan.json) |
| **Pôle 2** | Collecte CTI (NVD v2, KEV, EPSS), cache SQLite & OpenCTI | [`modules/cti_collector.py`](modules/cti_collector.py), [`data/cti_fallback_kb.json`](data/cti_fallback_kb.json) |
| **Pôle 3** | Normalisation CPE 2.2 → 2.3 & matching 3 niveaux | [`modules/matcher.py`](modules/matcher.py) |
| **Pôle 4** | Scoring composite CVSS+EPSS+KEV & rapports HTML/MD | [`modules/scoring.py`](modules/scoring.py), [`modules/reporter.py`](modules/reporter.py) |
| **Pôle 5** | Serveur REST API & Console SOC SVG/JS | [`server.py`](server.py), [`web/`](web/) |
| **Lead / QA** | Pipeline, tests unitaires, lanceurs 1-clic & section IAG | [`modules/pipeline.py`](modules/pipeline.py), [`tests/test_pipeline.py`](tests/test_pipeline.py), [`docs/`](docs/) |

---

## Synthèse de la démarche IAG / LLM

Conformément à la section obligatoire *« Utilisation de l'IAG et analyse critique des résultats »* (détaillée dans le [rapport PDF](rendu/Rapport_Technique_NetGuard_CTI_3ICS.pdf), le [rapport Word](rendu/Rapport_Technique_NetGuard_CTI_3ICS.docx) et [`docs/RAPPORT_IAG_TEMPLATE.md`](docs/RAPPORT_IAG_TEMPLATE.md)) :
- **Usage :** assistance à l'architecture modulaire, prototypage des modules stdlib, génération des tests et de l'interface SVG (Gemini via Google Antigravity IDE), sous contrôle humain constant.
- **Erreurs détectées & corrigées :** conversion CPE 2.2 → 2.3 initialement manquante, comparaison de versions lexicographique défaillante sur `8.2p1`/`1.1.1k`, suggestions de paquets tiers incompatibles avec Python 3.15 vierge, durcissement anti-injection (`validate_target` + `shell=False`) et échappement HTML (`html.escape`).

---

## Tests & régénération des rapports

```bash
# Exécuter la suite de tests unitaires (7 tests)
python3 -m unittest discover -s tests -v

# Régénérer les rapports PDF, Word (.docx) et HTML (macOS avec Chrome & textutil)
python3 docs/build_report.py
```

### Variables d'environnement optionnelles
- `NVD_API_KEY` : augmente le quota d'appels vers `services.nvd.nist.gov` en mode CTI Live.
- `OPENCTI_URL` & `OPENCTI_TOKEN` : branchement vers une instance OpenCTI GraphQL.

### Cadre légal
> Utilisez le scanner actif **uniquement** sur `127.0.0.1` ou un laboratoire isolé autorisé (Article 323-1 du Code pénal).
