# Guide d'Équipe — Organisation Intelligente (5 ou 6 membres)

Ce projet a été découpé pour permettre à **5 développeurs (ou 6 si vous comptez le chef de projet en rôle transverse)** de travailler **en parallèle sans conflits Git**, grâce aux contrats JSON définis dans `modules/models.py`.

---

## Option A : Équipe de 5 pôles (1 pôle par personne)

| Pôle | Membre | Périmètre technique | Fichiers possédés | Branche GitLab (`sco-chartreux`) |
|---|---|---|---|---|
| **Pôle 1** | Membre 1 | Scan réseau & Lab cible vulnérable (Docker/VM + Nmap `-sV -oX`) | `modules/scanner.py`, `data/demo_scan.json` | `feat/pole1-scanner-lab` |
| **Pôle 2** | Membre 2 | Collecte CTI (NVD v2, CISA KEV, FIRST EPSS, cache SQLite, OpenCTI) | `modules/cti_collector.py`, `data/cti_fallback_kb.json` | `feat/pole2-cti-collector` |
| **Pôle 3** | Membre 3 | Algorithme de matching 3 niveaux (CPE 2.3, comparaison de versions, anti-faux-positifs) | `modules/matcher.py` | `feat/pole3-matcher` |
| **Pôle 4** | Membre 4 | Modèle de scoring de risque (CVSS+EPSS+KEV+criticité) & génération de rapports | `modules/scoring.py`, `modules/reporter.py` | `feat/pole4-scoring-reports` |
| **Pôle 5** | Membre 5 | Serveur API REST & Interface Web SOC (Topologie SVG, Explorateur CVE, Exports) | `server.py`, `web/*` | `feat/pole5-web-soc` |

## Option B : Équipe de 6 (Thibault + 5 copains)

Si vous êtes 6 au total, gardez les **5 pôles ci-dessus** pour tes 5 copains et prends le **6e rôle transverse (Tech Lead / QA / Rapport & Démo)** :
- **Périmètre du 6e rôle :** `modules/pipeline.py`, `modules/models.py`, `tests/test_pipeline.py`, gestion des Merge Requests sur GitLab (`sco-chartreux`), assemblage du rapport technique final et pilotage de la section obligatoire **« Utilisation de l'IAG et analyse critique des résultats »**.
- **Avantage :** Aucun blocage pendant les merges, une batterie de tests qui valide chaque PR automatiquement, et une soutenance ultra propre.

---

## Contrats d'interface (pour travailler en parallèle dès J1)

1. **Pôle 1 → Pôle 3** : `scanner.py` produit toujours un dictionnaire `scan_data` contenant `hosts[]` et pour chaque hôte `ports[]` (`port`, `protocol`, `service`, `product`, `version`, `banner`, `cpe`).
2. **Pôle 2 → Pôle 3** : `cti_collector.py` expose `load_local_kb()`, `search_nvd_cves()`, `fetch_cisa_kev()` et `fetch_epss()`.
3. **Pôle 3 → Pôle 4** : `matcher.py` retourne une liste `findings[]` avec `cve_id`, `cvss_v3`, `epss`, `in_kev`, `match_level`, `match_confidence`, `host_criticality`.
4. **Pôle 4 → Pôle 5** : `scoring.py` retourne l'objet complet `analysis` (`scan_meta`, `summary`, `hosts`, `findings`, `remediation_plan`) consommé directement par `web/app.js`.

---

## Planning conseillé en 4 jalons

1. **Jalon 1 — Socle & Lab (Semaine 1)**
   - Cloner le dépôt sur GitLab `sco-chartreux`, créer les 5 branches.
   - Tester `python3 server.py` et `python3 -m unittest discover -s tests -v`.
   - Monter 2 ou 3 conteneurs Docker volontairement vulnérables en réseau isolé (ex. vieux Apache/vsftpd/Redis) pour capturer un vrai export `nmap -sV -oX lab.xml`.
2. **Jalon 2 — Enrichissement CTI & Matching (Semaine 2)**
   - Pôle 2 teste le mode `live=True` sur NVD/KEV/EPSS (et optionnellement OpenCTI).
   - Pôle 3 affine les alias produits et teste les faux positifs sur les captures du lab.
3. **Jalon 3 — Scoring, Rapports & Soutenance (Semaine 3)**
   - Pôle 4 calibre les poids du score composite et exporte le rapport HTML/Markdown.
   - Pôle 5 personnalise l'interface et enregistre un scénario de démo fluide (Mode Démo + Import XML réel).
4. **Jalon 4 — Recette finale & Dossier IAG (Avant rendu)**
   - Valider tous les tests unitaires, vérifier l'absence de secrets sur GitLab, finaliser le rapport technique avec la section IAG critique.
