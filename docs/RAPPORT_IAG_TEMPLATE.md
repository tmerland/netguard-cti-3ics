# Utilisation de l'IAG et analyse critique des résultats

> **Note pour le rapport technique :** Le cahier des charges 3ICS impose exactement le titre ci-dessus dans votre rapport final. Remplissez chaque sous-section avec vos vrais échanges, erreurs repérées et corrections apportées.

---

## 1. Description des LLM utilisés et de leurs usages

| Membre / Pôle | Outil LLM utilisé | Usages principaux dans le projet |
|---|---|---|
| Pôle 1 (Scan & Lab) | *Ex. Gemini / Claude / ChatGPT* | Conception du parseur XML Nmap (`xml.etree.ElementTree`), validation regex anti-injection sur les cibles |
| Pôle 2 (CTI) | *À compléter* | Compréhension du schéma JSON NVD API v2.0, flux CISA KEV, mise en cache SQLite |
| Pôle 3 (Matching) | *À compléter* | Algorithme de comparaison de versions hétérogènes (`8.2p1`, `1.1.1k`, `2.4.49`) et normalisation CPE 2.3 |
| Pôle 4 (Scoring & Rapport) | *À compléter* | Modélisation du score composite CVSS + EPSS + KEV et génération HTML/Markdown |
| Pôle 5 (Web & API) | *À compléter* | Interface SOC responsive, graphe topologique SVG sans dépendance externe |

---

## 2. Exemples de prompts et méthodologie suivie

### Méthodologie adoptée par l'équipe
1. **Définition préalable des contrats JSON** (`modules/models.py`) avant de générer du code par module.
2. **Revue systématique & tests unitaires** (`tests/test_pipeline.py`) pour vérifier chaque fonction produite par le LLM.
3. **Validation croisée avec les documentations officielles** (NVD API v2.0, NIST CPE 2.3, FIRST EPSS, CISA KEV).

### Exemples de prompts utilisés
- **Prompt 1 (Architecture & Contrats) :**  
  *« Propose une architecture modulaire en Python standard library (compatible Python 3.15 sans dépendances compilées) séparant scan Nmap XML, collecte CTI avec cache SQLite, matching CPE/versions en 3 niveaux et scoring CVSS+EPSS+KEV. »*
- **Prompt 2 (Sécurité & Robustesse) :**  
  *« Écris une fonction `validate_target()` stricte qui rejette toute tentative d'injection de commande avant d'appeler `subprocess.run` sans `shell=True`, et limite les plages CIDR à `/24../32`. »*
- **Prompt 3 (Débogage / Matching) :**  
  *« Comment comparer proprement des versions OpenSSH (`8.2p1` vs `9.3p2`) et OpenSSL (`1.1.1k` vs `1.1.1n`) en Python sans dépendance externe `packaging` ? »*

---

## 3. Analyse critique des réponses produites (erreurs, incohérences, hallucinations)

Documentez ici **3 à 5 cas concrets** observés pendant le projet (exemples fréquents à vérifier et adapter à vos observations réelles) :

1. **Incohérence de format CPE entre Nmap et NVD :**
   - *Constat :* Nmap exporte souvent des identifiants en **CPE 2.2** (`cpe:/a:apache:http_server:2.4.49`) alors que l'API NVD v2.0 exige du **CPE 2.3** (`cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`). Un premier prototype sans normalisation échouait silencieusement sur `cpe_exact`.
   - *Correction apportée :* Ajout de `normalize_cpe_23()` dans `modules/matcher.py` et `modules/scanner.py` + test unitaire dédié.

2. **Faux positifs sur le matching naïf par mot-clé :**
   - *Constat :* Une comparaison lexicographique simple des chaînes (`"10.0" < "2.0"` en comparaison de strings !) ou une recherche purement textuelle produisait de faux positifs critiques.
   - *Correction apportée :* Découpage tokenisé numérique/alphanumérique (`_tokenize_version`) et pondération de la confiance (`0.95` CPE exact, `0.85` produit/version, `0.55` bannière).

3. **Hallucination / obsolescence sur les endpoints API ou bibliothèques :**
   - *Constat :* Certains LLM proposent encore l'ancienne API NVD v1 (dépréciée depuis fin 2023) ou des paramètres inexistants sur `api.first.org`, voire des bibliothèques incompatibles avec Python 3.15 fraîchement sorti.
   - *Correction apportée :* Vérification directe des URLs officielles (`services.nvd.nist.gov/rest/json/cves/2.0`), gestion de fallback offline et zéro dépendance externe.

4. **Biais dans la priorisation CVSS seul :**
   - *Constat :* Se fier uniquement au score CVSS surestime des failles théoriques jamais exploitées et sous-estime des failles CVSS 7.5 activement exploitées dans la nature (CISA KEV).
   - *Correction apportée :* Conception du modèle composite CVSS (45 %) + EPSS (20 %) + Bonus KEV (+20 pts) + Criticité actif (15 %).

---

## 4. Apport réel de l'IAG, limites et enjeux en cybersécurité

- **Apports :** Accélération forte du prototypage (parseur XML, interface SVG/CSS, jeux de tests), aide à la structuration modulaire pour une équipe de 5-6 personnes, synthèse rapide de descriptions CVE.
- **Limites :** Risque d'hallucination d'identifiants CVE/CWE, méconnaissance du contexte réseau réel (pare-feu, segmentation VLAN, mesures compensatoires), code parfois vulnérable par défaut si non audité (ex. `shell=True`, XSS dans les rapports HTML).
- **Enjeux cybersécurité :** Confidentialité des données d'audit (ne jamais coller d'IP publiques, tokens OpenCTI ou résultats de scans d'entreprise dans un LLM cloud public), nécessité absolue d'une **validation humaine (Human-in-the-Loop)** avant toute action corrective en production.
