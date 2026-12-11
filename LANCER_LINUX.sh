#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Erreur : python3 est introuvable. Installez Python 3.10+ puis relancez."
  exit 1
fi

echo "Démarrage de NetGuard CTI (Projet 3ICS)..."
python3 server.py --open
