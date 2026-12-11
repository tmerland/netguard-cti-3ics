#!/bin/bash
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Erreur : python3 est introuvable. Installez Python 3.10+ puis relancez."
  read -r -p "Appuyez sur Entrée pour fermer..."
  exit 1
fi

echo "Démarrage de NetGuard CTI (Projet 3ICS)..."
echo "L'interface va s'ouvrir automatiquement dans votre navigateur."
echo "Appuyez sur Ctrl+C pour arrêter le serveur."
python3 server.py --open
