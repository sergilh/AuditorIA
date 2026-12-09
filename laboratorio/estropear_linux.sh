#!/usr/bin/env bash
# Laboratorio: estropea a propósito el Linux de pruebas de GitHub. Nunca ejecutar en un equipo real.
set -eu
[ -n "${GITHUB_ACTIONS:-}" ] || { echo "Solo en GitHub Actions"; exit 1; }
command -v sshd >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq openssh-server >/dev/null; }
sudo mkdir -p /etc/ssh/sshd_config.d
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/00-laboratorio.conf >/dev/null
sudo ufw disable >/dev/null 2>&1 || true
sudo systemctl restart ssh 2>/dev/null || sudo systemctl restart sshd 2>/dev/null || true
echo "Linux estropeado a propósito."
