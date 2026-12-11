#!/bin/sh
# Prepara el contexto de construcción: descarga las dependencias en el host
# (que sí puede hablar con PyPI) y las deja en wheels/ para instalarlas sin red.
set -eu
RAIZ="$(cd "$(dirname "$0")/../.." && pwd)"
CTX="${1:-/tmp/rev-ctx}"
rm -rf "$CTX" && mkdir -p "$CTX/wheels"
cp "$RAIZ/contenedor/revision-web/Dockerfile" "$CTX/"
python -m pip wheel --no-cache-dir -w "$CTX/wheels" "$RAIZ"
docker build -t auditoria-revision-web:1 -f "$CTX/Dockerfile" "$CTX"
