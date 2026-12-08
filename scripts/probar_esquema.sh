#!/usr/bin/env bash
# Aplica la migración en un PostgreSQL temporal y comprueba la seguridad por filas.
# Requiere PostgreSQL 15+ instalado (initdb, pg_ctl, psql en el PATH o en PGBIN).
set -euo pipefail
RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
PGBIN="${PGBIN:-$(dirname "$(command -v initdb 2>/dev/null || ls -d /usr/lib/postgresql/*/bin/initdb | tail -1)")}"
TMP="$(mktemp -d)"
PUERTO="${PUERTO:-55432}"
trap '"$PGBIN/pg_ctl" -D "$TMP/data" stop -m fast >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT
"$PGBIN/initdb" -D "$TMP/data" -A trust -U postgres >/dev/null
"$PGBIN/pg_ctl" -D "$TMP/data" -o "-k $TMP -p $PUERTO -c listen_addresses=" -l "$TMP/log" -w start >/dev/null
PSQL=(psql -h "$TMP" -p "$PUERTO" -U postgres -v ON_ERROR_STOP=1 -q -X)
"${PSQL[@]}" -c "create database prueba"
"${PSQL[@]}" -d prueba -f "$RAIZ/tests/sql/stub_supabase.sql"
for m in "$RAIZ"/supabase/migrations/*.sql; do "${PSQL[@]}" -d prueba -f "$m"; done
"${PSQL[@]}" -d prueba -t -f "$RAIZ/tests/sql/prueba_rls.sql" | grep -q "RLS OK" && echo "Esquema y RLS: OK"
