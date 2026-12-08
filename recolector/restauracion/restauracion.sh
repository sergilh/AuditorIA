#!/bin/bash
# Prueba de restauración de AuditorIA para macOS (solo lectura). Igual que restauracion.ps1:
#   1. Restaura con Time Machine (u otro programa) una carpeta de trabajo en una carpeta NUEVA.
#   2. bash restauracion.sh -o ORIGINAL -r RESTAURADA -f AAAA-MM-DD [-s SISTEMA] [-m MINUTOS] [-d SALIDA]
# Compara con SHA-256 los ficheros que no han cambiado desde la fecha de la copia. No cambia ni borra nada.

ORIGINAL=""; RESTAURADA=""; FECHA=""; SISTEMA=""; MINUTOS=""; SALIDA="."; MAX=3000
while getopts "o:r:f:s:m:d:" op; do
  case "$op" in
    o) ORIGINAL="$OPTARG" ;; r) RESTAURADA="$OPTARG" ;; f) FECHA="$OPTARG" ;;
    s) SISTEMA="$OPTARG" ;; m) MINUTOS="$OPTARG" ;; d) SALIDA="$OPTARG" ;;
    *) echo "Uso: bash restauracion.sh -o ORIGINAL -r RESTAURADA -f AAAA-MM-DD [-s SISTEMA] [-m MINUTOS]" >&2; exit 2 ;;
  esac
done
[ -d "$ORIGINAL" ] && [ -d "$RESTAURADA" ] || { echo "Indica las dos carpetas con -o y -r." >&2; exit 2; }
case "$FECHA" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) echo "Fecha de la copia con -f AAAA-MM-DD." >&2; exit 2 ;; esac
O=$(cd "$ORIGINAL" && pwd -P); R=$(cd "$RESTAURADA" && pwd -P)
case "$R/" in "$O/"*) echo "La carpeta restaurada tiene que ser distinta de la original y no estar dentro." >&2; exit 2 ;; esac
LIMITE=$(( $(date -j -f "%Y-%m-%d %H:%M:%S" "$FECHA 00:00:00" +%s 2>/dev/null || date -d "$FECHA" +%s) + 86400 ))

js() { printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\n\r')"; }
mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }  # GNU o macOS
COMPARADOS=0; COINCIDEN=0; DISTINTOS=0; FALTAN=0; POSTERIORES=0; EJEMPLOS=""
while IFS= read -r -d '' f; do
  [ $COMPARADOS -ge $MAX ] && break
  if [ "$(mtime "$f")" -ge "$LIMITE" ]; then POSTERIORES=$((POSTERIORES+1)); continue; fi
  rel="${f#$O/}"; COMPARADOS=$((COMPARADOS+1))
  if [ ! -f "$R/$rel" ]; then FALTAN=$((FALTAN+1)); [ $FALTAN -le 5 ] && EJEMPLOS="$EJEMPLOS${EJEMPLOS:+,}$(js "falta: $rel")"; continue; fi
  a=$(shasum -a 256 "$f" | cut -d' ' -f1); b=$(shasum -a 256 "$R/$rel" | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then COINCIDEN=$((COINCIDEN+1)); else DISTINTOS=$((DISTINTOS+1)); [ $DISTINTOS -le 5 ] && EJEMPLOS="$EJEMPLOS${EJEMPLOS:+,}$(js "distinto: $rel")"; fi
done < <(find "$O" -type f -print0)

EQUIPO=$(scutil --get ComputerName 2>/dev/null || hostname)
mkdir -p "$SALIDA"
FICHERO="$SALIDA/restauracion-$(printf '%s' "$EQUIPO" | tr -c 'A-Za-z0-9_-' '-')-$(date +%Y%m%d-%H%M).json"
case "$MINUTOS" in ''|*[!0-9]*) MIN_JSON=null ;; *) MIN_JSON=$MINUTOS ;; esac
LIMITE_ALCANZADO=false; [ $COMPARADOS -ge $MAX ] && LIMITE_ALCANZADO=true
printf '{"formato":"auditoria-restauracion","version":1,"equipo":%s,"recogido":%s,"sistema":%s,"fecha_copia":%s,"minutos":%s,"comparados":%s,"coinciden":%s,"distintos":%s,"faltan":%s,"posteriores":%s,"limite_alcanzado":%s,"ejemplos":[%s]}\n' \
  "$(js "$EQUIPO")" "$(js "$(date -u +%Y-%m-%dT%H:%M:%SZ)")" "$(js "$SISTEMA")" "$(js "$FECHA")" "$MIN_JSON" \
  "$COMPARADOS" "$COINCIDEN" "$DISTINTOS" "$FALTAN" "$POSTERIORES" "$LIMITE_ALCANZADO" "$EJEMPLOS" > "$FICHERO"
echo "Comparados $COMPARADOS: $COINCIDEN idénticos, $DISTINTOS distintos, $FALTAN faltan ($POSTERIORES modificados después de la copia, no cuentan)."
echo "Fichero para la auditoría: $FICHERO"
