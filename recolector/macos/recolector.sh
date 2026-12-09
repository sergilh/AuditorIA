#!/bin/bash
# Recolector de AuditorIA para macOS. Solo lectura: no cambia nada ni instala nada.
#
# Lee la configuración de seguridad de este Mac y la guarda en un fichero JSON para la auditoría.
# No copia documentos, correos ni contraseñas.
#
# Uso:   bash recolector.sh [-u] [-s CARPETA]
#   -u   consulta además las actualizaciones pendientes (tarda 1 o 2 minutos y usa internet)
#   -s   carpeta donde guardar el fichero (por defecto, la actual); "-" lo escribe por la salida estándar
#        (así lo usa la sonda desde Windows: ssh usuario@mac "bash -s -- -s -" < recolector.sh)
#
# Con sudo se leen también Time Machine y algunos ajustes del sistema; sin sudo funciona igual,
# pero esas secciones quedan como no leídas.

VERSION_FORMATO=1
PENDIENTES=0
SALIDA="."
while getopts "us:" opcion; do
  case "$opcion" in
    u) PENDIENTES=1 ;;
    s) SALIDA="$OPTARG" ;;
    *) echo "Uso: bash recolector.sh [-u] [-s CARPETA]" >&2; exit 2 ;;
  esac
done

# Cadena JSON con comillas, o null si está vacía.
js() {
  if [ -z "$1" ]; then printf 'null'; return; fi
  printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n' ' ' | tr -d '\r')"
}
# Booleano JSON: 1 → true, 0 → false, vacío → null.
jb() { case "$1" in 1) printf 'true' ;; 0) printf 'false' ;; *) printf 'null' ;; esac; }
# Número JSON o null.
jn() { case "$1" in ''|*[!0-9]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }
# Lista JSON de cadenas, una por línea de la entrada.
jl() {
  primero=1; printf '['
  while IFS= read -r linea; do
    [ -z "$linea" ] && continue
    [ $primero -eq 1 ] || printf ','
    js "$linea"; primero=0
  done
  printf ']'
}
leer_pref() { defaults read "$1" "$2" 2>/dev/null; }

ERRORES=""
anotar_error() { ERRORES="$ERRORES$(if [ -n "$ERRORES" ]; then printf ','; fi)$(js "$1"):$(js "$2")"; }

# --- Equipo y sistema ---------------------------------------------------------------------------------
NOMBRE=$(scutil --get ComputerName 2>/dev/null || hostname)
MODELO=$(sysctl -n hw.model 2>/dev/null)
TIPO="sobremesa"
case "$MODELO" in *Book*) TIPO="portatil" ;; esac
if [ "$(sysctl -n kern.hv_vmm_present 2>/dev/null)" = "1" ]; then TIPO="virtual"; fi
VERSION=$(sw_vers -productVersion 2>/dev/null)
COMPILACION=$(sw_vers -buildVersion 2>/dev/null)
ARRANQUE=$(sysctl -n kern.boottime 2>/dev/null | sed -E 's/.*sec = ([0-9]+).*/\1/')
ES_ROOT=0; [ "$(id -u)" = "0" ] && ES_ROOT=1

# --- Protecciones del sistema -------------------------------------------------------------------------
FILEVAULT=$(fdesetup status 2>/dev/null | head -1)
FV=""; case "$FILEVAULT" in *"is On"*) FV=1 ;; *"is Off"*) FV=0 ;; esac
GK=""; case "$(spctl --status 2>&1)" in *"enabled"*) GK=1 ;; *"disabled"*) GK=0 ;; esac
SIP=""; case "$(csrutil status 2>&1)" in *"enabled"*) SIP=1 ;; *"disabled"*) SIP=0 ;; esac
FW_SALIDA=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)
FW=""; case "$FW_SALIDA" in *"enabled"*|*"State = 1"*|*"State = 2"*) FW=1 ;; *"disabled"*|*"State = 0"*) FW=0 ;; esac
SIGILO=""; case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>/dev/null)" in *"enabled"*|*"on"*) SIGILO=1 ;; *"disabled"*|*"off"*) SIGILO=0 ;; esac
XPROTECT=$(leer_pref /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info CFBundleShortVersionString)

# --- Administradores ----------------------------------------------------------------------------------
ADMINS=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership: *//' | tr ' ' '\n' | grep -v '^root$')
USUARIO=$(stat -f%Su /dev/console 2>/dev/null)
USUARIO_ADMIN=""
if [ -n "$USUARIO" ]; then
  if printf '%s\n' "$ADMINS" | grep -qx "$USUARIO"; then USUARIO_ADMIN=1; else USUARIO_ADMIN=0; fi
fi

# --- Bloqueo de pantalla ------------------------------------------------------------------------------
BLOQUEO_TXT=$(sysadminctl -screenLock status 2>&1 | tail -1)
BLOQUEO_RETRASO=""
case "$BLOQUEO_TXT" in
  *immediate*) BLOQUEO_RETRASO=0 ;;
  *"is off"*|*disabled*) BLOQUEO_RETRASO="" ;;
  *seconds*) BLOQUEO_RETRASO=$(printf '%s' "$BLOQUEO_TXT" | sed -E 's/.* ([0-9]+) seconds.*/\1/') ;;
esac
INACTIVIDAD=$(defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)
if [ -n "$USUARIO" ] && [ $ES_ROOT -eq 1 ]; then
  INACTIVIDAD=$(sudo -u "$USUARIO" defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)
fi
REPOSO_PANTALLA=$(pmset -g 2>/dev/null | awk '$1=="displaysleep"{print $2}')

# --- Actualizaciones ----------------------------------------------------------------------------------
SU=/Library/Preferences/com.apple.SoftwareUpdate
AUTO_COMPROBAR=$(leer_pref $SU AutomaticCheckEnabled)
AUTO_DESCARGAR=$(leer_pref $SU AutomaticDownload)
AUTO_MACOS=$(leer_pref $SU AutomaticallyInstallMacOSUpdates)
AUTO_SEGURIDAD=$(leer_pref $SU CriticalUpdateInstall)
AUTO_APPS=$(leer_pref /Library/Preferences/com.apple.commerce AutoUpdate)
# Historial de instalaciones (texto tal cual; la fecha se interpreta al importar).
HISTORIAL=$(softwareupdate --history 2>/dev/null | awk 'NR>2 && NF' | head -40)
PENDIENTES_JSON="null"
if [ $PENDIENTES -eq 1 ]; then
  PENDIENTES_JSON=$(softwareupdate -l 2>&1 | grep -E '^[[:space:]]*\* Label:' | sed -E 's/^[[:space:]]*\* Label: //' | jl)
fi

# --- Servicios de acceso ------------------------------------------------------------------------------
ESCUCHA=$(netstat -anp tcp 2>/dev/null | awk '$NF=="LISTEN"{print $4}' | grep -v '^127\.' | sed -E 's/.*\.([0-9]+)$/\1/' | sort -n -u)
SSH=0; printf '%s\n' "$ESCUCHA" | grep -qx 22 && SSH=1
PANTALLA_COMPARTIDA=0; printf '%s\n' "$ESCUCHA" | grep -qx 5900 && PANTALLA_COMPARTIDA=1
SMB=0; printf '%s\n' "$ESCUCHA" | grep -qx 445 && SMB=1

# --- Copias (Time Machine) ----------------------------------------------------------------------------
TM_DESTINOS=$(tmutil destinationinfo 2>/dev/null | awk -F': ' '/^Name/{print $2}')
TM_ULTIMA=""
TM_ULTIMA_RUTA=$(tmutil latestbackup 2>/dev/null)
case "$TM_ULTIMA_RUTA" in */*) TM_ULTIMA=$(basename "$TM_ULTIMA_RUTA" | sed -E 's/\.(backup|previous|inprogress)$//') ;; *) TM_ULTIMA_RUTA="" ;; esac
if [ -z "$TM_DESTINOS" ] && [ $ES_ROOT -eq 0 ]; then anotar_error "copias" "Time Machine solo se puede leer con sudo."; fi
TM_AUTO=$(leer_pref /Library/Preferences/com.apple.TimeMachine AutoBackup)

# --- Aplicaciones -------------------------------------------------------------------------------------
APPS="["
primera=1
for app in /Applications/*.app /Applications/*/*.app; do
  [ -d "$app" ] || continue
  info="$app/Contents/Info"
  nombre=$(leer_pref "$info" CFBundleName); [ -z "$nombre" ] && nombre=$(basename "$app" .app)
  version=$(leer_pref "$info" CFBundleShortVersionString)
  editor=$(leer_pref "$info" CFBundleIdentifier)
  [ $primera -eq 1 ] || APPS="$APPS,"
  APPS="$APPS{\"nombre\":$(js "$nombre"),\"version\":$(js "$version"),\"editor\":$(js "$editor")}"
  primera=0
done
APPS="$APPS]"
COPIAS_SOFTWARE=$(ls /Applications 2>/dev/null | grep -iE 'Backblaze|Carbon Copy|SuperDuper|Arq|Acronis|ChronoSync|Veeam|Synology|IDrive|Carbonite|Druva|CrashPlan|Code42' | sed 's/\.app$//')
ANTIVIRUS=$(ls /Applications 2>/dev/null | grep -iE 'Defender|Sophos|ESET|Bitdefender|Kaspersky|Norton|Avast|AVG|Malwarebytes|Intego|Trend Micro|SentinelOne|CrowdStrike|Falcon|Panda|McAfee|Webroot|WithSecure|F-Secure' | sed 's/\.app$//')

# --- Wifi ---------------------------------------------------------------------------------------------
# Red a la que está conectado y su seguridad (sin la clave). Las redes guardadas no indican su seguridad.
WIFI_ADAPTADOR=0; WIFI_RED=""; WIFI_SEGURIDAD=""
WIFI_TMP=$(mktemp -t auditoria-wifi) && {
  if system_profiler SPAirPortDataType -json > "$WIFI_TMP" 2>/dev/null; then
    plutil -extract SPAirPortDataType.0.spairport_airport_interfaces.0 json -o /dev/null "$WIFI_TMP" 2>/dev/null && WIFI_ADAPTADOR=1
    WIFI_RED=$(plutil -extract SPAirPortDataType.0.spairport_airport_interfaces.0.spairport_current_network_information._name raw -o - "$WIFI_TMP" 2>/dev/null)
    WIFI_SEGURIDAD=$(plutil -extract SPAirPortDataType.0.spairport_airport_interfaces.0.spairport_current_network_information.spairport_security_mode raw -o - "$WIFI_TMP" 2>/dev/null)
  else
    anotar_error "wifi" "No se pudo leer la wifi con system_profiler."
  fi
  rm -f "$WIFI_TMP"
}

# --- Resultado ----------------------------------------------------------------------------------------
if [ "$SALIDA" = "-" ]; then
  FICHERO=/dev/stdout
else
  mkdir -p "$SALIDA"
  NOMBRE_FICHERO=$(printf '%s' "$NOMBRE" | tr -c 'A-Za-z0-9_-' '-' )
  FICHERO="$SALIDA/auditoria-$NOMBRE_FICHERO-$(date +%Y%m%d-%H%M).json"
fi
{
  printf '{\n'
  printf '"formato":"auditoria-recolector","version":%s,"sistema_operativo":"macos",\n' "$VERSION_FORMATO"
  printf '"recogido":%s,\n' "$(js "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
  printf '"equipo":{"nombre":%s,"tipo":%s,"fabricante":"Apple","modelo":%s,"unido_a_dominio":null,"dominio":null,"ejecutado_como_administrador":%s},\n' \
    "$(js "$NOMBRE")" "$(js "$TIPO")" "$(js "$MODELO")" "$(jb $ES_ROOT)"
  printf '"sistema":{"nombre":"macOS","version":%s,"compilacion":%s,"ultimo_arranque_epoch":%s},\n' \
    "$(js "$VERSION")" "$(js "$COMPILACION")" "$(jn "$ARRANQUE")"
  printf '"protecciones":{"filevault":%s,"filevault_texto":%s,"gatekeeper":%s,"sip":%s,"xprotect_version":%s},\n' \
    "$(jb "$FV")" "$(js "$FILEVAULT")" "$(jb "$GK")" "$(jb "$SIP")" "$(js "$XPROTECT")"
  printf '"cortafuegos":{"activado":%s,"sigilo":%s},\n' "$(jb "$FW")" "$(jb "$SIGILO")"
  printf '"antivirus":{"productos":%s},\n' "$(printf '%s\n' "$ANTIVIRUS" | jl)"
  printf '"administradores":%s,\n' "$(printf '%s\n' "$ADMINS" | jl)"
  printf '"usuario_actual":{"nombre":%s,"es_administrador":%s},\n' "$(js "$USUARIO")" "$(jb "$USUARIO_ADMIN")"
  printf '"bloqueo":{"retraso_clave_segundos":%s,"texto":%s,"salvapantallas_segundos":%s,"reposo_pantalla_minutos":%s},\n' \
    "$(jn "$BLOQUEO_RETRASO")" "$(js "$BLOQUEO_TXT")" "$(jn "$INACTIVIDAD")" "$(jn "$REPOSO_PANTALLA")"
  printf '"parches":{"comprobar_auto":%s,"descargar_auto":%s,"instalar_macos_auto":%s,"instalar_seguridad_auto":%s,"apps_auto":%s,"historial":%s,"pendientes":%s},\n' \
    "$(jb "$AUTO_COMPROBAR")" "$(jb "$AUTO_DESCARGAR")" "$(jb "$AUTO_MACOS")" "$(jb "$AUTO_SEGURIDAD")" "$(jb "$AUTO_APPS")" \
    "$(printf '%s\n' "$HISTORIAL" | jl)" "$PENDIENTES_JSON"
  printf '"servicios":{"ssh":%s,"pantalla_compartida":%s,"compartir_archivos":%s,"puertos_escucha":[%s]},\n' \
    "$(jb $SSH)" "$(jb $PANTALLA_COMPARTIDA)" "$(jb $SMB)" "$(printf '%s\n' "$ESCUCHA" | grep -E '^[0-9]+$' | paste -sd, -)"
  printf '"copias":{"time_machine_destinos":%s,"time_machine_ultima":%s,"time_machine_auto":%s,"software":%s},\n' \
    "$(printf '%s\n' "$TM_DESTINOS" | jl)" "$(js "$TM_ULTIMA")" "$(jb "$TM_AUTO")" "$(printf '%s\n' "$COPIAS_SOFTWARE" | jl)"
  printf '"wifi":{"adaptador":%s,"conectada":%s,"seguridad":%s,"perfiles":null},\n' "$(jb $WIFI_ADAPTADOR)" "$(js "$WIFI_RED")" "$(js "$WIFI_SEGURIDAD")"
  printf '"software":%s,\n' "$APPS"
  printf '"red":null,"directorio":null,\n'
  printf '"errores":{%s}\n' "$ERRORES"
  printf '}\n'
} > "$FICHERO"

if [ "$SALIDA" != "-" ]; then
  echo "Listo. Fichero para la auditoría: $FICHERO"
  if [ $ES_ROOT -eq 0 ]; then echo "Aviso: sin sudo no se han podido leer Time Machine ni algunos ajustes."; fi
fi
