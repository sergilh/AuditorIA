#!/bin/bash
# Recolector de AuditorIA para Linux (servidores y puestos). Solo lectura: no cambia nada ni instala nada.
#
# Lee la configuración de seguridad de este equipo y la guarda en un fichero JSON para la auditoría.
# No copia documentos, correos, claves ni contraseñas: de la configuración de SSH solo lee tres ajustes.
#
# Uso:   bash recolector.sh [-s CARPETA]
#   -s   carpeta donde guardar el fichero (por defecto, la actual); "-" lo escribe por la salida estándar
#        (así lo usa la sonda desde Windows: ssh usuario@servidor "bash -s -- -s -" < recolector.sh)
#
# Con sudo se leen también la configuración efectiva de SSH y el cortafuegos; sin sudo funciona igual,
# pero esas partes pueden quedar como no leídas.

VERSION_FORMATO=1
SALIDA="."
while getopts "s:" opcion; do
  case "$opcion" in
    s) SALIDA="$OPTARG" ;;
    *) echo "Uso: bash recolector.sh [-s CARPETA]" >&2; exit 2 ;;
  esac
done
export LC_ALL=C

js() {
  if [ -z "$1" ]; then printf 'null'; return; fi
  printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n' ' ' | tr -d '\r' | tr -d '\000-\037')"
}
jb() { case "$1" in 1) printf 'true' ;; 0) printf 'false' ;; *) printf 'null' ;; esac; }
jn() { case "$1" in ''|*[!0-9]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }
jl() {
  primero=1; printf '['
  while IFS= read -r linea; do
    [ -z "$linea" ] && continue
    [ $primero -eq 1 ] || printf ','
    js "$linea"; primero=0
  done
  printf ']'
}
hay() { command -v "$1" >/dev/null 2>&1; }
activo() { hay systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }

ERRORES=""
anotar_error() { ERRORES="$ERRORES$(if [ -n "$ERRORES" ]; then printf ','; fi)$(js "$1"):$(js "$2")"; }

# --- Equipo y sistema ---------------------------------------------------------------------------------
NOMBRE=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null)
NOMBRE=${NOMBRE%%.*}
FABRICANTE=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
MODELO=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
VIRTUAL=""
if hay systemd-detect-virt; then VIRTUAL=$(systemd-detect-virt 2>/dev/null); [ "$VIRTUAL" = "none" ] && VIRTUAL=""; fi
TIPO="servidor"
if ls /sys/class/power_supply/BAT* >/dev/null 2>&1; then TIPO="portatil"
elif hay systemctl && [ "$(systemctl get-default 2>/dev/null)" = "graphical.target" ] && [ -z "$VIRTUAL" ]; then TIPO="sobremesa"; fi
ES_ROOT=0; [ "$(id -u)" = "0" ] && ES_ROOT=1
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
fi
DISTRO_NOMBRE="${PRETTY_NAME:-${NAME:-Linux}}"
DISTRO_ID="${ID:-}"
DISTRO_PARECIDA="${ID_LIKE:-}"
DISTRO_VERSION="${VERSION_ID:-}"
NUCLEO=$(uname -r 2>/dev/null)
ARRANQUE=""
if [ -r /proc/stat ]; then ARRANQUE=$(awk '/^btime/ {print $2}' /proc/stat); fi
UNIDO=""
if hay realm && realm list 2>/dev/null | grep -q 'domain-name'; then UNIDO=1; fi

# --- Actualizaciones ----------------------------------------------------------------------------------
GESTOR=""; PENDIENTES=""; PENDIENTES_SEG=""; ULTIMA=""; AUTO=""
if hay apt-get && hay dpkg; then
  GESTOR="apt"
  SIM=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null)
  if [ -n "$SIM" ]; then
    PENDIENTES=$(printf '%s\n' "$SIM" | grep -c '^Inst ')
    PENDIENTES_SEG=$(printf '%s\n' "$SIM" | grep '^Inst ' | grep -ci 'security')
  else
    anotar_error "parches" "No se pudo simular la actualización con apt-get."
  fi
  ULTIMA=$(ls -t --time-style=+%s -l /var/lib/dpkg/info/*.list 2>/dev/null | head -1 | awk '{print $6}')
  if [ -r /var/log/apt/history.log ]; then
    F=$(grep '^End-Date:' /var/log/apt/history.log 2>/dev/null | tail -1 | cut -d' ' -f2-)
    [ -n "$F" ] && ULTIMA=$(date -d "$F" +%s 2>/dev/null || echo "$ULTIMA")
  fi
  AUTO=0
  if dpkg -s unattended-upgrades >/dev/null 2>&1 && \
     grep -rhsE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"(1|always)"' /etc/apt/apt.conf.d/ >/dev/null; then AUTO=1; fi
elif hay dnf || hay yum; then
  GESTOR=$(hay dnf && echo dnf || echo yum)
  SALIDA_CU=$($GESTOR -q -C check-update 2>/dev/null); CODIGO=$?
  if [ $CODIGO -eq 100 ] || [ $CODIGO -eq 0 ]; then
    PENDIENTES=$(printf '%s\n' "$SALIDA_CU" | grep -cE '^[A-Za-z0-9_.+-]+\.[a-z0-9_]+[[:space:]]')
    PENDIENTES_SEG=$($GESTOR -q -C updateinfo list --security 2>/dev/null | grep -cE '^[A-Z]+-')
  else
    anotar_error "parches" "No se pudieron consultar las actualizaciones con $GESTOR (sin caché)."
  fi
  ULTIMA=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1)
  AUTO=0
  for t in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron; do
    if hay systemctl && systemctl is-enabled --quiet "$t" 2>/dev/null; then AUTO=1; fi
  done
elif hay zypper; then
  GESTOR="zypper"
  PENDIENTES_SEG=$(zypper -q --no-refresh list-patches --category security 2>/dev/null | grep -c '|.*security')
  ULTIMA=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1)
else
  anotar_error "parches" "Gestor de paquetes desconocido."
fi

# --- Protecciones -------------------------------------------------------------------------------------
FW=""; FW_HERRAMIENTA=""
if activo firewalld; then FW=1; FW_HERRAMIENTA="firewalld"
elif [ -r /etc/ufw/ufw.conf ] && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf && activo ufw; then FW=1; FW_HERRAMIENTA="ufw"
elif [ "$ES_ROOT" = "1" ] && hay nft && [ "$(nft list ruleset 2>/dev/null | grep -c 'drop\|reject')" -gt 0 ]; then FW=1; FW_HERRAMIENTA="nftables"
elif [ "$ES_ROOT" = "1" ] && hay iptables && iptables -S 2>/dev/null | grep -qE '^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)'; then FW=1; FW_HERRAMIENTA="iptables"
elif activo nftables; then FW=1; FW_HERRAMIENTA="nftables"
elif activo netfilter-persistent; then FW=1; FW_HERRAMIENTA="iptables-persistent"
elif [ "$ES_ROOT" = "1" ]; then FW=0
else anotar_error "cortafuegos" "Sin sudo no se ven las reglas de nftables o iptables."
fi

# Antivirus o EDR: servicios y procesos conocidos (no se consulta nada más).
PROCESOS=$(ps -eo comm= 2>/dev/null | sort -u)
ANTIVIRUS=""
for par in "clamd:ClamAV" "freshclam:ClamAV (firmas)" "falcon-sensor:CrowdStrike Falcon" "falcond:CrowdStrike Falcon" \
           "s1-agent:SentinelOne" "sentinelone:SentinelOne" "wdavdaemon:Microsoft Defender for Endpoint" \
           "wazuh-agentd:Wazuh" "ossec-agentd:OSSEC" "elastic-agent:Elastic Defend" "sophos-spl:Sophos" "savd:Sophos" \
           "esets:ESET" "oaeventd:ESET" "bdsec:Bitdefender" "epagd:Bitdefender" "ds_agent:Trend Micro" \
           "traps_pmd:Cortex XDR" "pmd:Cortex XDR" "kesl:Kaspersky" "cbagentd:Carbon Black" "huntress-agent:Huntress"; do
  proceso=${par%%:*}; producto=${par#*:}
  if printf '%s\n' "$PROCESOS" | grep -qx "$proceso"; then ANTIVIRUS="$ANTIVIRUS$producto"$'\n'; fi
done
ANTIVIRUS=$(printf '%s' "$ANTIVIRUS" | sort -u)

CIFRADO=""
if hay lsblk; then
  if lsblk -rno TYPE 2>/dev/null | grep -qx crypt; then CIFRADO=1; else CIFRADO=0; fi
fi

# Administradores: miembros de sudo, wheel o admin, y cuentas con UID 0 que no son root.
ADMINS=$( { for g in sudo wheel admin; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' '\n'; done;
            awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd; } | grep -v '^$' | sort -u)
ROOT_CON_CLAVE=""
if [ "$ES_ROOT" = "1" ] && [ -r /etc/shadow ]; then
  case "$(awk -F: '$1 == "root" {print substr($2,1,1)}' /etc/shadow)" in '!'|'*') ROOT_CON_CLAVE=0 ;; '') ROOT_CON_CLAVE=0 ;; *) ROOT_CON_CLAVE=1 ;; esac
fi
CUENTAS=$(awk -F: '$3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd)

# --- SSH (solo tres ajustes de la configuración) -----------------------------------------------------
SSH_ACTIVO=0
if activo ssh || activo sshd; then SSH_ACTIVO=1; fi
RAIZ_SSH=""; CLAVE_SSH=""; PUERTO_SSH=""; ORIGEN_SSH=""
if [ "$ES_ROOT" = "1" ] && hay sshd && CONF=$(sshd -T 2>/dev/null); then
  ORIGEN_SSH="sshd -T"
else
  # Sin sudo: los ficheros (sshd usa el primer valor que encuentra; los .conf incluidos van antes si se incluyen arriba).
  CONF=$(cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | sed 's/#.*//' | tr 'A-Z' 'a-z')
  [ -n "$CONF" ] && ORIGEN_SSH="ficheros"
fi
if [ -n "$CONF" ]; then
  valor() { printf '%s\n' "$CONF" | awk -v k="$1" 'tolower($1) == k {print tolower($2); exit}'; }
  RAIZ_SSH=$(valor permitrootlogin); CLAVE_SSH=$(valor passwordauthentication); PUERTO_SSH=$(valor port)
  # Valores por defecto de OpenSSH cuando no se indican.
  RAIZ_SSH=${RAIZ_SSH:-prohibit-password}; CLAVE_SSH=${CLAVE_SSH:-yes}; PUERTO_SSH=${PUERTO_SSH:-22}
elif [ "$SSH_ACTIVO" = "1" ]; then
  anotar_error "ssh" "No se pudo leer la configuración de SSH."
fi

# Puertos TCP abiertos a la red (no solo en el propio equipo).
ESCUCHA=""
if hay ss; then
  ESCUCHA=$(ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1)' | sed -E 's/.*:([0-9]+)$/\1/' | sort -nu)
fi
SAMBA=0; activo smbd && SAMBA=1
NFS=0; activo nfs-server && NFS=1

# --- Registros y hora ---------------------------------------------------------------------------------
JOURNAL_PERSISTENTE=0
if [ -d /var/log/journal ] || grep -qsE '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*persistent' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; then JOURNAL_PERSISTENTE=1; fi
AUDITD=0; activo auditd && AUDITD=1
REENVIO=0
if grep -qsE '^[^#]*(@@?[A-Za-z0-9\[]|action\(.*type="omfwd")' /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf; then REENVIO=1; fi
AGENTES_REGISTRO=""
for par in "filebeat:Filebeat" "elastic-agent:Elastic Agent" "wazuh-agentd:Wazuh" "splunkd:Splunk" "fluent-bit:Fluent Bit" \
           "td-agent-bit:Fluent Bit" "nxlog:NXLog" "azuremonitoragent:Azure Monitor Agent" "datadog-agent:Datadog" \
           "ir_agent:Rapid7 Insight" "falcon-sensor:CrowdStrike Falcon" "s1-agent:SentinelOne" "wdavdaemon:Microsoft Defender for Endpoint"; do
  proceso=${par%%:*}; producto=${par#*:}
  if printf '%s\n' "$PROCESOS" | grep -qx "$proceso"; then AGENTES_REGISTRO="$AGENTES_REGISTRO$producto"$'\n'; fi
done
AGENTES_REGISTRO=$(printf '%s' "$AGENTES_REGISTRO" | sort -u)
HORA=""
for s in chronyd chrony systemd-timesyncd ntpd ntp ntpsec; do
  if activo "$s"; then HORA="$s"; break; fi
done
if [ -z "$HORA" ] && hay timedatectl && timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qx yes; then HORA="ntp"; fi

# --- Copias -------------------------------------------------------------------------------------------
COPIAS=""
for par in "restic:restic" "borg:BorgBackup" "borgmatic:borgmatic" "rsnapshot:rsnapshot" "duplicity:Duplicity" \
           "bacula-fd:Bacula" "bareos-fd:Bareos" "veeamservice:Veeam Agent for Linux" "urbackupclientbackend:UrBackup" \
           "proxmox-backup-client:Proxmox Backup" "timeshift:Timeshift" "duplicati-server:Duplicati" "rclone:rclone"; do
  programa=${par%%:*}; producto=${par#*:}
  if hay "$programa" || printf '%s\n' "$PROCESOS" | grep -qx "$programa"; then COPIAS="$COPIAS$producto"$'\n'; fi
done
COPIAS=$(printf '%s' "$COPIAS" | sort -u)
PROGRAMADAS=$(cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null |
  grep -v '^[[:space:]]*#' | grep -ciE 'restic|borg|rsnapshot|duplicity|rsync|tar |pg_dump|mysqldump|rclone|backup')
if hay systemctl; then
  TEMPORIZADORES=$(systemctl list-timers --all --no-legend 2>/dev/null | grep -ciE 'backup|restic|borg|snapshot')
  PROGRAMADAS=$(( ${PROGRAMADAS:-0} + ${TEMPORIZADORES:-0} ))
fi

# --- Programas de servidor (con versión; para saber qué hay, no para buscar CVE: las distribuciones
#     corrigen fallos sin cambiar la versión, por eso se usan las actualizaciones pendientes) -----------
CLAVE_PROGRAMAS='^(openssh-server|apache2|httpd|nginx|mariadb-server|mysql-server|postgresql[0-9-]*|samba|php[0-9.]*|php-fpm|docker-ce|docker.io|containerd.io|tomcat[0-9]*|bind9|bind|postfix|exim4|dovecot-core|dovecot|vsftpd|proftpd.*|openvpn|wireguard-tools|zabbix-agent2?|webmin|cockpit|proxmox-ve|pve-manager|nextcloud.*|gitlab-ce|jenkins|elasticsearch|redis-server|redis|mongodb-org|ollama)$'
if [ "$GESTOR" = "apt" ]; then
  PROGRAMAS=$(dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Abbrev}\n' 2>/dev/null | awk -F'\t' '$3 ~ /^ii/' |
    awk -F'\t' -v re="$CLAVE_PROGRAMAS" '$1 ~ re {print $1 "\t" $2}')
elif hay rpm; then
  PROGRAMAS=$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk -F'\t' -v re="$CLAVE_PROGRAMAS" '$1 ~ re')
fi
programas_json() {
  primero=1; printf '['
  while IFS="$(printf '\t')" read -r n v; do
    [ -z "$n" ] && continue
    [ $primero -eq 1 ] || printf ','
    printf '{"nombre":%s,"version":%s,"editor":%s}' "$(js "$n")" "$(js "$v")" "$(js "$DISTRO_ID")"; primero=0
  done
  printf ']'
}

# --- Resultado ----------------------------------------------------------------------------------------
generar() {
  printf '{\n'
  printf '"formato":"auditoria-recolector","version":%s,"sistema_operativo":"linux",\n' "$VERSION_FORMATO"
  printf '"recogido":%s,\n' "$(js "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
  printf '"equipo":{"nombre":%s,"tipo":%s,"fabricante":%s,"modelo":%s,"virtualizacion":%s,"unido_a_dominio":%s,"dominio":null,"ejecutado_como_administrador":%s},\n' \
    "$(js "$NOMBRE")" "$(js "$TIPO")" "$(js "$FABRICANTE")" "$(js "$MODELO")" "$(js "$VIRTUAL")" \
    "$(jb "$UNIDO")" "$(jb $ES_ROOT)"
  printf '"sistema":{"nombre":%s,"id":%s,"id_parecida":%s,"version":%s,"nucleo":%s,"ultimo_arranque_epoch":%s},\n' \
    "$(js "$DISTRO_NOMBRE")" "$(js "$DISTRO_ID")" "$(js "$DISTRO_PARECIDA")" "$(js "$DISTRO_VERSION")" "$(js "$NUCLEO")" "$(jn "$ARRANQUE")"
  printf '"parches":{"gestor":%s,"pendientes":%s,"pendientes_seguridad":%s,"ultima_instalacion_epoch":%s,"automaticas":%s},\n' \
    "$(js "$GESTOR")" "$(jn "$PENDIENTES")" "$(jn "$PENDIENTES_SEG")" "$(jn "$ULTIMA")" "$(jb "$AUTO")"
  printf '"protecciones":{"disco_cifrado":%s},\n' "$(jb "$CIFRADO")"
  printf '"cortafuegos":{"activado":%s,"herramienta":%s},\n' "$(jb "$FW")" "$(js "$FW_HERRAMIENTA")"
  printf '"antivirus":{"productos":%s},\n' "$(printf '%s\n' "$ANTIVIRUS" | jl)"
  printf '"administradores":%s,\n' "$(printf '%s\n' "$ADMINS" | jl)"
  printf '"cuentas":{"con_acceso":%s,"root_con_clave":%s},\n' "$(printf '%s\n' "$CUENTAS" | jl)" "$(jb "$ROOT_CON_CLAVE")"
  printf '"bloqueo":null,\n'
  printf '"servicios":{"ssh":%s,"ssh_config":{"origen":%s,"permitrootlogin":%s,"passwordauthentication":%s,"puerto":%s},"samba":%s,"nfs":%s,"puertos_escucha":[%s]},\n' \
    "$(jb $SSH_ACTIVO)" "$(js "$ORIGEN_SSH")" "$(js "$RAIZ_SSH")" "$(js "$CLAVE_SSH")" "$(jn "$PUERTO_SSH")" "$(jb $SAMBA)" "$(jb $NFS)" \
    "$(printf '%s\n' "$ESCUCHA" | grep -E '^[0-9]+$' | paste -sd, -)"
  printf '"registros":{"journal_persistente":%s,"auditd":%s,"reenvio_syslog":%s,"agentes":%s,"hora_origen":%s},\n' \
    "$(jb $JOURNAL_PERSISTENTE)" "$(jb $AUDITD)" "$(jb $REENVIO)" "$(printf '%s\n' "$AGENTES_REGISTRO" | jl)" "$(js "$HORA")"
  printf '"copias":{"software":%s,"tareas_programadas":%s},\n' "$(printf '%s\n' "$COPIAS" | jl)" "$(jn "$PROGRAMADAS")"
  printf '"software":%s,\n' "$(printf '%s\n' "$PROGRAMAS" | programas_json)"
  printf '"red":null,"directorio":null,"wifi":null,\n'
  printf '"errores":{%s}\n' "$ERRORES"
  printf '}\n'
}

if [ "$SALIDA" = "-" ]; then
  generar
else
  mkdir -p "$SALIDA"
  NOMBRE_FICHERO=$(printf '%s' "$NOMBRE" | tr -c 'A-Za-z0-9_-' '-')
  FICHERO="$SALIDA/auditoria-$NOMBRE_FICHERO-$(date +%Y%m%d-%H%M).json"
  generar > "$FICHERO"
  echo "Listo. Fichero para la auditoría: $FICHERO"
  if [ $ES_ROOT -eq 0 ]; then echo "Aviso: sin sudo no se han podido leer algunos ajustes (cortafuegos, SSH efectivo)."; fi
fi
