"""Lee los ficheros del recolector (Windows, macOS y Linux) y los convierte en evidencias de la instantánea.

Cada fichero describe un equipo. Se normaliza a `Equipo`, con los mismos campos para los dos sistemas,
y se guardan como evidencias tanto los datos normalizados como los originales que los justifican.
Los nombres de usuario se sustituyen por seudónimos de la instantánea.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from auditoria.conectores.m365 import WINDOWS_COMPILACION_MINIMA
from auditoria.instantanea import Evidencia, Instantanea, Recogida
from auditoria.recolector.vigilancia import de_linux, de_windows

FORMATO = "auditoria-recolector"
FORMATO_SONDA = "auditoria-sonda"  # sonda.json: qué ordenadores intentó leer la sonda y con qué resultado
FORMATO_VULNERABILIDADES = "auditoria-vulnerabilidades-red"  # lo genera vulnerabilidades_red.py
FORMATO_VULN_SOFTWARE = "auditoria-vulnerabilidades-software"  # lo genera vulnerabilidades_software.py
FORMATO_RESTAURACION = "auditoria-restauracion"  # recolector/restauracion: prueba de restauración de una copia
MAX_FICHERO = 30 * 1024 * 1024
MAX_ZIP = 300 * 1024 * 1024  # descomprimido: una oficina grande con la sonda no llega a esto
MAX_MIEMBROS_ZIP = 500
DEMO = Path(__file__).parent / "demo"

# Último día con soporte de cada versión de Windows Server, por compilación (Microsoft Lifecycle). Server 2012 R2
# (9600) y anteriores ya no tienen. No cuenta el soporte ampliado de pago (ESU): eso lo ajusta el consultor.
SERVIDOR_FIN_SOPORTE = {14393: date(2027, 1, 12), 17763: date(2029, 1, 9)}  # 2016 y 2019
SERVIDOR_COMPILACION_MINIMA = min(SERVIDOR_FIN_SOPORTE)
# Apple publica parches para la versión actual y las dos anteriores: a diciembre de 2026, 27, 26 y 15.
MACOS_MINIMO = 15


class ErrorRecolector(ValueError):
    pass


@dataclass
class Equipo:
    """Lo que interesa de un equipo, igual para Windows y macOS. None = no se pudo saber."""

    nombre: str
    so: str  # windows | macos | linux
    tipo: str  # portatil | sobremesa | servidor | virtual
    sistema: str
    version: str | None
    soportado: bool | None
    recogido: str
    antivirus_ok: bool | None = None
    antivirus: list[str] = field(default_factory=list)
    cortafuegos_ok: bool | None = None
    cifrado_ok: bool | None = None
    bloqueo_segundos: int | None = None  # tiempo hasta pedir contraseña; None = sin bloqueo o desconocido
    bloqueo_conocido: bool = False
    administradores: list[str] = field(default_factory=list)  # seudónimos de usuarios con permisos de administrador
    dias_ultimo_parche: int | None = None
    actualizaciones_auto: bool | None = None
    macros: str | None = None  # directiva | predeterminado | permitidas (solo Windows)
    usb_controlado: bool | None = None
    autoarranque_desactivado: bool | None = None
    servicios_riesgo: list[str] = field(default_factory=list)
    copias: list[str] = field(default_factory=list)
    copia_reciente: bool | None = None  # True: se ha visto una copia correcta en los últimos días
    edr: list[str] | None = None  # productos de detección y respuesta; None = no se pudo saber
    avisos: dict[str, str] = field(default_factory=dict)


def leer(ruta: Path) -> dict:
    from auditoria import cifrado

    crudo = cifrado.leer_bytes(Path(ruta))
    try:
        texto = crudo.decode("utf-16" if crudo[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
        datos = json.loads(texto)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ErrorRecolector(f"{Path(ruta).name}: no es un JSON válido ({exc}).") from exc
    if isinstance(datos, dict) and datos.get("sistema_operativo") == "windows":
        # PowerShell 5.1 escribe {} cuando una sección no devolvió nada: es «sin dato», no un objeto vacío
        # (si no, p. ej. un cifrado {} se leería como «disco sin cifrar» o unas carpetas {} como una carpeta).
        datos = {k: (None if v == {} else v) for k, v in datos.items()}
    if isinstance(datos, dict) and datos.get("formato") == FORMATO_VULNERABILIDADES:
        if datos.get("version") != 1 or not isinstance(datos.get("dispositivos"), list):
            raise ErrorRecolector(f"{Path(ruta).name}: análisis de vulnerabilidades no válido.")
        return datos
    if isinstance(datos, dict) and datos.get("formato") == FORMATO_VULN_SOFTWARE:
        if datos.get("version") != 1 or not isinstance(datos.get("programas"), list):
            raise ErrorRecolector(f"{Path(ruta).name}: análisis de vulnerabilidades de programas no válido.")
        return datos
    if isinstance(datos, dict) and datos.get("formato") == FORMATO_RESTAURACION:
        if datos.get("version") != 1 or not all(isinstance(datos.get(k), int) and datos[k] >= 0
                                                 for k in ("comparados", "coinciden", "distintos", "faltan")):
            raise ErrorRecolector(f"{Path(ruta).name}: prueba de restauración no válida.")
        if _fecha(str(datos.get("fecha_copia") or "")) is None:
            raise ErrorRecolector(f"{Path(ruta).name}: falta la fecha de la copia.")
        return datos
    if isinstance(datos, dict) and datos.get("formato") == FORMATO_SONDA:
        if datos.get("version") != 1 or not isinstance(datos.get("objetivos"), list):
            raise ErrorRecolector(f"{Path(ruta).name}: resumen de la sonda no válido.")
        return datos
    if not isinstance(datos, dict) or datos.get("formato") != FORMATO:
        raise ErrorRecolector(f"{Path(ruta).name}: no es un fichero del recolector de AuditorIA.")
    if datos.get("version") != 1:
        raise ErrorRecolector(f"{Path(ruta).name}: versión del recolector no soportada ({datos.get('version')}).")
    if datos.get("sistema_operativo") not in ("windows", "macos", "linux"):
        raise ErrorRecolector(f"{Path(ruta).name}: sistema operativo desconocido.")
    return datos


def _int(v) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


DIAS_COPIA_RECIENTE = 8  # una copia semanal que funciona, con un día de margen


def _dias_desde(v, recogido: datetime | None) -> int | None:
    """Días entre una fecha (ISO o la de Time Machine, 2026-12-07-101500) y la recogida."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(v or ""))
    if not m or recogido is None:
        return None
    try:
        fecha = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0, (recogido - fecha).days)


def _fecha(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _sin_repetir(herramientas: list[dict]) -> list[dict]:
    vistas, salida = set(), []
    for h in herramientas:
        if h.get("herramienta") not in vistas:
            vistas.add(h.get("herramienta"))
            salida.append(h)
    return salida


def _lista(v) -> list:
    """PowerShell convierte una lista de un elemento en el elemento suelto, y una vacía en null o en {}."""
    if v is None or v == {}:
        return []
    return v if isinstance(v, list) else [v]


# --- Windows ------------------------------------------------------------------------------------------

def _bloqueo_por_suspension(b: dict, tipo: str) -> int | None:
    """Segundos hasta que el equipo se suspende y pide la contraseña al volver (None si no ocurre siempre).

    En un sobremesa cuenta la corriente; en un portátil, lo peor entre corriente y batería."""
    suspension, clave = b.get("suspension_segundos"), b.get("clave_al_volver")
    if not isinstance(suspension, dict) or not isinstance(clave, dict):
        return None
    valores = []
    for fuente in (("ac",) if tipo != "portatil" else ("ac", "dc")):
        segundos = _int(suspension.get(fuente))
        if not segundos or str(clave.get(fuente)) != "1":
            return None  # nunca se suspende, o no pide contraseña al volver
        valores.append(segundos)
    return max(valores)


def servidor_soportado(compilacion: int, fecha: date) -> bool:
    """Si esa versión de Windows Server tenía soporte normal del fabricante en `fecha` (el día de la recogida)."""
    if compilacion < SERVIDOR_COMPILACION_MINIMA:
        return False
    fin = SERVIDOR_FIN_SOPORTE.get(compilacion)
    return fin is None or fecha <= fin


def _windows(d: dict, inst: Instantanea) -> Equipo:
    eq, so = d.get("equipo") or {}, d.get("sistema") or {}
    errores = d.get("errores") or {}
    compilacion = _int(so.get("compilacion"))
    tipo = eq.get("tipo") or "sobremesa"
    edicion = (so.get("edicion") or "").lower()
    es_servidor = tipo == "servidor" or "Server" in (so.get("nombre") or "")
    if compilacion is None:
        soportado = None
    elif es_servidor:
        soportado = servidor_soportado(compilacion, (_fecha(d.get("recogido")) or datetime.now(timezone.utc)).date())
    else:
        soportado = compilacion >= WINDOWS_COMPILACION_MINIMA
    if soportado is False and ("enterprise" in edicion or "education" in edicion or "ltsc" in edicion):
        soportado = None  # Las ediciones Enterprise, Education y LTSC tienen otros plazos: lo decide el consultor.
    e = Equipo(nombre=eq.get("nombre") or "?", so="windows", tipo=tipo, sistema=so.get("nombre") or "Windows",
               version=so.get("version_visible") or so.get("version"), soportado=soportado,
               recogido=d.get("recogido") or "", avisos={k: str(v) for k, v in errores.items()})

    av = d.get("antivirus") or {}
    productos = _lista(av.get("productos"))
    e.antivirus = [p.get("nombre") for p in productos if p.get("nombre")]
    defender = av.get("defender")
    buenos = [p for p in productos if p.get("activo") and p.get("al_dia")]
    if buenos:
        e.antivirus_ok = True
    elif defender:
        e.antivirus_ok = bool(defender.get("tiempo_real") and defender.get("antimalware")
                              and (_int(defender.get("dias_firmas")) or 0) <= 3)
        if "Microsoft Defender" not in " ".join(e.antivirus):
            e.antivirus.append("Microsoft Defender")
    elif productos:
        e.antivirus_ok = False

    cf = d.get("cortafuegos")
    if isinstance(cf, dict) and cf:
        e.cortafuegos_ok = all(bool(v) for v in cf.values())

    vols = d.get("cifrado")
    if vols is not None:
        sistema = [v for v in _lista(vols) if v.get("tipo") == "OperatingSystem"] or _lista(vols)[:1]
        e.cifrado_ok = bool(sistema) and all(str(v.get("proteccion")) in ("On", "1") for v in sistema)

    b = d.get("bloqueo") or {}
    candidatos = [_int(b.get("inactividad_segundos"))]
    if str(b.get("directiva_con_clave")) == "1":
        candidatos.append(_int(b.get("directiva_segundos")))
    if str(b.get("salvapantallas_activo")) == "1" and str(b.get("salvapantallas_con_clave")) == "1":
        candidatos.append(_int(b.get("salvapantallas_segundos")))
    candidatos.append(_bloqueo_por_suspension(b, tipo))
    validos = [c for c in candidatos if c]
    e.bloqueo_segundos = min(validos) if validos else None
    e.bloqueo_conocido = True  # en Windows, sin estos valores no hay bloqueo por inactividad configurado

    for m in _lista(d.get("administradores")):
        sid, tipo_m, nombre = str(m.get("sid") or ""), str(m.get("tipo") or "").lower(), str(m.get("nombre") or "")
        if sid.endswith("-500") or tipo_m == "group" or sid.endswith("-512"):
            continue  # Administrador integrado y grupos (Admins. del dominio): se revisan aparte.
        e.administradores.append(inst.seudonimo(nombre))

    p = d.get("parches") or {}
    e.dias_ultimo_parche = _int(p.get("dias_desde_ultima"))
    if p:
        e.actualizaciones_auto = not (str(p.get("directiva_no_auto")) == "1"
                                      or str(p.get("servicio_wuauserv")) == "Disabled")

    macros = d.get("macros") or {}
    if macros:
        bloqueadas = [str(v.get("bloquear_internet")) == "1" or str(v.get("avisos_vba")) == "4"
                      for v in macros.values() if isinstance(v, dict)]
        permitidas = [str(v.get("avisos_vba")) == "1" for v in macros.values() if isinstance(v, dict)]
        e.macros = ("permitidas" if any(permitidas) else "directiva" if bloqueadas and all(bloqueadas)
                    else "predeterminado")

    u = d.get("usb") or {}
    if u:
        e.usb_controlado = (_int(u.get("usbstor_inicio")) == 4 or str(u.get("denegar_todo")) == "1"
                            or str(u.get("denegar_escritura")) == "1")
        e.autoarranque_desactivado = _int(u.get("autorun_tipos")) == 255 or str(u.get("autoplay_desactivado")) == "1"

    s = d.get("servicios") or {}
    if s.get("escritorio_remoto"):
        e.servicios_riesgo.append("Escritorio remoto activo" + ("" if s.get("rdp_nla") else " sin NLA"))
    if s.get("smb1_servidor"):
        e.servicios_riesgo.append("SMBv1 activo")

    c = d.get("copias") or {}
    recogido = _fecha(d.get("recogido"))
    e.copias = [str(x) for x in _lista(c.get("software"))]
    # Las tareas propias de Windows (\\Microsoft\\...) no son copias de los datos de la empresa.
    for t in _lista(c.get("tareas_programadas")):
        if not isinstance(t, dict) or str(t.get("ruta") or "").startswith("\\Microsoft\\"):
            continue
        texto, dias = f"Tarea programada: {t.get('nombre')}", _dias_desde(t.get("ultima"), recogido)
        if str(t.get("estado") or "").lower() == "disabled":
            e.copias.append(texto + " (desactivada)")
            continue
        if dias is not None:
            correcta = t.get("resultado") in (0, None)
            texto += f" (última hace {dias} días, {'correcta' if correcta else 'con error'})"
            if correcta and dias <= DIAS_COPIA_RECIENTE:
                e.copia_reciente = True
        e.copias.append(texto)
    dias = _dias_desde(c.get("copia_windows_ultima"), recogido)
    if dias is not None:
        e.copias.append(f"Copia de seguridad de Windows (última correcta hace {dias} días)")
        if dias <= DIAS_COPIA_RECIENTE:
            e.copia_reciente = True
    if c.get("historial_archivos"):
        e.copias.append("Historial de archivos de Windows")
    if c.get("onedrive_carpetas"):
        e.copias.append("Carpetas sincronizadas con OneDrive (sincronización, no copia)")
    vigilancia = de_windows(d.get("registros"))
    e.edr = vigilancia["edr"] if vigilancia else None
    return e


# --- macOS --------------------------------------------------------------------------------------------

_FECHA_HISTORIAL = re.compile(r"(\d{1,2})/(\d{1,2})/(\d{4})")


def _dias_historial(lineas: list[str], recogido: datetime | None) -> int | None:
    fechas = []
    for linea in lineas:
        m = _FECHA_HISTORIAL.search(linea)
        if m:
            mes, dia, anio = (int(x) for x in m.groups())
            try:
                fechas.append(datetime(anio, mes, dia, tzinfo=timezone.utc))
            except ValueError:
                continue
    if not fechas or recogido is None:
        return None
    return max(0, (recogido - max(fechas)).days)


def _macos(d: dict, inst: Instantanea) -> Equipo:
    eq, so = d.get("equipo") or {}, d.get("sistema") or {}
    version = so.get("version")
    mayor = _int((version or "").split(".")[0])
    e = Equipo(nombre=eq.get("nombre") or "?", so="macos", tipo=eq.get("tipo") or "portatil",
               sistema="macOS", version=version, soportado=None if mayor is None else mayor >= MACOS_MINIMO,
               recogido=d.get("recogido") or "", avisos={k: str(v) for k, v in (d.get("errores") or {}).items()})
    pr = d.get("protecciones") or {}
    e.antivirus = list(_lista((d.get("antivirus") or {}).get("productos")))
    if e.antivirus:
        e.antivirus_ok = True
    elif pr.get("gatekeeper") is not None:
        # Sin antivirus de terceros: XProtect y Gatekeeper son la protección mínima de Apple.
        e.antivirus_ok = bool(pr.get("gatekeeper") and pr.get("xprotect_version"))
        e.antivirus.append("XProtect de Apple (protección básica)")
    e.cortafuegos_ok = (d.get("cortafuegos") or {}).get("activado")
    e.cifrado_ok = pr.get("filevault")

    b = d.get("bloqueo") or {}
    retraso = _int(b.get("retraso_clave_segundos"))
    inactividad = [x for x in (_int(b.get("salvapantallas_segundos")),
                               (_int(b.get("reposo_pantalla_minutos")) or 0) * 60) if x]
    texto = str(b.get("texto") or "")
    e.bloqueo_conocido = retraso is not None or "off" in texto
    if retraso is not None and inactividad:
        e.bloqueo_segundos = min(inactividad) + retraso

    e.administradores = [inst.seudonimo(a) for a in _lista(d.get("administradores"))]

    p = d.get("parches") or {}
    e.dias_ultimo_parche = _dias_historial(_lista(p.get("historial")), _fecha(d.get("recogido")))
    if p.get("instalar_seguridad_auto") is not None or p.get("comprobar_auto") is not None:
        e.actualizaciones_auto = p.get("comprobar_auto") is not False and p.get("instalar_seguridad_auto") is not False

    s = d.get("servicios") or {}
    if s.get("ssh"):
        e.servicios_riesgo.append("Acceso remoto por SSH activo")
    if s.get("pantalla_compartida"):
        e.servicios_riesgo.append("Compartir pantalla activo")
    if s.get("compartir_archivos"):
        e.servicios_riesgo.append("Compartir archivos (SMB) activo")

    c = d.get("copias") or {}
    destinos = _lista(c.get("time_machine_destinos"))
    if destinos:
        ultima = c.get("time_machine_ultima") or "sin fecha"
        e.copias.append(f"Time Machine ({len(destinos)} destinos, última: {ultima})")
        dias = _dias_desde(c.get("time_machine_ultima"), _fecha(d.get("recogido")))
        if dias is not None and dias <= DIAS_COPIA_RECIENTE:
            e.copia_reciente = True
    e.copias += [str(x) for x in _lista(c.get("software"))]
    return e


# --- Linux --------------------------------------------------------------------------------------------

# Soporte de las distribuciones a diciembre de 2026. Revisar: Ubuntu 22.04 acaba en abril de 2027
# (luego solo con Ubuntu Pro) y CentOS Stream 9 en mayo de 2027.
def linux_soportado(ident: str | None, parecida: str | None, version: str | None) -> bool | None:
    ident = (ident or "").lower()
    familia = f"{ident} {(parecida or '').lower()}"
    partes = [_int(x) for x in str(version or "").split(".")]
    mayor = partes[0] if partes else None
    menor = partes[1] if len(partes) > 1 else None
    if mayor is None:
        return None
    if ident == "ubuntu":
        if menor == 4 and mayor % 2 == 0:
            return mayor >= 22  # LTS: 5 años de soporte normal
        return (mayor, menor or 0) >= (26, 10)  # las intermedias, 9 meses
    if ident == "linuxmint":
        return mayor >= 21
    if ident in ("debian", "raspbian"):
        return mayor >= 12  # Debian 11 dejó de tener soporte (LTS) el 31-8-2026
    if ident in ("rhel", "rocky", "almalinux", "ol"):
        return mayor >= 8
    if ident == "centos":
        return mayor >= 9  # CentOS Linux 7 y Stream 8 ya no tienen soporte
    if ident == "fedora":
        return mayor >= 44
    if "rhel" in familia and ident not in ("amzn",):
        return mayor >= 8
    return None


def _linux(d: dict, inst: Instantanea) -> Equipo:
    eq, so = d.get("equipo") or {}, d.get("sistema") or {}
    e = Equipo(nombre=eq.get("nombre") or "?", so="linux", tipo=eq.get("tipo") or "servidor",
               sistema=so.get("nombre") or "Linux", version=so.get("version"),
               soportado=linux_soportado(so.get("id"), so.get("id_parecida"), so.get("version")),
               recogido=d.get("recogido") or "", avisos={k: str(v) for k, v in (d.get("errores") or {}).items()})
    e.antivirus = [str(x) for x in _lista((d.get("antivirus") or {}).get("productos"))]
    e.antivirus_ok = True if e.antivirus else False
    e.cortafuegos_ok = (d.get("cortafuegos") or {}).get("activado")
    e.cifrado_ok = (d.get("protecciones") or {}).get("disco_cifrado")
    e.administradores = [inst.seudonimo(a) for a in _lista(d.get("administradores"))]

    p = d.get("parches") or {}
    ultima, recogido = _int(p.get("ultima_instalacion_epoch")), _fecha(d.get("recogido"))
    if ultima and recogido:
        e.dias_ultimo_parche = max(0, (recogido - datetime.fromtimestamp(ultima, timezone.utc)).days)
    seguridad = _int(p.get("pendientes_seguridad"))
    if p.get("automaticas"):
        e.actualizaciones_auto = True
    elif seguridad:
        e.actualizaciones_auto = False
    if seguridad:
        e.avisos["parches"] = f"{seguridad} actualizaciones de seguridad pendientes"

    s = d.get("servicios") or {}
    ssh = s.get("ssh_config") or {}
    if s.get("ssh") and ssh.get("permitrootlogin") == "yes":
        e.servicios_riesgo.append("SSH permite entrar como root con contraseña")
    if s.get("samba"):
        e.servicios_riesgo.append("Compartir archivos (Samba) activo")
    if s.get("nfs"):
        e.servicios_riesgo.append("Compartir archivos (NFS) activo")

    c = d.get("copias") or {}
    e.copias = [str(x) for x in _lista(c.get("software"))]
    if _int(c.get("tareas_programadas")):
        e.copias.append(f"{c['tareas_programadas']} tareas programadas de copia (cron o systemd)")
    e.edr = de_linux(e.antivirus, d.get("registros"))["edr"]
    return e


def normalizar(datos: dict, inst: Instantanea) -> Equipo:
    so = datos["sistema_operativo"]
    return _windows(datos, inst) if so == "windows" else _linux(datos, inst) if so == "linux" else _macos(datos, inst)


# --- Evidencias ---------------------------------------------------------------------------------------

def _slug(texto: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", texto.lower()).strip("-")
    return (s or "equipo")[:40]


def _sin_nombres(datos: dict, inst: Instantanea) -> dict:
    """Copia de los datos originales con los nombres de usuario cambiados por seudónimos."""
    d = json.loads(json.dumps(datos))
    for m in _lista(d.get("administradores")):
        if isinstance(m, dict) and m.get("nombre"):
            m["nombre"] = inst.seudonimo(m["nombre"])
    if d.get("sistema_operativo") in ("macos", "linux"):
        d["administradores"] = [inst.seudonimo(a) for a in _lista(d.get("administradores"))]
    cuentas = d.get("cuentas") if isinstance(d.get("cuentas"), dict) else {}
    if cuentas.get("con_acceso") is not None:
        cuentas["con_acceso"] = [inst.seudonimo(a) for a in _lista(cuentas["con_acceso"])]
    ua = d.get("usuario_actual") or {}
    if ua.get("nombre"):
        ua["nombre"] = inst.seudonimo(ua["nombre"])
    directorio = d.get("directorio") or {}
    for u in _lista(directorio.get("usuarios")):
        if u.get("cuenta"):
            u["cuenta"] = inst.seudonimo(u["cuenta"])
    for a in _lista(directorio.get("administradores")):
        if a.get("miembro"):
            a["miembro"] = inst.seudonimo(a["miembro"])
    fondo = directorio.get("a_fondo") or {}
    for u in _lista(fondo.get("cuentas_riesgo")):
        if u.get("cuenta"):
            u["cuenta"] = inst.seudonimo(u["cuenta"])
    privilegiados = (fondo.get("grupos_privilegiados") or {}).get("grupos") or {}
    for grupo, miembros in list(privilegiados.items()):
        privilegiados[grupo] = [inst.seudonimo(m) for m in _lista(miembros) if m]
    for c in _lista(d.get("compartidos")):
        for p in _lista(c.get("permisos")) + _lista(c.get("ntfs")):
            if p.get("cuenta") and not es_sid_generico(p.get("sid")):
                p["cuenta"] = inst.seudonimo(p["cuenta"])
    for u in _lista(d.get("cuentas_locales")):
        if u.get("nombre") and not str(u.get("sid") or "").endswith("-500"):
            u["nombre"] = inst.seudonimo(u["nombre"])
    fallidos = d.get("inicios_fallidos") or {}
    for c in _lista(fallidos.get("por_cuenta")):
        if c.get("clave"):
            c["clave"] = inst.seudonimo(c["clave"])
    return d


# Grupos y cuentas del sistema que no son personas: sus nombres no se cambian por seudónimos.
SID_AMPLIOS = {"S-1-1-0": "Todos", "S-1-5-11": "Usuarios autenticados", "S-1-5-32-545": "Usuarios",
               "S-1-5-32-546": "Invitados", "S-1-5-7": "Anónimo", "S-1-5-2": "Red"}
_SID_DOMINIO_AMPLIOS = ("-513", "-514", "-515")  # Usuarios, Invitados y Equipos del dominio


def es_sid_amplio(sid: str | None) -> bool:
    """Grupos que incluyen a cualquier usuario (o a cualquiera sin usuario)."""
    sid = str(sid or "")
    return sid in SID_AMPLIOS or (sid.startswith("S-1-5-21-") and sid.endswith(_SID_DOMINIO_AMPLIOS))


def es_sid_generico(sid: str | None) -> bool:
    sid = str(sid or "")
    return es_sid_amplio(sid) or sid.startswith(("S-1-5-32-", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-3-", "S-1-5-80-"))


# Seguridad de la wifi normalizada: abierta | wep | wpa (WPA1 o TKIP) | wpa2 | wpa3 | empresarial | desconocida
_SEGURIDAD_WINDOWS = {"open": "abierta", "shared": "wep", "wpa": "wpa", "wpapsk": "wpa", "wpa2": "empresarial",
                      "wpa2psk": "wpa2", "wpa3": "empresarial", "wpa3ent": "empresarial",
                      "wpa3ent192": "empresarial", "wpa3sae": "wpa3", "owe": "wpa3"}


def seguridad_wifi(autenticacion: str | None, cifrado: str | None = None) -> str:
    """Traduce la seguridad que dan Windows (netsh) o macOS (system_profiler) a un nivel común."""
    a = (autenticacion or "").strip().lower()
    if not a:
        return "desconocida"
    if a.startswith("spairport_security_mode_"):  # macOS
        m = a.removeprefix("spairport_security_mode_")
        if m == "none":
            return "abierta"
        if m.startswith("wep"):
            return "wep"
        if "enterprise" in m:
            return "empresarial"
        if m.startswith("wpa3") or m == "owe":
            return "wpa3"
        if m.startswith("wpa2"):
            return "wpa2"  # incluye el modo de transición WPA2/WPA3
        if m.startswith("wpa"):
            return "wpa"  # WPA1 o mixto WPA/WPA2
        return "desconocida"
    nivel = _SEGURIDAD_WINDOWS.get(a, "desconocida")
    if nivel == "abierta" and (cifrado or "").strip().lower() == "wep":
        return "wep"
    if nivel in ("wpa2", "empresarial") and (cifrado or "").strip().lower() == "tkip":
        return "wpa"
    return nivel


def seguridad_anunciada(autenticacion: str | None, cifrado: str | None = None) -> str:
    """La seguridad que anuncia un punto de acceso en «netsh wlan show networks» (texto traducido al idioma de
    Windows: «WPA2-Personal», «WPA3-Personal», «Abierta», «Open»...)."""
    a = (autenticacion or "").strip().lower()
    c = (cifrado or "").strip().lower()
    if not a:
        return "desconocida"
    if "wpa3" in a or "sae" in a or a == "owe":
        return "empresarial" if re.search(r"enterprise|empresa|entreprise", a) else "wpa3"
    if re.search(r"enterprise|empresa|entreprise", a):
        return "empresarial"
    if "wpa2" in a:
        return "wpa" if c == "tkip" else "wpa2"
    if "wpa" in a:
        return "wpa"
    if "wep" in a or c == "wep":
        return "wep"
    if re.search(r"open|abiert|ouvert|aberta|offen|aperta|オープン", a):
        return "wep" if c == "wep" else "abierta"
    return "desconocida"


_INVITADOS = re.compile(r"guest|invitad|visit|convidad|g[äa]ste|ospit|ゲスト", re.I)


def wifi_normalizada(wifi: dict | None, inst: Instantanea) -> dict | None:
    """Wifi del equipo con los nombres de red cambiados por seudónimos (pueden incluir nombres de personas)."""
    if not isinstance(wifi, dict):
        return None
    perfiles = []
    for p in _lista(wifi.get("perfiles")):
        if isinstance(p, dict) and p.get("red"):
            perfiles.append({"red": inst.seudonimo(str(p["red"]), "wifi"),
                             "seguridad": seguridad_wifi(p.get("autenticacion"), p.get("cifrado")),
                             "automatica": bool(p.get("automatica"))})
    conectada = str(wifi.get("conectada") or "").strip() or None
    seguridad = seguridad_wifi(wifi.get("seguridad")) if wifi.get("seguridad") else None
    if conectada and seguridad is None:
        alias = inst.seudonimo(conectada, "wifi")
        seguridad = next((p["seguridad"] for p in perfiles if p["red"] == alias), "desconocida")
    cercanas = None
    if wifi.get("cercanas") is not None:
        cercanas = []
        for c in _lista(wifi.get("cercanas")):
            if not isinstance(c, dict):
                continue
            red = str(c.get("red") or "")
            cercanas.append({"red": inst.seudonimo(red, "wifi") if red else "(oculta)",
                             "seguridad": seguridad_anunciada(c.get("autenticacion"), c.get("cifrado")),
                             "guardada": bool(c.get("guardada")), "mismo_router": bool(c.get("mismo_router")),
                             "invitados": bool(_INVITADOS.search(red))})
    if conectada and cercanas:
        # Lo que anuncia el router manda sobre lo guardado en el perfil (el perfil puede ser antiguo).
        alias = inst.seudonimo(conectada, "wifi")
        anunciada = next((c["seguridad"] for c in cercanas if c["red"] == alias), "desconocida")
        if anunciada != "desconocida":
            seguridad = anunciada
    ultima = None
    u = wifi.get("ultima")
    if isinstance(u, dict) and u.get("red"):
        alias = inst.seudonimo(str(u["red"]), "wifi")
        ultima = {"red": alias, "fecha": str(u.get("fecha") or "")[:10],
                  "seguridad": next((p["seguridad"] for p in perfiles if p["red"] == alias), "desconocida")}
    return {"adaptador": wifi.get("adaptador"), "conectada": inst.seudonimo(conectada, "wifi") if conectada else None,
            "seguridad_conectada": seguridad, "perfiles": perfiles if wifi.get("perfiles") is not None else None,
            "cercanas": cercanas, "ultima": ultima}


def a_evidencias(inst: Instantanea, datos: dict, origen: str = "") -> Equipo:
    """Añade a la instantánea las evidencias de un fichero del recolector y devuelve el equipo normalizado."""
    equipo = normalizar(datos, inst)
    d = _sin_nombres(datos, inst)
    base = f"recolector/{_slug(equipo.nombre)}"
    if inst.obtener(f"{base}/sistema"):
        base += f"-{_slug(datos.get('recogido') or 'otro')}"
    fecha = _fecha(datos.get("recogido")) or datetime.now(timezone.utc)
    norm = asdict(equipo)

    def ev(sufijo: str, agente: str, tipo: str, contenido: dict) -> None:
        inst.agregar(Evidencia(id=f"{base}/{sufijo}", fuente="recolector", agente=agente, sujeto=equipo.nombre,
                               tipo=tipo, datos=contenido, recogida=fecha))

    ev("sistema", "parches", "equipo_sistema", {
        "equipo": d.get("equipo"), "sistema": d.get("sistema"), "parches": d.get("parches"),
        "so": equipo.so, "soportado": equipo.soportado, "dias_ultimo_parche": equipo.dias_ultimo_parche,
        "actualizaciones_auto": equipo.actualizaciones_auto})
    ev("software", "parches", "software_instalado", {"software": _lista(d.get("software"))})
    if d.get("software") is not None or d.get("extensiones") is not None:
        from auditoria.recolector.ia import detectar, detectar_extensiones, detectar_por_cuentas

        extensiones = detectar_extensiones(_lista(d.get("extensiones"))) if d.get("extensiones") is not None else None
        ev("ia", "ia", "equipo_ia", {
            "herramientas": _sin_repetir(detectar(_lista(d.get("software"))) + (extensiones or [])
                                         + detectar_por_cuentas(_lista(datos.get("cuentas_locales")))),
            "extensiones_revisadas": d.get("extensiones") is not None,
            "nota": ("Programas instalados y extensiones del navegador; el uso de webs de IA no se ve."
                     if extensiones is not None else
                     "Solo programas instalados; el uso desde el navegador no se ve.")})
    ev("proteccion", "equipos", "equipo_proteccion", {
        "normalizado": {k: norm[k] for k in ("tipo", "antivirus_ok", "antivirus", "cortafuegos_ok", "cifrado_ok",
                                              "bloqueo_segundos", "bloqueo_conocido", "administradores", "macros",
                                              "usb_controlado", "autoarranque_desactivado", "edr")},
        "original": {k: d.get(k) for k in ("antivirus", "cortafuegos", "cifrado", "protecciones", "administradores",
                                            "usuario_actual", "uac", "bloqueo", "macros", "usb", "cuentas") if k in d},
        "avisos": equipo.avisos})
    ev("servicios", "red", "equipo_servicios", {"servicios": d.get("servicios"),
                                                "riesgos": equipo.servicios_riesgo})
    ev("copias", "copias", "equipo_copias", {"copias": d.get("copias"), "encontradas": equipo.copias})
    wifi = wifi_normalizada(datos.get("wifi"), inst)
    if wifi:
        ev("wifi", "red", "equipo_wifi", wifi)
    if d.get("red"):
        ev("red", "red", "descubrimiento_red", d["red"])
    if d.get("internet"):
        ev("internet", "red", "salida_internet", d["internet"])
    if d.get("directorio"):
        ev("directorio", "identidad", "directorio_activo", d["directorio"])
    if d.get("compartidos") is not None:
        ev("compartidos", "datos", "equipo_compartidos", {"compartidos": _lista(d.get("compartidos"))})
    if d.get("cuentas_locales") is not None or d.get("laps") is not None:
        ev("cuentas_locales", "identidad", "equipo_cuentas_locales", {
            "cuentas": _lista(d.get("cuentas_locales")), "laps": d.get("laps"),
            "administradores": _lista(d.get("administradores"))})
    if d.get("navegadores") is not None:
        ev("navegadores", "parches", "equipo_navegadores", {"directivas": d.get("navegadores")})
    if d.get("extensiones") is not None:
        ev("extensiones", "equipos", "equipo_extensiones",
           {"extensiones": [x for x in _lista(d.get("extensiones")) if isinstance(x, dict)]})
    if d.get("inicios_fallidos") is not None:
        ev("inicios_fallidos", "gobierno", "equipo_inicios_fallidos", d["inicios_fallidos"])
    if isinstance(d.get("registros"), dict):
        vigilancia = (de_linux(equipo.antivirus, d["registros"]) if equipo.so == "linux"
                      else de_windows(d["registros"]))
        ev("registros", "gobierno", "equipo_registros", {**d["registros"], "vigilancia": vigilancia,
                                                         "so": equipo.so, "tipo": equipo.tipo})
    return equipo


def cobertura_a_evidencia(inst: Instantanea, datos: dict) -> None:
    """Resumen de la sonda: qué ordenadores había y cuáles se pudieron leer (los demás, sin revisar)."""
    fecha = _fecha(datos.get("recogido")) or datetime.now(timezone.utc)
    ident = "sonda/cobertura"
    while inst.obtener(ident):
        ident += "-2"
    objetivos = [{k: o.get(k) for k in ("equipo", "ip", "origen", "estado", "motivo", "fichero")}
                 for o in datos.get("objetivos") or [] if isinstance(o, dict)]
    inst.agregar(Evidencia(id=ident, fuente="recolector", agente="red", sujeto=str(datos.get("equipo_sonda") or "?"),
                           tipo="cobertura_sonda", recogida=fecha, datos={
                               "equipo_sonda": datos.get("equipo_sonda"), "credencial": datos.get("credencial"),
                               "red_revisada": datos.get("red_revisada"), "objetivos": objetivos}))


def _mas_recientes(rutas: list[Path]) -> list[tuple[Path, dict]]:
    """Lee los ficheros y, si un equipo aparece varias veces (se pasó el recolector otra vez), deja el último."""
    leidos, ultimo = [], {}
    for ruta in rutas:
        datos = leer(ruta)
        if datos.get("formato") == FORMATO:
            clave = str((datos.get("equipo") or {}).get("nombre") or ruta.name).upper()
            previo = ultimo.get(clave)
            if previo is not None and str(leidos[previo][1].get("recogido") or "") > str(datos.get("recogido") or ""):
                continue
            if previo is not None:
                leidos[previo] = (ruta, datos)
                continue
            ultimo[clave] = len(leidos)
        leidos.append((ruta, datos))
    return leidos


def restauracion_a_evidencia(inst: Instantanea, datos: dict) -> None:
    """Prueba de restauración: cifras de la comparación; las rutas de ejemplo, con seudónimo (pueden llevar
    nombres de personas)."""
    fecha = _fecha(datos.get("recogido")) or datetime.now(timezone.utc)
    equipo = str(datos.get("equipo") or "?")
    ident = f"restauracion/{_slug(equipo)}-{fecha.strftime('%Y%m%d%H%M')}"
    while inst.obtener(ident):
        ident += "-2"
    ejemplos = []
    for e in _lista(datos.get("ejemplos"))[:10]:
        tipo, _, ruta = str(e).partition(": ")
        ejemplos.append(f"{tipo}: {inst.seudonimo(ruta, 'fichero')}" if ruta else inst.seudonimo(str(e), "fichero"))
    inst.agregar(Evidencia(id=ident, fuente="recolector", agente="copias", sujeto=equipo, tipo="prueba_restauracion",
                           recogida=fecha, datos={
                               **{k: datos.get(k) for k in ("sistema", "fecha_copia", "minutos", "comparados",
                                                            "coinciden", "distintos", "faltan", "posteriores",
                                                            "limite_alcanzado")},
                               "recogido": datos.get("recogido"), "ejemplos": ejemplos}))


def importar(inst: Instantanea, rutas: list[Path], demostracion: bool = False) -> list[Equipo]:
    equipos = []
    for ruta, datos in _mas_recientes(rutas):
        if datos.get("formato") == FORMATO_SONDA:
            cobertura_a_evidencia(inst, datos)
        elif datos.get("formato") == FORMATO_RESTAURACION:
            restauracion_a_evidencia(inst, datos)
        elif datos.get("formato") == FORMATO_VULNERABILIDADES:
            from auditoria.recolector.vulnerabilidades_red import a_evidencia

            a_evidencia(inst, datos)
        elif datos.get("formato") == FORMATO_VULN_SOFTWARE:
            from auditoria.recolector import vulnerabilidades_software

            vulnerabilidades_software.a_evidencia(inst, datos)
        else:
            equipos.append(a_evidencias(inst, datos, str(ruta)))
    if equipos:
        nombres = ", ".join(e.nombre for e in equipos)
        inst.registrar(Recogida(fuente="recolector", alcance=f"{len(equipos)} equipos: {nombres}",
                                demostracion=demostracion))
    return equipos


def es_resultado_sonda(ruta: Path) -> bool:
    """El .zip de la sonda, cifrado (.zip.cifrado) o no."""
    nombre = Path(ruta).name.lower()
    return nombre.endswith(".zip") or nombre.endswith(".zip.cifrado")


def extraer_zip(ruta: Path, destino: Path, carpeta_claves: Path | None = None) -> list[Path]:
    """Saca del .zip de la sonda los ficheros JSON (sin carpetas ni rutas) y los valida todos.

    Si el .zip viene cifrado con la clave pública del consultor, se abre con su clave privada, que está en
    `carpeta_claves`/claves (la carpeta de los diagnósticos)."""
    import io
    import zipfile

    from auditoria.recolector import paquete

    destino = Path(destino)
    destino.mkdir(parents=True, exist_ok=True)
    salida = []
    with open(ruta, "rb") as f:
        cabecera = f.read(len(paquete.MAGIA))
    origen = ruta
    if paquete.es_paquete(cabecera):
        if Path(ruta).stat().st_size > MAX_ZIP:
            raise ErrorRecolector(f"{Path(ruta).name}: demasiado grande para ser de la sonda.")
        if carpeta_claves is None:
            raise ErrorRecolector(f"{Path(ruta).name}: está cifrado y no se sabe dónde está la clave privada.")
        try:
            origen = io.BytesIO(paquete.descifrar_paquete(Path(ruta).read_bytes(), carpeta_claves, Path(ruta).name))
        except paquete.ErrorPaquete as exc:
            raise ErrorRecolector(str(exc)) from exc
    try:
        with zipfile.ZipFile(origen) as z:
            miembros = [m for m in z.infolist() if not m.is_dir() and m.filename.lower().endswith(".json")]
            if not miembros:
                raise ErrorRecolector(f"{Path(ruta).name}: el .zip no contiene ficheros de la sonda.")
            if len(miembros) > MAX_MIEMBROS_ZIP or sum(m.file_size for m in miembros) > MAX_ZIP:
                raise ErrorRecolector(f"{Path(ruta).name}: el .zip es demasiado grande para ser de la sonda.")
            for m in miembros:
                if m.file_size > MAX_FICHERO:
                    raise ErrorRecolector(f"{m.filename}: demasiado grande.")
                nombre = re.sub(r"[^\w.-]", "_", Path(m.filename.replace("\\", "/")).name)[-100:]
                fichero = destino / nombre
                with z.open(m) as origen:
                    contenido = origen.read(MAX_FICHERO + 1)
                if len(contenido) > MAX_FICHERO:
                    raise ErrorRecolector(f"{m.filename}: demasiado grande.")
                fichero.write_bytes(contenido)
                leer(fichero)
                salida.append(fichero)
    except zipfile.BadZipFile as exc:
        raise ErrorRecolector(f"{Path(ruta).name}: no es un .zip válido.") from exc
    return salida


def es_de_equipo(ruta: Path) -> bool:
    """Los ficheros de la carpeta del recolector que describen un equipo (no el resumen de la sonda ni el
    análisis de vulnerabilidades)."""
    return not Path(ruta).name.startswith(("sonda", "vulnerabilidades-red", "vulnerabilidades-software", "restauracion"))


def ficheros_demo() -> list[Path]:
    return sorted(DEMO.glob("auditoria-*.json"))


def equipos_de(inst: Instantanea) -> list[dict]:
    """Datos normalizados de cada equipo de la instantánea (para las comprobaciones)."""
    salida = []
    for ev in inst.buscar(tipo="equipo_proteccion"):
        base = ev.id.rsplit("/", 1)[0]
        sistema = inst.obtener(f"{base}/sistema")
        servicios = inst.obtener(f"{base}/servicios")
        copias = inst.obtener(f"{base}/copias")
        software = inst.obtener(f"{base}/software")
        wifi = inst.obtener(f"{base}/wifi")
        ia = inst.obtener(f"{base}/ia")
        extra = {clave: inst.obtener(f"{base}/{clave}") for clave in
                 ("compartidos", "cuentas_locales", "navegadores", "inicios_fallidos", "internet", "registros",
                  "extensiones")}
        salida.append({
            "id": base, "nombre": ev.sujeto, **ev.datos["normalizado"],
            "sistema": (sistema.datos.get("sistema") or {}).get("nombre") if sistema else None,
            "soportado": sistema.datos.get("soportado") if sistema else None,
            "dias_ultimo_parche": sistema.datos.get("dias_ultimo_parche") if sistema else None,
            "actualizaciones_auto": sistema.datos.get("actualizaciones_auto") if sistema else None,
            "servicios_riesgo": servicios.datos.get("riesgos", []) if servicios else [],
            "copias": copias.datos.get("encontradas", []) if copias else [],
            "servicios": (servicios.datos.get("servicios") or {}) if servicios else {},
            "original": ev.datos.get("original") or {},
            "software": software.datos.get("software", []) if software else [],
            "wifi": wifi.datos if wifi else None,
            "ia": ia.datos.get("herramientas", []) if ia else None,
            "compartidos": extra["compartidos"].datos["compartidos"] if extra["compartidos"] else None,
            "cuentas_locales": extra["cuentas_locales"].datos if extra["cuentas_locales"] else None,
            "navegadores": extra["navegadores"].datos["directivas"] if extra["navegadores"] else None,
            "extensiones": extra["extensiones"].datos["extensiones"] if extra["extensiones"] else None,
            "inicios_fallidos": extra["inicios_fallidos"].datos if extra["inicios_fallidos"] else None,
            "internet": extra["internet"].datos if extra["internet"] else None,
            "registros": extra["registros"].datos if extra["registros"] else None,
            "so": (sistema.datos.get("so") if sistema and sistema.datos.get("so") else
                   "macos" if (sistema and str((sistema.datos.get("sistema") or {}).get("nombre", "")).startswith("macOS"))
                   else "windows"),
        })
    return salida
