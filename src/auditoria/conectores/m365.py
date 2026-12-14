"""Comprobaciones de Microsoft 365 con Microsoft Graph (solo lectura).

Solo emite un hallazgo cuando los datos permiten concluir; si falta un permiso o una licencia
(por ejemplo Intune o Entra ID P1), el control se deja a la entrevista.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from auditoria.conectores.graph import ClienteGraph, ErrorGraph
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.texto import cuantos, todos

DIAS_INACTIVIDAD = 45
DIAS_INICIOS = 7
UMBRAL_FALLIDOS = 10  # contraseñas fallidas contra una cuenta en DIAS_INICIOS días
MAX_BUZONES = 300
MAX_EQUIPOS = 300
# Windows 11 con soporte para Home y Pro a diciembre de 2026: 25H2 (compilación 26200) o posterior.
# 24H2 (26100) dejó de tener soporte en Home y Pro el 13-10-2026. Revisar cada octubre.
WINDOWS_COMPILACION_MINIMA = 26200


@dataclass
class DatosM365:
    """Consultas a Graph con caché; anota qué no se pudo leer y por qué."""

    graph: ClienteGraph
    ahora: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    faltan: dict[str, str] = field(default_factory=dict)
    _cache: dict[str, object] = field(default_factory=dict)

    def _consultar(self, clave: str, funcion: Callable[[], object], motivo_403: str):
        if clave not in self._cache:
            try:
                self._cache[clave] = funcion()
            except ErrorGraph as exc:
                self._cache[clave] = None
                self.faltan[clave] = motivo_403 if exc.estado in (401, 403) else str(exc)
        return self._cache[clave]

    def registro_mfa(self) -> list[dict] | None:
        return self._consultar("registro_mfa", lambda: [
            u for u in self.graph.listar("/reports/authenticationMethods/userRegistrationDetails")
            if u.get("userType", "member") == "member"],
            "Falta el permiso AuditLog.Read.All o la licencia Entra ID P1 (incluida en Business Premium).")

    def valores_predeterminados(self) -> bool | None:
        r = self._consultar("valores_predeterminados", lambda: self.graph.obtener(
            "/policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled"),
            "Falta el permiso Policy.Read.All.")
        return r if isinstance(r, bool) else None

    def acceso_condicional(self) -> list[dict] | None:
        return self._consultar("acceso_condicional", lambda: self.graph.listar(
            "/identity/conditionalAccess/policies"),
            "Falta el permiso Policy.Read.All o la licencia Entra ID P1.")

    def usuarios(self) -> list[dict] | None:
        """Usuarios con su último inicio de sesión; sin Entra ID P1, Graph rechaza signInActivity y se piden sin él."""
        campos = "id,userPrincipalName,accountEnabled,userType,createdDateTime"

        def leer():
            try:
                return self.graph.listar(f"/users?$select={campos},signInActivity&$top=500")
            except ErrorGraph as exc:
                if exc.estado not in (400, 403):
                    raise
                self.faltan["inicio_sesion"] = ("Sin datos de último inicio de sesión: requiere AuditLog.Read.All "
                                                "y la licencia Entra ID P1.")
                return self.graph.listar(f"/users?$select={campos}&$top=500")

        return self._consultar("usuarios", leer, "Falta el permiso User.Read.All.")

    def dominios(self) -> list[str] | None:
        r = self._consultar("dominios", lambda: [d["id"].lower() for d in self.graph.listar("/domains")],
                            "Falta el permiso Directory.Read.All.")
        return r

    def equipos(self) -> list[dict] | None:
        return self._consultar("equipos", lambda: self.graph.listar(
            "/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,isEncrypted,"
            "complianceState,lastSyncDateTime,userPrincipalName"),
            "Falta el permiso DeviceManagementManagedDevices.Read.All o la licencia de Intune.")

    def proteccion(self, equipo_id: str) -> dict | None:
        return self._consultar(f"proteccion:{equipo_id}", lambda: self.graph.obtener(
            f"/deviceManagement/managedDevices/{equipo_id}/windowsProtectionState"),
            "Falta el permiso DeviceManagementManagedDevices.Read.All.")

    def puntuacion_seguridad(self) -> dict | None:
        r = self._consultar("puntuacion_seguridad", lambda: (self.graph.obtener(
            "/security/secureScores?$top=1").get("value") or [None])[0],
            "Falta el permiso SecurityEvents.Read.All.")
        return r if isinstance(r, dict) else None

    def perfiles_puntuacion(self) -> list[dict] | None:
        return self._consultar("perfiles_puntuacion", lambda: self.graph.listar(
            "/security/secureScoreControlProfiles"), "Falta el permiso SecurityEvents.Read.All.")

    def permisos_delegados(self) -> list[dict] | None:
        return self._consultar("permisos_delegados", lambda: self.graph.listar("/oauth2PermissionGrants"),
                               "Falta el permiso Directory.Read.All.")

    def aplicacion(self, sp_id: str) -> dict | None:
        try:
            return self.graph.obtener(f"/servicePrincipals/{sp_id}?$select=id,appId,displayName,publisherName,"
                                      "appOwnerOrganizationId,verifiedPublisher")
        except ErrorGraph:
            return None

    def politica_autorizacion(self) -> dict | None:
        return self._consultar("politica_autorizacion", lambda: self.graph.obtener("/policies/authorizationPolicy"),
                               "Falta el permiso Policy.Read.All.")

    def inicios_sesion(self) -> list[dict] | None:
        """Inicios de sesión de los últimos DIAS_INICIOS días (requiere Entra ID P1)."""
        desde = (self.ahora - timedelta(days=DIAS_INICIOS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._consultar("inicios_sesion", lambda: self.graph.listar(
            f"/auditLogs/signIns?$filter=createdDateTime ge {desde}&$top=1000&$select=userPrincipalName,"
            "createdDateTime,ipAddress,location,status,riskLevelDuringSignIn,riskState,clientAppUsed"),
            "Falta el permiso AuditLog.Read.All o la licencia Entra ID P1 (incluida en Business Premium).")

    def dispositivos(self) -> list[dict] | None:
        return self._consultar("dispositivos", lambda: self.graph.listar(
            "/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,isManaged,isCompliant,"
            "approximateLastSignInDateTime,trustType&$top=999"), "Falta el permiso Device.Read.All.")

    def proteccion_apps(self) -> list[dict] | None:
        return self._consultar("proteccion_apps", lambda: self.graph.listar(
            "/deviceAppManagement/managedAppPolicies"),
            "Falta el permiso DeviceManagementApps.Read.All o la licencia de Intune.")

    def reglas_buzon(self, usuario_id: str) -> list[dict] | None:
        """Un usuario sin buzón (sin licencia de Exchange) da 404: se ignora."""
        try:
            return self.graph.listar(f"/users/{usuario_id}/mailFolders/inbox/messageRules")
        except ErrorGraph as exc:
            if exc.estado == 404:
                return None
            self.faltan.setdefault("reglas", "Falta el permiso MailboxSettings.Read." if exc.estado in (401, 403)
                                   else str(exc))
            return None


def _fecha(texto: str | None) -> datetime | None:
    if not texto:
        return None
    try:
        return datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except ValueError:
        return None


def _politicas_mfa(datos: DatosM365) -> tuple[bool | None, bool | None]:
    """(MFA exigido a todos, MFA exigido a administradores) según valores predeterminados o acceso condicional."""
    if datos.valores_predeterminados():
        return True, True
    politicas = datos.acceso_condicional()
    if politicas is None:
        return (None, None) if datos.valores_predeterminados() is None else (False, False)
    todos = admins = False
    for p in politicas:
        if p.get("state") != "enabled":
            continue
        controles = (p.get("grantControls") or {})
        exige = "mfa" in (controles.get("builtInControls") or []) or bool(controles.get("authenticationStrength"))
        cond = p.get("conditions") or {}
        apps = (cond.get("applications") or {}).get("includeApplications") or []
        usuarios = cond.get("users") or {}
        if not exige or not ({"All", "Office365"} & set(apps)):
            continue
        if "All" in (usuarios.get("includeUsers") or []):
            todos = admins = True
        if usuarios.get("includeRoles"):
            admins = True
    return todos, admins


def mfa_usuarios(datos: DatosM365) -> Resultado | None:
    registro = datos.registro_mfa()
    if not registro:
        return None
    exigido, _ = _politicas_mfa(datos)
    sin = [u["userPrincipalName"] for u in registro if not u.get("isMfaRegistered")]
    total = len(registro)
    detalles = [f"Usuarios sin MFA registrado: {', '.join(sin[:15])}{' …' if len(sin) > 15 else ''}"] if sin else []
    if exigido is False:
        detalles.append("Ni los valores de seguridad predeterminados ni ninguna directiva de acceso condicional "
                        "exigen MFA a todos los usuarios.")
    elif exigido is None:
        detalles.append("No se pudo comprobar si el MFA es obligatorio (sin permiso para leer las directivas).")
    evidencia = {"usuarios": total, "sin_mfa": len(sin), "mfa_obligatorio": exigido}
    if not sin and exigido:
        return Resultado(Estado.CUMPLE, todos(total, "El único usuario tiene MFA y es obligatorio.",
                                                "Los {n} usuarios tienen MFA y es obligatorio."), detalles, evidencia)
    if len(sin) == total:
        return Resultado(Estado.NO_CUMPLE, "Ningún usuario tiene MFA registrado.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{total - len(sin)} de {cuantos(total, 'usuario tiene', 'usuarios tienen')} MFA"
                     f"{'' if exigido else ', pero no es obligatorio'}.", detalles, evidencia)


def mfa_admins(datos: DatosM365) -> Resultado | None:
    registro = datos.registro_mfa()
    if not registro:
        return None
    admins = [u for u in registro if u.get("isAdmin")]
    if not admins:
        return None
    _, exigido = _politicas_mfa(datos)
    sin = [u["userPrincipalName"] for u in admins if not u.get("isMfaRegistered")]
    detalles = [f"Administradores: {', '.join(u['userPrincipalName'] for u in admins[:15])}"]
    if sin:
        detalles.append(f"Sin MFA: {', '.join(sin)}")
    if len(admins) > 4:
        detalles.append(f"Hay {len(admins)} administradores; en una pyme suelen bastar dos.")
    evidencia = {"administradores": len(admins), "sin_mfa": len(sin), "mfa_obligatorio": exigido}
    if not sin and exigido:
        return Resultado(Estado.CUMPLE, f"Los {len(admins)} administradores tienen MFA obligatorio.", detalles, evidencia)
    if len(sin) == len(admins):
        return Resultado(Estado.NO_CUMPLE, "Ningún administrador tiene MFA registrado.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(sin)} de {len(admins)} administradores sin MFA"
                     if sin else "Los administradores tienen MFA, pero no es obligatorio.", detalles, evidencia)


def cuentas_inactivas(datos: DatosM365) -> Resultado | None:
    usuarios = datos.usuarios()
    if not usuarios or not any("signInActivity" in u for u in usuarios):
        return None
    limite = datos.ahora - timedelta(days=DIAS_INACTIVIDAD)
    activos = [u for u in usuarios if u.get("accountEnabled") and u.get("userType", "Member") == "Member"]
    inactivos = []
    for u in activos:
        ultimo = _fecha((u.get("signInActivity") or {}).get("lastSuccessfulSignInDateTime")) or \
            _fecha((u.get("signInActivity") or {}).get("lastSignInDateTime"))
        creado = _fecha(u.get("createdDateTime"))
        if (ultimo and ultimo < limite) or (not ultimo and creado and creado < limite):
            inactivos.append(u["userPrincipalName"])
    evidencia = {"cuentas_activadas": len(activos), "inactivas": len(inactivos), "dias": DIAS_INACTIVIDAD}
    detalles = [f"Sin iniciar sesión en {DIAS_INACTIVIDAD} días: {', '.join(inactivos[:20])}"] if inactivos else []
    if not inactivos:
        return Resultado(Estado.CUMPLE, todos(len(activos), f"La única cuenta no lleva más de {DIAS_INACTIVIDAD} días sin uso.",
                         f"Ninguna de las {{n}} cuentas lleva más de {DIAS_INACTIVIDAD} días sin uso."), detalles, evidencia)
    estado = Estado.NO_CUMPLE if len(inactivos) > max(2, len(activos) // 4) else Estado.PARCIAL
    return Resultado(estado, f"{len(inactivos)} de {cuantos(len(activos), 'cuenta activada lleva', 'cuentas activadas llevan')} más de "
                     f"{DIAS_INACTIVIDAD} días sin uso.", detalles, evidencia)


def _windows(datos: DatosM365) -> list[dict] | None:
    equipos = datos.equipos()
    if equipos is None:
        return None
    return [e for e in equipos if (e.get("operatingSystem") or "").lower().startswith("windows")][:MAX_EQUIPOS]


def antimalware(datos: DatosM365) -> Resultado | None:
    windows = _windows(datos)
    if not windows:
        return None
    mal, sin_dato = [], 0
    for e in windows:
        p = datos.proteccion(e["id"])
        if p is None:
            sin_dato += 1
            continue
        if not p.get("realTimeProtectionEnabled") or not p.get("malwareProtectionEnabled") \
                or p.get("signatureUpdateOverdue"):
            mal.append(e.get("deviceName", e["id"]))
    leidos = len(windows) - sin_dato
    if not leidos:
        return None
    evidencia = {"equipos_windows": len(windows), "leidos": leidos, "con_problemas": len(mal)}
    detalles = [f"Protección desactivada o firmas atrasadas: {', '.join(mal[:20])}"] if mal else []
    if sin_dato:
        detalles.append(f"{cuantos(sin_dato, 'equipo', 'equipos')} sin estado de protección disponible.")
    if not mal and not sin_dato:
        return Resultado(Estado.CUMPLE, todos(leidos, "El único equipo Windows tiene la protección activa y al día.",
                                                "Los {n} equipos Windows tienen la protección activa y al día."),
                         detalles, evidencia)
    if len(mal) == leidos:
        return Resultado(Estado.NO_CUMPLE, "Ningún equipo tiene la protección activa y al día.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(mal)} de {cuantos(leidos, 'equipo', 'equipos')} con la protección desactivada o atrasada.",
                     detalles, evidencia)


def cifrado(datos: DatosM365) -> Resultado | None:
    equipos = datos.equipos()
    if not equipos:
        return None
    pcs = [e for e in equipos if (e.get("operatingSystem") or "").lower() in ("windows", "macos")]
    if not pcs:
        return None
    sin = [e.get("deviceName", e["id"]) for e in pcs if not e.get("isEncrypted")]
    evidencia = {"ordenadores": len(pcs), "sin_cifrar": len(sin)}
    detalles = [f"Sin cifrar: {', '.join(sin[:20])}"] if sin else []
    if not sin:
        return Resultado(Estado.CUMPLE, f"Los {len(pcs)} ordenadores gestionados tienen el disco cifrado.",
                         detalles, evidencia)
    if len(sin) == len(pcs):
        return Resultado(Estado.NO_CUMPLE, "Ningún ordenador gestionado tiene el disco cifrado.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(sin)} de {len(pcs)} ordenadores sin cifrar.", detalles, evidencia)


def _compilacion(version: str | None) -> int | None:
    m = re.match(r"^10\.0\.(\d+)", version or "")
    return int(m.group(1)) if m else None


def sistemas_soportados(datos: DatosM365) -> Resultado | None:
    windows = _windows(datos)
    if not windows:
        return None
    fuera, desconocidos = [], 0
    for e in windows:
        compilacion = _compilacion(e.get("osVersion"))
        if compilacion is None:
            desconocidos += 1
        elif compilacion < WINDOWS_COMPILACION_MINIMA:
            nombre = "Windows 10" if compilacion < 22000 else "Windows 11 antiguo"
            fuera.append(f"{e.get('deviceName', e['id'])} ({nombre}, {e.get('osVersion')})")
    evidencia = {"equipos_windows": len(windows), "fuera_de_soporte": len(fuera),
                 "compilacion_minima": WINDOWS_COMPILACION_MINIMA}
    detalles = [f"Fuera de soporte (salvo licencias Enterprise/Education o ESU): {', '.join(fuera[:20])}"] \
        if fuera else []
    if desconocidos:
        detalles.append(f"{cuantos(desconocidos, 'equipo', 'equipos')} sin versión conocida.")
    if not fuera:
        return Resultado(Estado.CUMPLE, todos(len(windows) - desconocidos, "El único equipo Windows tiene una versión con soporte.",
                         "Los {n} equipos Windows tienen una versión con soporte."), detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"{len(fuera)} de {cuantos(len(windows), 'equipo Windows', 'equipos Windows')} con versión sin soporte.",
                     detalles, evidencia)


def _externos(regla: dict, dominios: list[str]) -> list[str]:
    acciones = regla.get("actions") or {}
    direcciones = []
    for campo in ("forwardTo", "redirectTo", "forwardAsAttachmentTo"):
        for d in acciones.get(campo) or []:
            correo = ((d.get("emailAddress") or {}).get("address") or "").lower()
            if correo and correo.rsplit("@", 1)[-1] not in dominios:
                direcciones.append(correo)
    return direcciones


def reenvio_externo(datos: DatosM365) -> Resultado | None:
    """Solo concluye si encuentra reenvíos: que no haya reglas no prueba que el reenvío esté bloqueado."""
    usuarios, dominios = datos.usuarios(), datos.dominios()
    if not usuarios or dominios is None:
        return None
    hallados = []
    miembros = [u for u in usuarios if u.get("accountEnabled") and u.get("userType", "Member") == "Member"]
    for u in miembros[:MAX_BUZONES]:
        for regla in datos.reglas_buzon(u["id"]) or []:
            if regla.get("isEnabled", True):
                for d in _externos(regla, dominios):
                    hallados.append(f"{u['userPrincipalName']} → {d}")
    if not hallados:
        return None
    texto = "1 regla reenvía" if len(hallados) == 1 else f"{len(hallados)} reglas reenvían"
    return Resultado(Estado.NO_CUMPLE, f"{texto} correo a buzones externos.",
                     [f"Reenvíos: {', '.join(hallados[:20])}"], {"reenvios_externos": len(hallados)})


_HEREDADA = {"exchangeActiveSync", "other"}


def _bloquea_heredada(p: dict) -> bool:
    cond = p.get("conditions") or {}
    apps = (cond.get("applications") or {}).get("includeApplications") or []
    usuarios = (cond.get("users") or {}).get("includeUsers") or []
    return ("block" in ((p.get("grantControls") or {}).get("builtInControls") or [])
            and _HEREDADA <= set(cond.get("clientAppTypes") or []) and "All" in apps and "All" in usuarios)


def autenticacion_heredada(datos: DatosM365) -> Resultado | None:
    """Bloqueada si están activos los valores predeterminados o una política de acceso condicional lo impide."""
    predeterminados = datos.valores_predeterminados()
    if predeterminados:
        return Resultado(Estado.CUMPLE, "Los valores de seguridad predeterminados bloquean la autenticación heredada.",
                         [], {"valores_predeterminados": True})
    politicas = datos.acceso_condicional()
    if politicas is None:
        if predeterminados is None:
            return None
        return Resultado(Estado.PARCIAL, "Ninguna política bloquea la autenticación heredada: los valores de seguridad "
                         "predeterminados están desactivados y sin Entra ID P1 no hay acceso condicional.",
                         ["Microsoft ya retiró la autenticación básica en casi todos los protocolos, pero el SMTP AUTH "
                          "básico (impresoras, escáneres, programas antiguos) puede seguir activo."],
                         {"valores_predeterminados": False, "acceso_condicional": None})
    bloqueo = [p for p in politicas if _bloquea_heredada(p)]
    activas = [p["displayName"] for p in bloqueo if p.get("state") == "enabled"]
    if activas:
        return Resultado(Estado.CUMPLE, f"La política «{activas[0]}» bloquea la autenticación heredada.", [],
                         {"politicas": activas})
    detalles = ["Microsoft ya retiró la autenticación básica en casi todos los protocolos, pero el SMTP AUTH básico "
                "puede seguir activo."]
    if bloqueo:
        detalles.insert(0, "Hay una política de bloqueo solo en modo informe: " + ", ".join(
            p["displayName"] for p in bloqueo))
    return Resultado(Estado.PARCIAL, "Ninguna política activa bloquea la autenticación heredada.", detalles,
                     {"politicas": []})


def _num(x: float) -> str:
    return f"{float(x):g}".replace(".", ",")


UMBRAL_PUNTUACION_BIEN = 70
UMBRAL_PUNTUACION_MAL = 40


def puntuacion_seguridad(datos: DatosM365) -> Resultado | None:
    """Puntuación de seguridad de Microsoft. Umbrales orientativos de AuditorIA."""
    p = datos.puntuacion_seguridad()
    if not p or not p.get("maxScore"):
        return None
    pct = round(100 * float(p.get("currentScore") or 0) / float(p["maxScore"]))
    perfiles = {x.get("id"): x for x in (datos.perfiles_puntuacion() or []) if not x.get("deprecated")}
    huecos = []
    for c in p.get("controlScores") or []:
        perfil = perfiles.get(c.get("controlName"))
        if perfil and perfil.get("maxScore"):
            falta = float(perfil["maxScore"]) - float(c.get("score") or 0)
            if falta > 0:
                huecos.append((falta, perfil.get("title") or c["controlName"]))
    huecos.sort(reverse=True)
    detalles = [f"{titulo} (+{_num(falta)} puntos)" for falta, titulo in huecos[:5]]
    media = next((a.get("averageScore") for a in p.get("averageComparativeScores") or []
                  if a.get("basis") == "AllTenants"), None)
    resumen = (f"Puntuación de seguridad de Microsoft: {pct} % ({_num(p.get('currentScore') or 0)} de "
               f"{_num(p['maxScore'])} puntos)")
    if media is not None:
        resumen += f"; la media de las organizaciones es {_num(media)} puntos"
    evidencia = {"porcentaje": pct, "actual": p.get("currentScore"), "maximo": p["maxScore"],
                 "fecha": p.get("createdDateTime")}
    if detalles:
        detalles.insert(0, "Mejoras con más puntos pendientes:")
    estado = (Estado.CUMPLE if pct >= UMBRAL_PUNTUACION_BIEN else
              Estado.PARCIAL if pct >= UMBRAL_PUNTUACION_MAL else Estado.NO_CUMPLE)
    return Resultado(estado, resumen + ".", detalles, evidencia)


def _consentimiento(politica: dict | None) -> str | None:
    if not politica:
        return None
    asignadas = (politica.get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned")
    if asignadas is None:
        return None
    if any("legacy" in p for p in asignadas):
        return "todos"
    if any(p.startswith("ManagePermissionGrantsForSelf.") for p in asignadas):
        return "verificados"
    return "ninguno"


def apps_ia(datos: DatosM365) -> Resultado | None:
    """IA-07: aplicaciones de IA de terceros con permisos sobre el correo, los archivos o el calendario."""
    from auditoria.conectores.apps_ia import MICROSOFT, AppIA, es_ia, evaluar

    concesiones = datos.permisos_delegados()
    if concesiones is None:
        return None
    apps: dict[str, AppIA] = {}
    for c in concesiones:
        sp_id = c.get("clientId")
        if not sp_id:
            continue
        if sp_id not in apps:
            sp = datos.aplicacion(sp_id) or {}
            nombre, editor = sp.get("displayName") or "", sp.get("publisherName") or ""
            if sp.get("appOwnerOrganizationId") == MICROSOFT or not es_ia(nombre, editor):
                apps[sp_id] = None
                continue
            apps[sp_id] = AppIA(nombre=nombre, editor=editor,
                                verificado=bool((sp.get("verifiedPublisher") or {}).get("verifiedPublisherId")))
        app = apps[sp_id]
        if app is None:
            continue
        if c.get("consentType") == "AllPrincipals":
            app.toda_la_empresa = True
        else:
            app.usuarios += 1
        app.permisos += [p for p in (c.get("scope") or "").split() if p not in app.permisos]
    return evaluar([a for a in apps.values() if a], _consentimiento(datos.politica_autorizacion()),
                   "Microsoft 365")


# --- Inicios de sesión (INC-04) -----------------------------------------------------------------------

_CONTRASENA_MAL = {50126, 50053, 50055}  # contraseña incorrecta, cuenta bloqueada, contraseña caducada


def inicios_sospechosos(datos: DatosM365) -> Resultado | None:
    inicios = datos.inicios_sesion()
    if inicios is None:
        return None
    correctos = [i for i in inicios if int((i.get("status") or {}).get("errorCode") or 0) == 0]
    paises: dict[str, int] = {}
    for i in correctos:
        pais = (i.get("location") or {}).get("countryOrRegion")
        if pais:
            paises[pais] = paises.get(pais, 0) + 1
    principal = max(paises, key=paises.get) if paises else None
    otros: dict[tuple[str, str], int] = {}
    for i in correctos:
        pais = (i.get("location") or {}).get("countryOrRegion")
        if pais and pais != principal:
            clave = (i.get("userPrincipalName") or "?", pais)
            otros[clave] = otros.get(clave, 0) + 1
    riesgo = sorted({f"{i.get('userPrincipalName')} ({i.get('riskLevelDuringSignIn')})" for i in inicios
                     if i.get("riskLevelDuringSignIn") in ("medium", "high")
                     and i.get("riskState") not in ("dismissed", "remediated")})
    fallidos: dict[str, int] = {}
    for i in inicios:
        if int((i.get("status") or {}).get("errorCode") or 0) in _CONTRASENA_MAL:
            u = i.get("userPrincipalName") or "?"
            fallidos[u] = fallidos.get(u, 0) + 1
    rafagas = sorted(((n, u) for u, n in fallidos.items() if n >= UMBRAL_FALLIDOS), reverse=True)
    detalles = ([f"Inicio de riesgo según Microsoft: {r}" for r in riesgo] +
                [f"Inicio correcto desde {pais} (lo habitual es {principal}): {u}, {n} "
                 f"{'vez' if n == 1 else 'veces'}" for (u, pais), n in sorted(otros.items())] +
                [f"{n} contraseñas fallidas contra {u}" for n, u in rafagas])
    evidencia = {"dias": DIAS_INICIOS, "inicios": len(inicios), "pais_habitual": principal,
                 "otros_paises": len(otros), "riesgo": len(riesgo), "cuentas_atacadas": len(rafagas)}
    if riesgo or (otros and rafagas and {u for u, _ in otros} & {u for _, u in rafagas}):
        return Resultado(Estado.NO_CUMPLE, f"Hay inicios de sesión de riesgo en los últimos {DIAS_INICIOS} días: "
                         "revisar ya si alguna cuenta está comprometida.", detalles, evidencia)
    if otros or rafagas:
        partes = []
        if otros:
            partes.append(f"{len(otros)} {'inicio' if len(otros) == 1 else 'inicios'} desde otros países")
        if rafagas:
            partes.append(f"{len(rafagas)} {'cuenta' if len(rafagas) == 1 else 'cuentas'} con muchas contraseñas "
                          "fallidas")
        return Resultado(Estado.PARCIAL, f"En los últimos {DIAS_INICIOS} días hay {' y '.join(partes)}: "
                         "confirmarlos con cada persona.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Sin inicios de sesión sospechosos en los últimos {DIAS_INICIOS} días "
                     f"({len(inicios)} revisados).", [], evidencia)


# --- Móviles (PRO-12) ---------------------------------------------------------------------------------

def _politica_moviles(politicas: list[dict] | None) -> list[str]:
    """Políticas de acceso condicional activas que exigen dispositivo conforme o app protegida en el móvil."""
    nombres = []
    for p in politicas or []:
        if p.get("state") != "enabled":
            continue
        plataformas = (((p.get("conditions") or {}).get("platforms") or {}).get("includePlatforms") or [])
        controles = set((p.get("grantControls") or {}).get("builtInControls") or [])
        if ({"all", "iOS", "android"} & set(plataformas)) and \
                controles & {"compliantDevice", "approvedApplication", "compliantApplication"}:
            nombres.append(p.get("displayName") or "?")
    return nombres


def moviles(datos: DatosM365) -> Resultado | None:
    from auditoria.conectores.moviles import evaluar_moviles

    dispositivos = datos.dispositivos()
    intune = [e for e in datos.equipos() or [] if str(e.get("operatingSystem") or "").lower() in
              ("ios", "ipados", "android")]
    if dispositivos is None and not intune:
        return None
    limite = datos.ahora - timedelta(days=90)
    lista, vistos = [], set()
    for e in intune:
        vistos.add((e.get("deviceName") or "").lower())
        lista.append({"nombre": e.get("deviceName"), "sistema": e.get("operatingSystem"),
                      "version": e.get("osVersion"), "gestionado": True,
                      "cifrado": e.get("isEncrypted"), "comprometido": False})
    for d in dispositivos or []:
        so = str(d.get("operatingSystem") or "")
        if so.lower() not in ("ios", "ipados", "android") or (d.get("displayName") or "").lower() in vistos:
            continue
        ultimo = _fecha(d.get("approximateLastSignInDateTime"))
        if ultimo and ultimo < limite:
            continue
        lista.append({"nombre": d.get("displayName"), "sistema": so, "version": d.get("operatingSystemVersion"),
                      "gestionado": bool(d.get("isManaged"))})
    politicas = _politica_moviles(datos.acceso_condicional())
    apps = {str(p.get("@odata.type", "")).split(".")[-1] for p in datos.proteccion_apps() or []}
    proteccion = politicas + [n for t, n in (("iosManagedAppProtection", "Protección de aplicaciones para iOS"),
                                             ("androidManagedAppProtection", "Protección de aplicaciones para Android"))
                              if t in apps]
    return evaluar_moviles(lista, proteccion, "Microsoft 365", datos.ahora,
                           nota="Los móviles que usan solo la app de correo del teléfono (Exchange ActiveSync) no "
                                "aparecen en Entra ID: compruébalos en el centro de administración de Exchange.")


COMPROBACIONES_M365: dict[str, Callable[[DatosM365], Resultado | None]] = {
    "MFA-01": mfa_usuarios,
    "MFA-02": mfa_admins,
    "ACC-02": cuentas_inactivas,
    "PRO-01": antimalware,
    "PRO-03": cifrado,
    "PAR-03": sistemas_soportados,
    "COR-06": reenvio_externo,
    "MFA-05": autenticacion_heredada,
    "GOB-05": puntuacion_seguridad,
    "IA-07": apps_ia,
    "INC-04": inicios_sospechosos,
    "PRO-12": moviles,
}


def evaluar_m365(graph: ClienteGraph, catalogo: dict[str, Control],
                 ahora: datetime | None = None) -> tuple[list[Hallazgo], dict[str, str]]:
    """Devuelve los hallazgos verificados y lo que no se pudo leer (para avisar al consultor)."""
    datos = DatosM365(graph, ahora=ahora or datetime.now(timezone.utc))
    hallazgos = []
    for control_id, funcion in COMPROBACIONES_M365.items():
        res = funcion(datos)
        if res is None:
            continue
        control = catalogo[control_id]
        hallazgos.append(Hallazgo(
            control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado), resumen=res.resumen, detalles=res.detalles,
            evidencia={"fuente": "Microsoft 365", **res.evidencia},
        ))
    return hallazgos, dict(datos.faltan)
