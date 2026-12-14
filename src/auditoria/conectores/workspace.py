"""Comprobaciones de Google Workspace (solo lectura): verificación en dos pasos, administradores,
cuentas sin uso y reenvío del correo a buzones externos. Mismo criterio que el conector de Microsoft 365:
solo emite un hallazgo cuando los datos permiten concluir.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from auditoria.conectores.google import ADMIN, GMAIL, INFORMES, ClienteGoogle, ErrorGoogle
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.texto import cuantos, todos

DIAS_INACTIVIDAD = 45
MAX_BUZONES = 300
DIAS_INICIOS = 7
UMBRAL_FALLIDOS = 10
_NUNCA = "1970-01-01T00:00:00.000Z"  # Google devuelve esta fecha si el usuario no ha entrado nunca


@dataclass
class DatosWorkspace:
    cliente: ClienteGoogle
    ahora: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    faltan: dict[str, str] = field(default_factory=dict)
    _cache: dict[str, object] = field(default_factory=dict)

    def _consultar(self, clave: str, funcion: Callable[[], object], motivo_403: str):
        if clave not in self._cache:
            try:
                self._cache[clave] = funcion()
            except ErrorGoogle as exc:
                self._cache[clave] = None
                self.faltan[clave] = motivo_403 if exc.estado in (401, 403) else str(exc)
        return self._cache[clave]

    def usuarios(self) -> list[dict] | None:
        """Usuarios activos (sin suspendidos ni archivados)."""
        return self._consultar("usuarios", lambda: [
            u for u in self.cliente.listar(f"{ADMIN}/users?customer=my_customer&maxResults=500&projection=basic",
                                           "users")
            if not u.get("suspended") and not u.get("archived")],
            "Falta autorizar el ámbito admin.directory.user.readonly.")

    def dominios(self) -> list[str] | None:
        def leer():
            dominios = self.cliente.listar(f"{ADMIN}/customer/my_customer/domains", "domains")
            return [d["domainName"].lower() for d in dominios] + [
                a["domainAliasName"].lower() for d in dominios for a in d.get("domainAliases") or []]

        return self._consultar("dominios", leer, "Falta autorizar el ámbito admin.directory.domain.readonly.")

    def autorizaciones(self) -> list[dict] | None:
        """Apps de terceros que los usuarios han autorizado con su cuenta (últimos 180 días)."""
        return self._consultar("autorizaciones", lambda: self.cliente.listar(
            f"{INFORMES}/activity/users/all/applications/token?eventName=authorize&maxResults=1000", "items"),
            "Falta autorizar el ámbito admin.reports.audit.readonly.")

    def inicios(self) -> list[dict] | None:
        """Eventos de inicio de sesión de los últimos DIAS_INICIOS días."""
        desde = (self.ahora - timedelta(days=DIAS_INICIOS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return self._consultar("inicios", lambda: self.cliente.listar(
            f"{INFORMES}/activity/users/all/applications/login?startTime={desde}&maxResults=1000", "items"),
            "Falta autorizar el ámbito admin.reports.audit.readonly.")

    def moviles(self) -> list[dict] | None:
        return self._consultar("moviles", lambda: self.cliente.listar(
            f"{ADMIN}/customer/my_customer/devices/mobile?maxResults=100&projection=FULL", "mobiledevices"),
            "Falta autorizar el ámbito admin.directory.device.mobile.readonly (o la gestión de móviles está "
            "desactivada).")

    def reenvio(self, correo: str) -> tuple[dict | None, list[dict]]:
        """(reenvío automático, filtros) del buzón; vacío si el usuario no tiene Gmail."""
        try:
            auto = self.cliente.obtener(f"{GMAIL}/users/{correo}/settings/autoForwarding", correo)
            filtros = self.cliente.obtener(f"{GMAIL}/users/{correo}/settings/filters", correo).get("filter") or []
            return auto, filtros
        except ErrorGoogle as exc:
            if exc.estado in (400, 404):  # el usuario no tiene el servicio de Gmail
                return None, []
            self.faltan.setdefault("reenvio", "Falta autorizar el ámbito gmail.settings.basic."
                                   if exc.estado in (401, 403) else str(exc))
            return None, []


def _fecha(texto: str | None) -> datetime | None:
    if not texto or texto == _NUNCA:
        return None
    try:
        return datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except ValueError:
        return None


def _lista(nombres: list[str], maximo: int = 15) -> str:
    return ", ".join(nombres[:maximo]) + (" …" if len(nombres) > maximo else "")


def mfa_usuarios(datos: DatosWorkspace) -> Resultado | None:
    usuarios = datos.usuarios()
    if not usuarios:
        return None
    sin = [u["primaryEmail"] for u in usuarios if not u.get("isEnrolledIn2Sv")]
    no_forzado = [u["primaryEmail"] for u in usuarios if not u.get("isEnforcedIn2Sv")]
    total = len(usuarios)
    detalles = [f"Usuarios sin verificación en dos pasos: {_lista(sin)}"] if sin else []
    if no_forzado:
        detalles.append(f"La verificación en dos pasos no es obligatoria para {cuantos(len(no_forzado), 'usuario', 'usuarios')} "
                        "(Seguridad > Verificación en dos pasos > Aplicación).")
    evidencia = {"usuarios": total, "sin_2sv": len(sin), "no_obligatoria": len(no_forzado)}
    if not sin and not no_forzado:
        return Resultado(Estado.CUMPLE, todos(total, "El único usuario tiene verificación en dos pasos y es obligatoria.",
                                                "Los {n} usuarios tienen verificación en dos pasos y es obligatoria."),
                         detalles, evidencia)
    if len(sin) == total:
        return Resultado(Estado.NO_CUMPLE, "Ningún usuario tiene la verificación en dos pasos activada.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL, f"{total - len(sin)} de {cuantos(total, 'usuario tiene', 'usuarios tienen')} verificación en dos pasos"
                     f"{', pero no es obligatoria para todos' if no_forzado else ''}.", detalles, evidencia)


def mfa_admins(datos: DatosWorkspace) -> Resultado | None:
    usuarios = datos.usuarios()
    if not usuarios:
        return None
    admins = [u for u in usuarios if u.get("isAdmin") or u.get("isDelegatedAdmin")]
    if not admins:
        return None
    sin = [u["primaryEmail"] for u in admins if not u.get("isEnrolledIn2Sv")]
    no_forzado = [u["primaryEmail"] for u in admins if not u.get("isEnforcedIn2Sv")]
    detalles = [f"Administradores: {_lista([u['primaryEmail'] for u in admins])}"]
    if sin:
        detalles.append(f"Sin verificación en dos pasos: {', '.join(sin)}")
    supers = sum(1 for u in admins if u.get("isAdmin"))
    if supers > 3:
        detalles.append(f"Hay {supers} superadministradores; Google recomienda pocos y no usarlos a diario.")
    evidencia = {"administradores": len(admins), "sin_2sv": len(sin), "no_obligatoria": len(no_forzado)}
    if not sin and not no_forzado:
        return Resultado(Estado.CUMPLE, f"Los {len(admins)} administradores tienen verificación en dos pasos "
                         "obligatoria.", detalles, evidencia)
    if len(sin) == len(admins):
        return Resultado(Estado.NO_CUMPLE, "Ningún administrador tiene verificación en dos pasos.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL, f"{len(sin)} de {len(admins)} administradores sin verificación en dos pasos"
                     if sin else "Los administradores tienen verificación en dos pasos, pero no es obligatoria.",
                     detalles, evidencia)


def cuentas_inactivas(datos: DatosWorkspace) -> Resultado | None:
    usuarios = datos.usuarios()
    if not usuarios:
        return None
    limite = datos.ahora - timedelta(days=DIAS_INACTIVIDAD)
    inactivos = []
    for u in usuarios:
        ultimo, creado = _fecha(u.get("lastLoginTime")), _fecha(u.get("creationTime"))
        if (ultimo and ultimo < limite) or (not ultimo and creado and creado < limite):
            inactivos.append(u["primaryEmail"])
    evidencia = {"cuentas_activas": len(usuarios), "inactivas": len(inactivos), "dias": DIAS_INACTIVIDAD}
    detalles = [f"Sin iniciar sesión en {DIAS_INACTIVIDAD} días: {_lista(inactivos, 20)}"] if inactivos else []
    if not inactivos:
        return Resultado(Estado.CUMPLE, todos(len(usuarios), f"La única cuenta no lleva más de {DIAS_INACTIVIDAD} días sin uso.",
                         f"Ninguna de las {{n}} cuentas lleva más de {DIAS_INACTIVIDAD} días sin uso."), detalles, evidencia)
    estado = Estado.NO_CUMPLE if len(inactivos) > max(2, len(usuarios) // 4) else Estado.PARCIAL
    return Resultado(estado, f"{len(inactivos)} de {cuantos(len(usuarios), 'cuenta activa lleva', 'cuentas activas llevan')} más de "
                     f"{DIAS_INACTIVIDAD} días sin uso.", detalles, evidencia)


def _es_externo(correo: str, dominios: list[str]) -> bool:
    return bool(correo) and correo.lower().rsplit("@", 1)[-1] not in dominios


def reenvio_externo(datos: DatosWorkspace) -> Resultado | None:
    """Solo concluye si encuentra reenvíos externos, como en Microsoft 365."""
    usuarios, dominios = datos.usuarios(), datos.dominios()
    if not usuarios or dominios is None:
        return None
    hallados = []
    for u in usuarios[:MAX_BUZONES]:
        correo = u["primaryEmail"]
        auto, filtros = datos.reenvio(correo)
        if auto and auto.get("enabled") and _es_externo(auto.get("emailAddress", ""), dominios):
            hallados.append(f"{correo} → {auto['emailAddress']} (todo el correo)")
        for f in filtros:
            destino = (f.get("action") or {}).get("forward", "")
            if _es_externo(destino, dominios):
                hallados.append(f"{correo} → {destino} (filtro)")
    if not hallados:
        return None
    texto = "1 buzón reenvía" if len(hallados) == 1 else f"{len(hallados)} reenvíos llevan"
    return Resultado(Estado.NO_CUMPLE, f"{texto} correo a buzones externos.",
                     [f"Reenvíos: {_lista(hallados, 20)}"], {"reenvios_externos": len(hallados)})


def apps_ia(datos: DatosWorkspace) -> Resultado | None:
    """IA-07: aplicaciones de IA que los usuarios han conectado a su cuenta de Google."""
    from auditoria.conectores.apps_ia import AppIA, es_ia, evaluar

    eventos = datos.autorizaciones()
    if eventos is None:
        return None
    apps: dict[str, AppIA] = {}
    personas: dict[str, set[str]] = {}
    for item in eventos:
        quien = (item.get("actor") or {}).get("email") or "?"
        for ev in item.get("events") or []:
            p = {x.get("name"): x.get("value") or x.get("multiValue") for x in ev.get("parameters") or []}
            nombre = str(p.get("app_name") or "")
            if not nombre or not es_ia(nombre):
                continue
            clave = str(p.get("client_id") or nombre)
            app = apps.setdefault(clave, AppIA(nombre=nombre))
            personas.setdefault(clave, set()).add(quien)
            alcances = p.get("scope") or []
            app.permisos += [s for s in (alcances if isinstance(alcances, list) else str(alcances).split())
                             if s not in app.permisos]
    for clave, app in apps.items():
        app.usuarios = len(personas[clave])
    return evaluar(list(apps.values()), None, "Google Workspace")


# Eventos de Google que indican un inicio de sesión sospechoso o una contraseña filtrada.
_SOSPECHOSOS = {"suspicious_login": "inicio sospechoso", "suspicious_login_less_secure_app":
                "inicio sospechoso desde una app poco segura", "suspicious_programmatic_login":
                "inicio sospechoso automatizado", "gov_attack_warning": "aviso de ataque respaldado por un gobierno",
                "account_disabled_password_leak": "cuenta desactivada por contraseña filtrada",
                "account_disabled_hijacked": "cuenta desactivada por posible robo"}


def inicios_sospechosos(datos: DatosWorkspace) -> Resultado | None:
    """INC-04: avisos de Google de inicios sospechosos y ráfagas de contraseñas fallidas."""
    items = datos.inicios()
    if items is None:
        return None
    sospechosos: dict[str, list[str]] = {}
    fallidos: dict[str, int] = {}
    total = 0
    for item in items:
        quien = (item.get("actor") or {}).get("email") or "?"
        for ev in item.get("events") or []:
            total += 1
            nombre = ev.get("name")
            if nombre in _SOSPECHOSOS:
                sospechosos.setdefault(quien, []).append(_SOSPECHOSOS[nombre])
            elif nombre == "login_failure":
                fallidos[quien] = fallidos.get(quien, 0) + 1
    rafagas = sorted(((n, u) for u, n in fallidos.items() if n >= UMBRAL_FALLIDOS), reverse=True)
    detalles = ([f"{u}: {', '.join(sorted(set(v)))}" for u, v in sorted(sospechosos.items())] +
                [f"{n} contraseñas fallidas contra {u}" for n, u in rafagas])
    evidencia = {"dias": DIAS_INICIOS, "eventos": total, "sospechosos": len(sospechosos),
                 "cuentas_atacadas": len(rafagas)}
    if sospechosos:
        n = len(sospechosos)
        return Resultado(Estado.NO_CUMPLE, f"Google ha avisado de inicios sospechosos en {n} "
                         f"{'cuenta' if n == 1 else 'cuentas'} en los últimos {DIAS_INICIOS} días.", detalles,
                         evidencia)
    if rafagas:
        n = len(rafagas)
        return Resultado(Estado.PARCIAL, f"{n} {'cuenta' if n == 1 else 'cuentas'} con muchas contraseñas fallidas "
                         f"en los últimos {DIAS_INICIOS} días: confirmar si es un error o un ataque.", detalles,
                         evidencia)
    return Resultado(Estado.CUMPLE, f"Sin inicios de sesión sospechosos en los últimos {DIAS_INICIOS} días "
                     f"({total} eventos revisados).", [], evidencia)


def moviles(datos: DatosWorkspace) -> Resultado | None:
    """PRO-12: móviles con la cuenta de Google de la empresa (gestión de móviles de Google)."""
    from auditoria.conectores.moviles import evaluar_moviles

    lista = datos.moviles()
    if lista is None:
        return None
    limite = datos.ahora - timedelta(days=90)
    salida = []
    for m in lista:
        ultimo = _fecha(m.get("lastSync"))
        if ultimo and ultimo < limite:
            continue
        so = str(m.get("os") or "")
        sistema = "iOS" if so.lower().startswith(("ios", "iphone", "ipados")) or "IOS" in str(m.get("type")) \
            else "Android" if so.lower().startswith("android") or m.get("type") == "ANDROID" else so
        nombre = m.get("model") or "?"
        if m.get("name"):
            nombre += f" de {m['name'][0]}"
        salida.append({
            "nombre": nombre, "sistema": sistema, "version": so.split()[-1] if so else None,
            "gestionado": True,  # la gestión de Google (básica o avanzada) permite borrar la cuenta del móvil
            "con_codigo": {"On": True, "Off": False}.get(m.get("devicePasswordStatus")),
            "cifrado": {"Encrypted": True, "Not encrypted": False}.get(m.get("encryptionStatus")),
            "comprometido": m.get("deviceCompromisedStatus") == "Compromised"})
    return evaluar_moviles(salida, ["Gestión de móviles de Google"] if salida else [], "Google Workspace",
                           datos.ahora)


COMPROBACIONES_WORKSPACE: dict[str, Callable[[DatosWorkspace], Resultado | None]] = {
    "MFA-01": mfa_usuarios,
    "MFA-02": mfa_admins,
    "ACC-02": cuentas_inactivas,
    "COR-06": reenvio_externo,
    "IA-07": apps_ia,
    "INC-04": inicios_sospechosos,
    "PRO-12": moviles,
}


def evaluar_workspace(cliente: ClienteGoogle, catalogo: dict[str, Control],
                      ahora: datetime | None = None) -> tuple[list[Hallazgo], dict[str, str]]:
    datos = DatosWorkspace(cliente, ahora=ahora or datetime.now(timezone.utc))
    hallazgos = []
    for control_id, funcion in COMPROBACIONES_WORKSPACE.items():
        res = funcion(datos)
        if res is None:
            continue
        control = catalogo[control_id]
        hallazgos.append(Hallazgo(
            control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado), resumen=res.resumen, detalles=res.detalles,
            evidencia={"fuente": "Google Workspace", **res.evidencia},
        ))
    return hallazgos, dict(datos.faltan)
