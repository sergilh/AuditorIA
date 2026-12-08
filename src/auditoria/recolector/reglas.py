"""Comprobaciones deterministas sobre los datos del recolector.

Sirven para el modo sin IA y como punto de partida que los agentes pueden matizar. Cada hallazgo
cita las evidencias de la instantánea en las que se apoya.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.instantanea import Instantanea
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.recolector.importar import equipos_de

BLOQUEO_MAXIMO = 900  # 15 minutos
DIAS_PARCHE = 45
DIAS_INACTIVIDAD = 45


def _agregado(pares: list[tuple[str, bool | None]], que: str, bien: str, mal: str) -> Resultado | None:
    """Cumple si todos los equipos con dato están bien; no cumple si ninguno; parcial en otro caso."""
    conocidos = [(n, ok) for n, ok in pares if ok is not None]
    if not conocidos:
        return None
    malos = [n for n, ok in conocidos if not ok]
    detalles = [f"{mal}: {', '.join(malos[:20])}"] if malos else []
    sin_dato = len(pares) - len(conocidos)
    if sin_dato:
        detalles.append(f"{sin_dato} equipos sin dato de {que}.")
    evidencia = {"equipos": len(pares), "con_dato": len(conocidos), "con_problemas": len(malos)}
    if not malos:
        return Resultado(Estado.CUMPLE, f"Los {len(conocidos)} equipos revisados {bien}.", detalles, evidencia)
    if len(malos) == len(conocidos):
        return Resultado(Estado.NO_CUMPLE, f"Ninguno de los {len(conocidos)} equipos revisados {bien}.",
                         detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(malos)} de {len(conocidos)} equipos: {mal.lower()}.", detalles, evidencia)


def antivirus(eqs: list[dict], _inst) -> Resultado | None:
    return _agregado([(e["nombre"], e["antivirus_ok"]) for e in eqs], "antivirus",
                     "tienen la protección antivirus activa y al día", "Protección desactivada o atrasada")


def cortafuegos(eqs, _inst):
    return _agregado([(e["nombre"], e["cortafuegos_ok"]) for e in eqs], "cortafuegos",
                     "tienen el cortafuegos activado", "Cortafuegos desactivado")


def cifrado(eqs, _inst):
    portatiles = [e for e in eqs if e["tipo"] == "portatil"]
    if not portatiles:
        return None
    return _agregado([(e["nombre"], e["cifrado_ok"]) for e in portatiles], "cifrado",
                     "portátiles tienen el disco cifrado", "Portátil sin cifrar")


def bloqueo(eqs, _inst):
    pares = []
    for e in eqs:
        if not e["bloqueo_conocido"]:
            pares.append((e["nombre"], None))
        else:
            s = e["bloqueo_segundos"]
            pares.append((e["nombre"], s is not None and s <= BLOQUEO_MAXIMO))
    return _agregado(pares, "bloqueo de sesión", "se bloquean solos en 15 minutos o menos",
                     "Sin bloqueo automático o con más de 15 minutos")


def administradores(eqs, _inst):
    puestos = [e for e in eqs if e["tipo"] != "servidor"]
    r = _agregado([(e["nombre"], not e["administradores"]) for e in puestos], "administradores",
                  "tienen usuarios sin permisos de administrador", "Usuarios con permisos de administrador")
    if r is not None:
        r.evidencia["usuarios_admin"] = sorted({a for e in puestos for a in e["administradores"]})
    return r


def macros(eqs, _inst):
    windows = [e for e in eqs if e.get("macros") is not None]
    if not windows:
        return None
    directiva = [e["nombre"] for e in windows if e["macros"] == "directiva"]
    permitidas = [e["nombre"] for e in windows if e["macros"] == "permitidas"]
    defecto = [e["nombre"] for e in windows if e["macros"] == "predeterminado"]
    detalles = []
    if permitidas:
        detalles.append(f"Macros permitidas sin aviso: {', '.join(permitidas)}")
    if defecto:
        detalles.append(f"Sin directiva (depende de la configuración por defecto de Office): {', '.join(defecto)}")
    evidencia = {"equipos": len(windows), "con_directiva": len(directiva)}
    if len(directiva) == len(windows):
        return Resultado(Estado.CUMPLE, "Las macros de internet están bloqueadas por directiva en todos los equipos.",
                         detalles, evidencia)
    if permitidas and len(permitidas) == len(windows):
        return Resultado(Estado.NO_CUMPLE, "Las macros están permitidas en todos los equipos.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(windows) - len(directiva)} de {len(windows)} equipos sin directiva "
                     "que bloquee las macros de internet.", detalles, evidencia)


def usb(eqs, _inst):
    windows = [e for e in eqs if e.get("usb_controlado") is not None]
    if not windows:
        return None
    sin_control = [e["nombre"] for e in windows if not e["usb_controlado"]]
    con_autorun = [e["nombre"] for e in windows if not e["autoarranque_desactivado"]]
    detalles = []
    if sin_control:
        detalles.append(f"Memorias USB sin restricción: {', '.join(sin_control)}")
    if con_autorun:
        detalles.append(f"Reproducción automática activa: {', '.join(con_autorun)}")
    evidencia = {"equipos": len(windows), "sin_control": len(sin_control), "con_autorun": len(con_autorun)}
    if not sin_control and not con_autorun:
        return Resultado(Estado.CUMPLE, "USB controlado y reproducción automática desactivada.", detalles, evidencia)
    if len(sin_control) == len(windows) and len(con_autorun) == len(windows):
        return Resultado(Estado.NO_CUMPLE, "Ningún equipo limita las memorias USB ni la reproducción automática.",
                         detalles, evidencia)
    return Resultado(Estado.PARCIAL, "Control de USB o de reproducción automática incompleto.", detalles, evidencia)


def actualizaciones(eqs, _inst):
    pares = []
    for e in eqs:
        dias, auto = e["dias_ultimo_parche"], e["actualizaciones_auto"]
        if dias is None and auto is None:
            pares.append((e["nombre"], None))
        else:
            pares.append((e["nombre"], auto is not False and (dias is None or dias <= DIAS_PARCHE)))
    r = _agregado(pares, "actualizaciones", f"se actualizan solos y tienen parches de los últimos {DIAS_PARCHE} días",
                  f"Actualizaciones desactivadas o más de {DIAS_PARCHE} días sin parches")
    if r is not None:
        r.evidencia["dias_por_equipo"] = {e["nombre"]: e["dias_ultimo_parche"] for e in eqs}
    return r


def soportados(eqs, _inst):
    r = _agregado([(f"{e['nombre']} ({e['sistema']})", e["soportado"]) for e in eqs], "versión",
                  "tienen un sistema con soporte del fabricante", "Sistema sin soporte")
    if r is not None and r.estado == Estado.PARCIAL:
        r.estado = Estado.NO_CUMPLE  # Un solo equipo sin soporte ya incumple el control.
    return r


def _directorio(inst: Instantanea):
    return next(iter(inst.buscar(tipo="directorio_activo")), None)


def politica_contrasenas(_eqs, inst):
    ev = _directorio(inst)
    pol = (ev.datos.get("politica") or {}) if ev else {}
    longitud = pol.get("longitud_minima")
    if longitud is None:
        return None
    caducidad = f"caducidad cada {pol['caducidad_dias']} días" if pol.get("caducidad_dias") else "sin caducidad"
    intentos = (f"bloqueo tras {pol['bloqueo_intentos']} intentos fallidos" if pol.get("bloqueo_intentos")
                else "sin bloqueo por intentos fallidos")
    detalles = [f"Longitud mínima {longitud}, {caducidad}, {intentos}."]
    evidencia = {"politica": pol}
    if longitud >= 14:
        return Resultado(Estado.CUMPLE, f"La política del dominio exige {longitud} caracteres.", detalles, evidencia)
    if longitud >= 8:
        return Resultado(Estado.PARCIAL, f"La política del dominio exige {longitud} caracteres: suficiente solo "
                         "con MFA.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"La política del dominio solo exige {longitud} caracteres.", detalles,
                     evidencia)


def cuentas_inactivas(_eqs, inst):
    ev = _directorio(inst)
    if ev is None or not ev.datos.get("usuarios"):
        return None
    ahora = ev.recogida if ev.recogida.tzinfo else ev.recogida.replace(tzinfo=timezone.utc)
    inactivas = []
    activas = [u for u in ev.datos["usuarios"] if u.get("activa")]
    for u in activas:
        ultimo = u.get("ultimo_inicio")
        fecha = datetime.fromisoformat(ultimo.replace("Z", "+00:00")) if ultimo else None
        if fecha is None or (ahora - fecha).days > DIAS_INACTIVIDAD:
            inactivas.append(u.get("cuenta"))
    evidencia = {"cuentas_activas": len(activas), "inactivas": len(inactivas)}
    detalles = [f"Cuentas activas sin uso en {DIAS_INACTIVIDAD} días: {', '.join(map(str, inactivas[:20]))}"] \
        if inactivas else []
    if not inactivas:
        return Resultado(Estado.CUMPLE, f"Las {len(activas)} cuentas activas del dominio se usan.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL if len(inactivas) <= 2 else Estado.NO_CUMPLE,
                     f"{len(inactivas)} de {len(activas)} cuentas activas del dominio sin uso en "
                     f"{DIAS_INACTIVIDAD} días.", detalles, evidencia)


# control → (comprobación, tipos de evidencia en que se apoya)
COMPROBACIONES: dict[str, tuple[Callable, tuple[str, ...]]] = {
    "PRO-01": (antivirus, ("equipo_proteccion",)),
    "PRO-02": (cortafuegos, ("equipo_proteccion",)),
    "PRO-03": (cifrado, ("equipo_proteccion",)),
    "PRO-04": (bloqueo, ("equipo_proteccion",)),
    "PRO-05": (administradores, ("equipo_proteccion",)),
    "PRO-06": (macros, ("equipo_proteccion",)),
    "PRO-07": (usb, ("equipo_proteccion",)),
    "PAR-01": (actualizaciones, ("equipo_sistema",)),
    "PAR-03": (soportados, ("equipo_sistema",)),
    "CON-03": (politica_contrasenas, ("directorio_activo",)),
    "ACC-02": (cuentas_inactivas, ("directorio_activo",)),
}


def evaluar_recolector(inst: Instantanea, catalogo: dict[str, Control]) -> list[Hallazgo]:
    eqs = equipos_de(inst)
    hallazgos = []
    for control_id, (funcion, tipos) in COMPROBACIONES.items():
        res = funcion(eqs, inst)
        if res is None:
            continue
        citas = sorted(e.id for t in tipos for e in inst.buscar(tipo=t, fuente="recolector"))
        detalles = [inst.revelar(d) for d in res.detalles]
        if "usuarios_admin" in res.evidencia:
            res.evidencia["usuarios_admin"] = [inst.revelar(u) for u in res.evidencia["usuarios_admin"]]
        if tipos[0] != "directorio_activo":
            detalles.append(f"Resultado sobre los {len(eqs)} equipos revisados con el recolector.")
        control = catalogo[control_id]
        hallazgos.append(Hallazgo(
            control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado), resumen=res.resumen, detalles=detalles,
            evidencia={"fuente": "Recolector", "citas": citas, **res.evidencia}))
    return hallazgos
