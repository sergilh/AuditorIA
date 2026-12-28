"""Comprobaciones deterministas sobre los datos del recolector.

Sirven para el modo sin IA y como punto de partida que los agentes pueden matizar. Cada hallazgo
cita las evidencias de la instantánea en las que se apoya.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone

from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.instantanea import Instantanea
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.recolector.importar import DIAS_COPIA_RECIENTE, equipos_de

BLOQUEO_MAXIMO = 900  # 15 minutos
DIAS_PARCHE = 45
DIAS_INACTIVIDAD = 45
DIAS_CLAVE_ADMIN = 365
DIAS_ADMIN_INTEGRADO = 30
COBERTURA_MINIMA = 0.8  # para dar un «cumple» hace falta el dato de al menos el 80 % de los equipos


_FEMENINOS = {"carpeta", "cuenta", "herramienta", "cámara", "copia", "impresora", "red", "wifi", "contraseña",
              "tarea", "extensión", "aplicación", "directiva", "plantilla"}


def _unico(uno: str) -> str:
    """«el único equipo» o «la única carpeta», según el género del sustantivo."""
    if uno.split()[0].lower() in _FEMENINOS:
        return f"la única {uno}"
    return f"el único {uno}"


def _mayuscula(frase: str) -> str:
    """Primera letra en mayúscula sin tocar el resto (capitalize() pasaría «Windows» a «windows»)."""
    return frase[:1].upper() + frase[1:]


def _cuantos(n: int, uno: str, varios: str, todos: bool = False) -> str:
    if n == 1:
        return _mayuscula(_unico(uno)) if todos else f"1 {uno}"
    return f"Los {n} {varios}" if todos else f"{n} {varios}"


def _los(n: int, uno: str, varios: str) -> str:
    """«los 3 equipos» o «el único equipo» (en minúscula; se capitaliza donde haga falta)."""
    if n == 1:
        return _unico(uno)
    return f"l{'as' if uno.split()[0].lower() in _FEMENINOS else 'os'} {n} {varios}"


def _ninguno(n: int, uno: str, varios: str) -> str:
    """«Ninguno de los 3 puestos» o «El único puesto no» (el verbo va detrás, en singular)."""
    if n == 1:
        return f"{_mayuscula(_unico(uno))} no"
    fem = uno.split()[0].lower() in _FEMENINOS
    return f"Ningun{'a' if fem else 'o'} de l{'as' if fem else 'os'} {n} {varios}"


def _singular(frase: str) -> str:
    """Pasa a singular los verbos habituales de las frases de los equipos ("tienen" → "tiene")."""
    for pl, sg in (("tienen", "tiene"), ("se actualizan", "se actualiza"), ("están", "está"), ("usan", "usa"),
                   ("cifran", "cifra"), ("bloquean", "bloquea"), ("piden", "pide"), ("hacen", "hace"), ("solos", "solo")):
        frase = re.sub(rf"\b{pl}\b", sg, frase)
    return frase


def _hace(dias: int) -> str:
    return "hoy" if dias <= 0 else "ayer" if dias == 1 else f"hace {dias} días"


def _agregado(pares: list[tuple[str, bool | None]], que: str, bien: str, mal: str) -> Resultado | None:
    """Cumple si todos los equipos con dato están bien; no cumple si ninguno; parcial en otro caso."""
    conocidos = [(n, ok) for n, ok in pares if ok is not None]
    if not conocidos:
        return None
    malos = [n for n, ok in conocidos if not ok]
    detalles = [f"{mal}: {', '.join(malos[:20])}"] if malos else []
    sin_dato = len(pares) - len(conocidos)
    if sin_dato:
        detalles.append(f"{_cuantos(sin_dato, 'equipo', 'equipos')} sin dato de {que}.")
    evidencia = {"equipos": len(pares), "con_dato": len(conocidos), "con_problemas": len(malos)}
    if not malos and len(conocidos) < COBERTURA_MINIMA * len(pares):
        # Que estén bien los pocos equipos que se pudieron leer no prueba que lo estén todos.
        return Resultado(Estado.PARCIAL, f"Solo se pudo comprobar en {len(conocidos)} de {len(pares)} equipos "
                         f"(y en esos está bien): faltan datos de {que}.", detalles, evidencia)
    if not malos:
        if len(conocidos) == 1:
            return Resultado(Estado.CUMPLE, f"El único equipo revisado {_singular(bien)}.", detalles, evidencia)
        return Resultado(Estado.CUMPLE, f"Los {len(conocidos)} equipos revisados {bien}.", detalles, evidencia)
    if len(malos) == len(conocidos):
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(conocidos), 'equipo revisado', 'equipos revisados', todos=True)}: "
                         f"{mal.lower()}.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(malos)} de {len(conocidos)} equipos: {mal.lower()}.", detalles, evidencia)


def antivirus(eqs: list[dict], _inst) -> Resultado | None:
    return _agregado([(e["nombre"], e["antivirus_ok"]) for e in eqs], "antivirus",
                     "tienen la protección antivirus activa y al día", "Protección desactivada o atrasada")


def cortafuegos(eqs, _inst):
    return _agregado([(e["nombre"], e["cortafuegos_ok"]) for e in eqs], "cortafuegos",
                     "tienen el cortafuegos activado", "Cortafuegos desactivado")


def cifrado(eqs, inst):
    portatiles = [e for e in eqs if e["tipo"] == "portatil"]
    if not portatiles:
        return None
    return _con_sensibles(_agregado([(e["nombre"], e["cifrado_ok"]) for e in portatiles], "cifrado",
                                    "portátiles tienen el disco cifrado", "Portátil sin cifrar"),
                          portatiles, inst, lambda e: e["cifrado_ok"] is False)


def bloqueo(eqs, _inst):
    pares = []
    for e in eqs:
        if not e["bloqueo_conocido"]:
            pares.append((e["nombre"], None))
        else:
            s = e["bloqueo_segundos"]
            bien = s is not None and s <= BLOQUEO_MAXIMO
            # Para quien lo revise: qué se ha visto (nada configurado o cuántos minutos).
            visto = "" if bien else (" (nunca se bloquea solo)" if s is None else f" (se bloquea a los {s // 60} min)")
            pares.append((e["nombre"] + visto, bien))
    return _agregado(pares, "bloqueo de sesión", "se bloquean solos en 15 minutos o menos",
                     "Sin bloqueo automático o con más de 15 minutos")


def administradores(eqs, _inst):
    puestos = [e for e in eqs if e["tipo"] != "servidor"]
    r = _agregado([(e["nombre"], not e["administradores"]) for e in puestos], "administradores",
                  "tienen usuarios sin permisos de administrador", "Usuarios con permisos de administrador")
    if r is not None:
        r.evidencia["usuarios_admin"] = sorted({a for e in puestos for a in e["administradores"]})
    return r


_OFFICE = re.compile(r"Microsoft (Office|365)|Office 16|Microsoft (Word|Excel|PowerPoint)\b|LibreOffice", re.I)


def _sin_office(e) -> bool:
    """Equipo con la lista de programas leída y sin Office (ni LibreOffice): las macros no le afectan."""
    programas = _lista_ps(e.get("software"))
    return bool(programas) and not any(_OFFICE.search(str((p or {}).get("nombre") or "")) for p in programas
                                       if isinstance(p, dict))


def macros(eqs, _inst):
    windows = [e for e in eqs if e.get("macros") is not None]
    if not windows:
        return None
    sin_office = [e["nombre"] for e in windows if _sin_office(e)]
    windows = [e for e in windows if e["nombre"] not in sin_office]
    if not windows:
        return Resultado(Estado.NO_APLICA, "Ningún equipo revisado tiene Office instalado: las macros no aplican.",
                         [f"Sin Office: {', '.join(sin_office)}"], {"sin_office": len(sin_office)})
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
    return Resultado(Estado.PARCIAL, (f"{len(windows) - len(directiva)} de {len(windows)} equipos sin directiva " if len(windows) > 1 else
                      "El equipo no tiene directiva ") + "que bloquee las macros de internet.", detalles, evidencia)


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
    res = _cuentas_inactivas(inst)
    retirados = _equipos_retirados(inst)
    if res is None or not retirados:
        return res
    res.detalles.append(f"Equipos que ya no se usan y siguen activos en el dominio: {', '.join(retirados)}")
    res.evidencia["equipos_retirados_activos"] = len(retirados)
    if res.estado == Estado.CUMPLE:
        res.estado = Estado.PARCIAL
        res.resumen += f" Pero {_cuantos(len(retirados), 'equipo retirado sigue', 'equipos retirados siguen')} activo en el dominio."
    return res


def _cuentas_inactivas(inst):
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
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(activas), 'cuenta activa', 'cuentas activas'))} del dominio "
                         f"{'se usa' if len(activas) == 1 else 'se usan'}.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL if len(inactivas) <= 2 else Estado.NO_CUMPLE,
                     f"{len(inactivas)} de {len(activas)} cuentas activas del dominio sin uso en "
                     f"{DIAS_INACTIVIDAD} días.", detalles, evidencia)


def _por_numero(malos: list[str], total: int, que: str, bien: str, uno_parcial: bool = True,
                evidencia: dict | None = None) -> Resultado:
    """Cumple sin casos; parcial con uno (si `uno_parcial`); no cumple con más."""
    evidencia = {"revisados": total, "con_problemas": len(malos), **(evidencia or {})}
    detalles = [f"{que}: {', '.join(malos[:20])}"] if malos else []
    if not malos:
        return Resultado(Estado.CUMPLE, bien, detalles, evidencia)
    # Uno solo es «parcial» si hay más equipos bien; si el único revisado falla, no cumple.
    estado = Estado.PARCIAL if len(malos) == 1 and uno_parcial and total > 1 else Estado.NO_CUMPLE
    return Resultado(estado, f"{que}: {len(malos)} de {total}.", detalles, evidencia)


def _puestos(eqs):
    return [e for e in eqs if e["tipo"] != "servidor"]


# --- Red interna: descubrimiento de la red y servicios de los equipos --------------------------------

def _dispositivos(inst: Instantanea) -> list[dict]:
    vistos, salida = set(), []
    for ev in inst.buscar(tipo="descubrimiento_red"):
        for d in ev.datos.get("dispositivos") or []:
            if d.get("ip") not in vistos:
                vistos.add(d.get("ip"))
                salida.append(d)
    return salida


def _nombre_disp(d: dict) -> str:
    return f"{d.get('ip')}" + (f" ({d['nombre'].split('.')[0]})" if d.get("nombre") else "")


def _mac_privada(prefijo) -> bool:
    """Dirección MAC aleatoria («privada»): el segundo carácter es 2, 6, A o E (bit de administración local)."""
    texto = str(prefijo or "").replace(":", "").replace("-", "")
    return len(texto) >= 2 and texto[1].upper() in "26AE"


def _es_ordenador(d: dict) -> bool:
    puertos = set(_lista_ps(d.get("puertos")))
    return bool(puertos & {135, 3389}) or bool(d.get("es_este_equipo"))


INSEGUROS = {23: "Telnet", 21: "FTP", 5900: "VNC"}


def protocolos_en_claro(eqs, inst):
    disp = _dispositivos(inst)
    if not disp:
        return None
    hallados, telnet = [], False
    for d in disp:
        malos = [INSEGUROS[p] for p in d.get("puertos") or [] if p in INSEGUROS]
        if malos:
            hallados.append(f"{_nombre_disp(d)}: {', '.join(malos)}")
            telnet = telnet or "Telnet" in malos
    evidencia = {"dispositivos": len(disp), "con_protocolos_en_claro": len(hallados)}
    detalles = [f"Servicios sin cifrar: {'; '.join(hallados)}"] if hallados else []
    if not hallados:
        return Resultado(Estado.CUMPLE, f"{_ninguno(len(disp), 'dispositivo', 'dispositivos')} de la red ofrece Telnet, FTP ni "
                         "VNC.", detalles, evidencia)
    if telnet or len(hallados) > 1:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(hallados), 'dispositivo', 'dispositivos')} de la red con servicios que envían las "
                         "contraseñas sin cifrar" + (" (incluido Telnet)." if telnet else "."), detalles, evidencia)
    return Resultado(Estado.PARCIAL, "Un dispositivo de la red ofrece FTP o VNC sin cifrar.", detalles, evidencia)


def video_en_red(eqs, inst):
    disp = _dispositivos(inst)
    if not disp:
        return None
    camaras = [_nombre_disp(d) for d in disp if 554 in _lista_ps(d.get("puertos")) and not _es_ordenador(d)]
    r = _por_numero(camaras, len(disp), "Cámaras o grabadores (vídeo RTSP) en la red de los ordenadores",
                    "No hay cámaras ni grabadores en la red de los ordenadores.")
    if camaras:
        r.resumen = (f"{len(camaras)} {'cámara o grabador' if len(camaras) == 1 else 'cámaras o grabadores'} en la "
                     "misma red que los ordenadores.")
    return r


def panel_sin_cifrar(eqs, inst):
    disp = [d for d in _dispositivos(inst) if not _es_ordenador(d)]
    con_web = [d for d in disp if set(_lista_ps(d.get("puertos"))) & {80, 8080, 443, 8443}]
    if not con_web:
        return None
    solo_http = [d for d in con_web if not set(_lista_ps(d.get("puertos"))) & {443, 8443}]
    graves = [d for d in solo_http if d.get("es_puerta_enlace") or "nas" in str(d.get("nombre") or "").lower()]
    evidencia = {"con_panel_web": len(con_web), "solo_http": len(solo_http)}
    detalles = [f"Panel web sin HTTPS: {', '.join(_nombre_disp(d) for d in solo_http)}"] if solo_http else []
    if not solo_http:
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(con_web), 'dispositivo', 'dispositivos'))} con panel web "
                         f"{'lo ofrece' if len(con_web) == 1 else 'lo ofrecen'} por HTTPS.",
                         detalles, evidencia)
    if graves:
        return Resultado(Estado.NO_CUMPLE, "El router o el NAS solo se administran por HTTP, sin cifrar.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL, f"{_cuantos(len(solo_http), 'dispositivo', 'dispositivos')} solo con panel web sin cifrar (HTTP).",
                     detalles, evidencia)


ADMINISTRACION = {22: "SSH", 23: "Telnet", 3389: "escritorio remoto", 5900: "VNC"}


def segmentacion(_eqs, inst):
    """RED-16: desde la red de la sonda, qué se alcanza de las otras redes (sedes, VLAN de servidores...)."""
    redes = list(inst.buscar(tipo="descubrimiento_red"))
    propias = {ev.datos.get("segmento") for ev in redes if ev.datos.get("segmento")}
    segmentos = []
    for ev in redes:
        for seg in ev.datos.get("segmentos") or []:
            if seg not in segmentos:
                segmentos.append(seg)
    otras = [seg for seg in segmentos if seg not in propias]
    if not otras:
        return None
    disp = _dispositivos(inst)
    por_segmento = {seg: [] for seg in segmentos}
    for d in disp:
        por_segmento.setdefault(d.get("segmento") or next(iter(propias), "?"), []).append(d)
    detalles = [f"{seg}{' (red de la sonda)' if seg in propias else ''}: "
                f"{_cuantos(len(por_segmento.get(seg, [])), 'dispositivo', 'dispositivos')}" for seg in segmentos]
    detalles += [ev.datos["aviso"] for ev in redes if ev.datos.get("aviso")]
    alcanzables = [d for seg in otras for d in por_segmento.get(seg, [])]
    administrables = []
    for d in alcanzables:
        puertos = [ADMINISTRACION[p] for p in d.get("puertos") or [] if p in ADMINISTRACION]
        if puertos:
            administrables.append((d, puertos))
    if administrables:
        detalles.append("Se administran desde la red de la sonda: "
                        + "; ".join(f"{_nombre_disp(d)} [{d.get('segmento')}]: {', '.join(p)}" for d, p in administrables[:20]))
    evidencia = {"segmentos": len(segmentos), "otras_redes": len(otras), "alcanzables": len(alcanzables),
                 "con_administracion": len(administrables)}
    if not alcanzables:
        return Resultado(Estado.CUMPLE, f"Desde la red de la sonda no responde ningún dispositivo de "
                         f"{'la otra red probada' if len(otras) == 1 else f'las {len(otras)} otras redes probadas'}.",
                         detalles, evidencia)
    if not administrables:
        return Resultado(Estado.CUMPLE, f"Desde la red de la sonda se ven {_cuantos(len(alcanzables), 'dispositivo', 'dispositivos')} "
                         "de otras redes, pero ninguno se puede administrar (SSH, Telnet, escritorio remoto o VNC).",
                         detalles, evidencia)
    telnet = any("Telnet" in p for _d, p in administrables)
    estado = Estado.NO_CUMPLE if telnet or len(administrables) > 2 else Estado.PARCIAL
    return Resultado(estado, f"Desde la red de la sonda se puede administrar "
                     f"{_cuantos(len(administrables), 'dispositivo', 'dispositivos')} de otras redes: la red no está separada.",
                     detalles, evidencia)


def linux_bastionado(eqs, _inst):
    """PRO-13: SSH, cortafuegos, parches de seguridad y antivirus en los servidores Linux."""
    linux = [e for e in eqs if e["so"] == "linux"]
    if not linux:
        return None
    graves, faltas, detalles, mas_de_una = [], [], [], False
    for e in linux:
        problemas = []
        if "SSH permite entrar como root con contraseña" in e["servicios_riesgo"]:
            problemas.append("SSH deja entrar como root con contraseña")
            graves.append(e["nombre"])
        ssh = (e["servicios"] or {}).get("ssh_config") or {}
        if (e["servicios"] or {}).get("ssh") and ssh.get("passwordauthentication") == "yes":
            problemas.append("SSH acepta contraseñas")
        if e["cortafuegos_ok"] is False:
            problemas.append("sin cortafuegos")
        if e["actualizaciones_auto"] is False:
            problemas.append("actualizaciones de seguridad pendientes")
        if e["antivirus_ok"] is False:
            problemas.append("sin antivirus ni EDR")
        if e["soportado"] is False:
            problemas.append(f"{e['sistema']} sin soporte")
        if problemas:
            mas_de_una = mas_de_una or len(problemas) > 1
            faltas.append(e["nombre"])
            detalles.append(f"{e['nombre']}: {', '.join(problemas)}")
    evidencia = {"servidores_linux": len(linux), "con_problemas": len(faltas), "root_por_ssh": len(graves)}
    if not faltas:
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(linux), 'equipo Linux', 'equipos Linux'))} "
                         f"{'cumple' if len(linux) == 1 else 'cumplen'} lo básico: SSH sin root, cortafuegos, parches y antivirus.",
                         detalles, evidencia)
    estado = Estado.NO_CUMPLE if graves or mas_de_una else Estado.PARCIAL
    todos = len(faltas) == len(linux)
    return Resultado(estado, f"{_cuantos(len(faltas), 'equipo Linux', 'equipos Linux', todos)}"
                     f"{'' if todos else f' de {len(linux)}'} con medidas básicas sin aplicar"
                     + (" (root por SSH con contraseña)." if graves else "."), detalles, evidencia)


# --- Registros, vigilancia y EDR ----------------------------------------------------------------------

def edr(eqs, _inst):
    """PRO-14: detección y respuesta (EDR) en los equipos, no solo antivirus."""
    pares = [(e["nombre"], bool(e["edr"])) for e in eqs if e.get("edr") is not None]
    r = _agregado(pares, "EDR", "tienen EDR (detección y respuesta)", "Sin EDR, solo antivirus")
    if r is not None:
        r.resumen = r.resumen.replace("edr", "EDR")
        productos = sorted({p for e in eqs for p in (e.get("edr") or [])})
        if productos:
            r.detalles.insert(0, f"EDR encontrado: {', '.join(productos)}")
        r.evidencia["productos"] = productos
    return r


# Subcategorías de la directiva de auditoría de Windows (GUID, no dependen del idioma) y lo que se espera:
# 1 = aciertos, 2 = errores, 3 = los dos. Recomendaciones de CIS y de Microsoft para detectar ataques.
AUDITORIA_WINDOWS = {
    "{0CCE9215-69AE-11D9-BED3-505054503030}": ("inicio de sesión", 3),
    "{0CCE922B-69AE-11D9-BED3-505054503030}": ("creación de procesos", 1),
    "{0CCE9235-69AE-11D9-BED3-505054503030}": ("gestión de cuentas de usuario", 1),
    "{0CCE9237-69AE-11D9-BED3-505054503030}": ("gestión de grupos de seguridad", 1),
}
DIAS_REGISTROS = 90
_HORA_LOCAL = re.compile(r"CMOS|Free-running|Reloj", re.I)


def _problemas_registros(e: dict) -> tuple[list[str], bool]:
    """Problemas de los registros de un equipo y si se pudo revisar la directiva de auditoría."""
    r = e.get("registros") or {}
    vig = r.get("vigilancia") or {}
    centralizado = bool(vig.get("agentes_registros"))
    problemas, conocido = [], True
    if e["so"] == "linux":
        if not r.get("journal_persistente") and not centralizado:
            problemas.append("los registros se pierden al reiniciar")
        if e["tipo"] == "servidor" and not r.get("auditd"):
            problemas.append("sin auditd")
        if not r.get("hora_origen"):
            problemas.append("la hora no se sincroniza")
        return problemas, conocido
    dias = r.get("dias_seguridad")
    seguridad = next((d for d in _lista_ps(r.get("diarios")) if isinstance(d, dict) and d.get("nombre") == "Security"), {})
    if not centralizado:
        if isinstance(dias, int) and dias < DIAS_REGISTROS:
            problemas.append(f"el registro de seguridad solo guarda {dias} días")
        elif dias is None and isinstance(seguridad.get("max_mb"), (int, float)) and seguridad["max_mb"] < 128:
            problemas.append(f"registro de seguridad de {seguridad['max_mb']} MB")
    auditoria = r.get("auditoria")
    if isinstance(auditoria, dict):
        faltan = [nombre for guid, (nombre, bits) in AUDITORIA_WINDOWS.items()
                  if (int(auditoria.get(guid) or 0) & bits) != bits]
        if faltan:
            problemas.append(f"sin auditar {', '.join(faltan)}")
    else:
        conocido = False
    if r.get("hora_origen") and _HORA_LOCAL.search(str(r["hora_origen"])):
        problemas.append("la hora no se sincroniza con un servidor")
    return problemas, conocido


def registros_equipos(eqs, _inst):
    """INC-05: los equipos registran lo necesario para investigar y lo guardan el tiempo suficiente."""
    con = [e for e in eqs if e.get("registros")]
    if not con:
        return None
    malos, detalles, revisados = [], [], 0
    for e in con:
        problemas, conocido = _problemas_registros(e)
        if not problemas and not conocido:
            continue  # sin permisos de administrador: no se sabe
        revisados += 1
        if problemas:
            malos.append(e["nombre"])
            detalles.append(f"{e['nombre']}: {'; '.join(problemas)}")
    if not revisados:
        return None
    evidencia = {"equipos": revisados, "con_problemas": len(malos)}
    if not malos:
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(revisados, 'equipo revisado', 'equipos revisados'))} "
                         f"{'registra' if revisados == 1 else 'registran'} inicios de sesión, procesos y cambios de cuentas "
                         f"y {'guarda' if revisados == 1 else 'guardan'} los registros.", detalles, evidencia)
    estado = Estado.NO_CUMPLE if len(malos) * 2 > revisados else Estado.PARCIAL
    return Resultado(estado, f"{len(malos)} de {revisados} equipos sin los registros necesarios para investigar un incidente.",
                     detalles[:20], evidencia)


def registros_centralizados(eqs, _inst):
    """INC-06: los registros salen de los equipos hacia un SIEM o servicio de vigilancia."""
    con = [e for e in eqs if e.get("registros")]
    if not con:
        return None
    def enviados(e):
        return bool(((e["registros"].get("vigilancia")) or {}).get("agentes_registros"))
    servidores = [e for e in con if e["tipo"] == "servidor"]
    base = servidores or con
    ok = [e for e in base if enviados(e)]
    agentes = sorted({a for e in con for a in ((e["registros"].get("vigilancia") or {}).get("agentes_registros") or [])})
    que = "servidores" if servidores else "equipos"
    detalles = [f"Envío de registros: {', '.join(agentes)}"] if agentes else []
    sin = [e["nombre"] for e in base if not enviados(e)]
    if sin:
        detalles.append(f"{_mayuscula(que)} sin enviar sus registros: {', '.join(sin[:20])}")
    evidencia = {que: len(base), "envian": len(ok), "agentes": agentes}
    if len(ok) == len(base):
        return Resultado(Estado.CUMPLE, f"Todos los {que} revisados envían sus registros a un sistema central ({', '.join(agentes)}).",
                         detalles, evidencia)
    if ok:
        return Resultado(Estado.PARCIAL, f"{len(ok)} de {len(base)} {que} envían sus registros a un sistema central.",
                         detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"Ningún {'servidor' if servidores else 'equipo'} envía sus registros a un sistema "
                     "central: nadie los vigila y un atacante puede borrarlos.", detalles, evidencia)


def snmp_publico(_eqs, inst):
    """RED-15: aparatos que responden a SNMP con la comunidad de fábrica «public»."""
    probado = any(ev.datos.get("snmp_publico_probado") for ev in inst.buscar(tipo="descubrimiento_red"))
    disp = _dispositivos(inst)
    con_snmp = [d for d in disp if (d.get("servicios") or {}).get("snmp")]
    publicos = [d for d in con_snmp if d["servicios"]["snmp"].get("comunidad") == "public"]
    if not probado and not publicos:
        return None
    evidencia = {"dispositivos": len(disp), "con_snmp": len(con_snmp), "con_public": len(publicos)}
    if publicos:
        detalles = [f"Responden a «public»: {', '.join(_nombre_disp(d) for d in publicos)}"]
        modelos = [str(d["servicios"]["snmp"].get("banner") or "")[:80] for d in publicos if d["servicios"]["snmp"].get("banner")]
        if modelos:
            detalles.append(f"Modelos que dan sin contraseña: {'; '.join(modelos)}")
        return Resultado(Estado.NO_CUMPLE,
                         f"{_cuantos(len(publicos), 'aparato responde', 'aparatos responden')} a SNMP con la comunidad de "
                         "fábrica «public»: cualquiera en la red puede leer su modelo, versión y configuración.",
                         detalles, evidencia)
    if con_snmp:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(con_snmp), 'aparato usa', 'aparatos usan')} SNMP v2c con una comunidad "
                         "propia: no es «public», pero viaja sin cifrar por la red.",
                         [f"Con SNMP v2c: {', '.join(_nombre_disp(d) for d in con_snmp)}"], evidencia)
    return Resultado(Estado.CUMPLE, "Ningún aparato de la red responde a SNMP con la comunidad de fábrica «public».",
                     [], evidencia)


def vulnerabilidades_programas(_eqs, inst):
    """PAR-02: programas instalados con vulnerabilidades conocidas (NVD) o explotadas (KEV de CISA)."""
    ev = next(iter(inst.buscar(tipo="vulnerabilidades_software")), None)
    if ev is None or not ev.datos.get("reconocidos"):
        return None
    programas = ev.datos.get("programas") or []

    def peor(p):
        return max([v.get("cvss") or 0 for v in p.get("cves") or []] or [0])

    explotadas = [p for p in programas if any(v.get("kev") for v in p.get("cves") or [])]
    criticas = [p for p in programas if peor(p) >= 9 and p not in explotadas]
    altas = [p for p in programas if 7 <= peor(p) < 9 and p not in explotadas]

    def linea(p):
        ids = ", ".join(v["id"] + (" (explotada)" if v.get("kev") else "") for v in (p.get("cves") or [])[:3])
        return f"{p['producto']} {p['version']} en {', '.join(p.get('equipos') or [])}: {ids}"

    detalles = [linea(p) for p in explotadas + criticas + altas][:15]
    evidencia = {"programas_reconocidos": ev.datos.get("reconocidos"), "con_explotadas": len(explotadas),
                 "con_criticas": len(criticas), "con_altas": len(altas)}
    if explotadas or criticas:
        que = "que se están explotando ya (CISA KEV)" if explotadas else "críticas"
        n = len(explotadas) or len(criticas)
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(n, 'programa', 'programas')} con vulnerabilidades {que}: "
                         "hay que actualizarlos ya.", detalles, evidencia)
    if altas:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(altas), 'programa', 'programas')} con vulnerabilidades "
                         "graves conocidas.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Ninguno de los {ev.datos.get('reconocidos')} programas reconocidos tiene "
                     "vulnerabilidades graves conocidas.", detalles, evidencia)


# --- Directorio Activo a fondo (ACC-08 a ACC-15), solo lectura de LDAP y SYSVOL ------------------------

DIAS_CLAVE_SERVICIO = 365
DIAS_KRBTGT = 180
NIVEL_FUNCIONAL_MODERNO = 7  # Windows Server 2016
DC_SIN_SOPORTE = re.compile(r"200[038]|2012", re.IGNORECASE)
DC_SOPORTE_ACABA = re.compile(r"2016", re.IGNORECASE)
DC_FIN_SOPORTE = date(2027, 1, 12)  # Windows Server 2016 (Microsoft Lifecycle); después solo con ESU, de pago


def _sin_dominio(inst) -> bool:
    """Se revisaron equipos Windows y ninguno está en un dominio (no hay Directorio Activo que revisar)."""
    if _directorio(inst) is not None:
        return False
    windows = [ev.datos.get("equipo") or {} for ev in inst.buscar(tipo="equipo_sistema")
               if (ev.datos.get("equipo") or {}).get("unido_a_dominio") is not None]
    return bool(windows) and not any(e.get("unido_a_dominio") for e in windows)


def _solo_con_dominio(fn):
    def envoltura(eqs, inst):
        r = fn(eqs, inst)
        if r is None and _sin_dominio(inst):
            return Resultado(Estado.NO_APLICA, "No hay Directorio Activo: los equipos revisados no están en un "
                             "dominio.", [], {})
        return r
    envoltura.__name__ = fn.__name__
    return envoltura


def _fondo(inst, parte: str):
    ev = _directorio(inst)
    fondo = (ev.datos.get("a_fondo") or {}) if ev else {}
    return fondo.get(parte), ev


def _dias_desde(fecha: str | None, ev) -> int | None:
    if not fecha:
        return None
    ahora = ev.recogida if ev.recogida.tzinfo else ev.recogida.replace(tzinfo=timezone.utc)
    return (ahora - datetime.fromisoformat(fecha.replace("Z", "+00:00"))).days


def cuentas_servicio(_eqs, inst):
    cuentas, ev = _fondo(inst, "cuentas_riesgo")
    if cuentas is None:
        return None
    activas = [c for c in _lista_ps(cuentas) if isinstance(c, dict) and c.get("activa")]
    viejas = [c for c in activas if c.get("con_spn") and (_dias_desde(c.get("clave_cambiada"), ev) or 99999) > DIAS_CLAVE_SERVICIO]
    graves = [c for c in viejas if c.get("privilegiada")]
    sin_preaut = [c for c in activas if c.get("sin_preautenticacion")]
    reversibles = [c for c in activas if c.get("clave_reversible") or c.get("solo_des")]
    detalles = []
    if viejas:
        detalles.append(f"Cuentas de servicio con la clave sin cambiar en más de un año: "
                        f"{', '.join(c['cuenta'] + (' (privilegiada)' if c.get('privilegiada') else '') for c in viejas[:20])}")
    if sin_preaut:
        detalles.append(f"Sin preautenticación Kerberos: {', '.join(c['cuenta'] for c in sin_preaut[:20])}")
    if reversibles:
        detalles.append(f"Con clave reversible o solo DES: {', '.join(c['cuenta'] for c in reversibles[:20])}")
    evidencia = {"cuentas_servicio": sum(1 for c in activas if c.get("con_spn")), "clave_antigua": len(viejas),
                 "privilegiadas_clave_antigua": len(graves), "sin_preautenticacion": len(sin_preaut),
                 "clave_reversible_o_des": len(reversibles)}
    if graves or sin_preaut or reversibles:
        return Resultado(Estado.NO_CUMPLE, "Hay cuentas cuyas credenciales cualquier usuario del dominio puede "
                         "intentar descifrar sin hacer ruido (Kerberoasting o AS-REP roasting) o que guardan la "
                         "clave de forma débil.", detalles, evidencia)
    if viejas:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(viejas), 'cuenta de servicio', 'cuentas de servicio')} "
                         "con la clave sin cambiar en más de un año.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Ninguna cuenta expuesta a Kerberoasting o AS-REP roasting ni con clave débil.",
                     detalles, evidencia)


def delegacion_total(_eqs, inst):
    equipos, _ = _fondo(inst, "equipos_delegacion")
    cuentas, _ = _fondo(inst, "cuentas_riesgo")
    if equipos is None and cuentas is None:
        return None
    usuarios = [c["cuenta"] for c in _lista_ps(cuentas) if isinstance(c, dict) and c.get("activa") and c.get("delegacion_total")]
    malos = list(_lista_ps(equipos)) + usuarios
    if not malos:
        return Resultado(Estado.CUMPLE, "Solo los controladores de dominio tienen delegación sin restricciones.",
                         [], {"con_delegacion": 0})
    return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(malos), 'equipo o cuenta', 'equipos o cuentas')} con "
                     "delegación sin restricciones: quien lo controle puede quedarse con las credenciales de los "
                     "administradores que se conecten.", [f"Delegación sin restricciones: {', '.join(malos[:20])}"],
                     {"con_delegacion": len(malos)})


def _lista_ps(v) -> list:
    if v is None or v == {}:
        return []
    return v if isinstance(v, list) else [v]


def clave_krbtgt(_eqs, inst):
    k, ev = _fondo(inst, "krbtgt")
    dias = _dias_desde((k or {}).get("clave_cambiada"), ev) if k else None
    if dias is None:
        return None
    evidencia = {"dias_desde_cambio": dias}
    texto = f"La clave de krbtgt se cambió hace {dias} días."
    if dias <= DIAS_KRBTGT:
        return Resultado(Estado.CUMPLE, texto, [], evidencia)
    return Resultado(Estado.PARCIAL if dias <= 730 else Estado.NO_CUMPLE,
                     texto + (" Si alguien la robó, aún puede fabricarse acceso de administrador." if dias > 730 else ""),
                     [], evidencia)


def grupos_ocultos(_eqs, inst):
    datos, _ = _fondo(inst, "grupos_privilegiados")
    if datos is None:
        return None
    con_miembros = {g: _lista_ps(m) for g, m in (datos.get("grupos") or {}).items() if _lista_ps(m)}
    detalles = [f"{g}: {', '.join(m[:10])}" for g, m in con_miembros.items()]
    evidencia = {"grupos_con_miembros": len(con_miembros)}
    if not con_miembros:
        return Resultado(Estado.CUMPLE, "Los grupos con privilegios ocultos están vacíos.", detalles, evidencia)
    if len(con_miembros) == 1 and "Administradores de esquema" not in con_miembros:
        return Resultado(Estado.PARCIAL, f"Hay miembros en «{next(iter(con_miembros))}», que da poder sobre el "
                         "dominio sin llamarse administradores.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"Hay miembros en {len(con_miembros)} grupos que dan poder sobre el dominio "
                     "sin llamarse administradores.", detalles, evidencia)


def plantillas_certificado(_eqs, inst):
    datos, _ = _fondo(inst, "plantillas_certificado")
    if datos is None:
        return None
    vulnerables = _lista_ps(datos.get("vulnerables"))
    if not datos.get("hay_entidad_certificadora"):
        return Resultado(Estado.CUMPLE, "No hay entidad de certificación de Windows (AD CS) en el dominio.", [],
                         {"plantillas_vulnerables": 0})
    abiertas = [v["plantilla"] for v in vulnerables if v.get("cualquiera_puede_pedirla")]
    otras = [v["plantilla"] for v in vulnerables if not v.get("cualquiera_puede_pedirla")]
    detalles = ([f"Cualquier usuario puede pedir un certificado a nombre de otro: {', '.join(abiertas)}"] if abiertas else []) + \
               ([f"El solicitante elige el nombre (revisar quién puede pedirla): {', '.join(otras)}"] if otras else [])
    evidencia = {"plantillas_vulnerables": len(vulnerables), "abiertas_a_todos": len(abiertas)}
    if abiertas:
        return Resultado(Estado.NO_CUMPLE, "Cualquier usuario del dominio puede pedir un certificado a nombre del "
                         "administrador y entrar como él (ESC1).", detalles, evidencia)
    if otras:
        return Resultado(Estado.PARCIAL, "Hay plantillas de certificado en las que el solicitante elige a nombre de "
                         "quién se emiten.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Ninguna plantilla de certificado publicada permite suplantar a otro usuario.",
                     detalles, evidencia)


def contrasenas_gpo(_eqs, inst):
    datos, _ = _fondo(inst, "contrasenas_gpo")
    if not datos or not datos.get("revisado"):
        return None
    ficheros = _lista_ps(datos.get("ficheros"))
    if not ficheros:
        return Resultado(Estado.CUMPLE, "Ninguna directiva de grupo guarda contraseñas.", [], {"ficheros": 0})
    return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(ficheros), 'fichero', 'ficheros')} de directivas de grupo "
                     "con una contraseña que cualquier usuario del dominio puede leer y descifrar.",
                     [f"En SYSVOL\\Policies: {', '.join(ficheros[:10])}"], {"ficheros": len(ficheros)})


def controladores(_eqs, inst):
    dcs, ev = _fondo(inst, "controladores")
    niveles, _ = _fondo(inst, "niveles")
    dcs = _lista_ps(dcs)
    if not dcs and not niveles:
        return None
    sin_soporte = [f"{d.get('nombre')} ({d.get('sistema')})" for d in dcs if DC_SIN_SOPORTE.search(str(d.get("sistema") or ""))]
    acaba = [f"{d.get('nombre')} ({d.get('sistema')})" for d in dcs if DC_SOPORTE_ACABA.search(str(d.get("sistema") or ""))]
    if acaba and ev.recogida.date() > DC_FIN_SOPORTE:
        sin_soporte, acaba = sin_soporte + acaba, []
    nivel = (niveles or {}).get("dominio")
    detalles = ([f"Sin soporte: {', '.join(sin_soporte)}"] if sin_soporte else []) + \
               ([f"Soporte hasta el 12-ene-2027: {', '.join(acaba)}"] if acaba else [])
    if nivel is not None and nivel < NIVEL_FUNCIONAL_MODERNO:
        detalles.append(f"Nivel funcional del dominio antiguo ({nivel}; 2016 es el 7).")
    evidencia = {"controladores": len(dcs), "sin_soporte": len(sin_soporte), "nivel_funcional": nivel}
    if sin_soporte:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(sin_soporte), 'controlador de dominio', 'controladores de dominio')} "
                         "sin soporte del fabricante.", detalles, evidencia)
    if acaba or (nivel is not None and nivel < NIVEL_FUNCIONAL_MODERNO):
        return Resultado(Estado.PARCIAL, "Controladores con soporte, pero el soporte acaba pronto o el nivel "
                         "funcional es antiguo.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Controladores de dominio con soporte y nivel funcional moderno.", detalles,
                     evidencia)


def unir_y_anonimo(_eqs, inst):
    niveles, _ = _fondo(inst, "niveles")
    grupos, _ = _fondo(inst, "grupos_privilegiados")
    cuota = (niveles or {}).get("cuota_unir_equipos")
    anonimo = (grupos or {}).get("pre2000_anonimo")
    if cuota is None and anonimo is None:
        return None
    malos = []
    if cuota:
        malos.append(f"Cualquier usuario puede dar de alta hasta {cuota} equipos en el dominio.")
    if anonimo:
        malos.append("El grupo de compatibilidad con Windows anterior a 2000 incluye a anónimos.")
    evidencia = {"cuota_unir_equipos": cuota, "pre2000_anonimo": anonimo}
    if not malos:
        return Resultado(Estado.CUMPLE, "Solo el personal técnico puede unir equipos y no hay acceso anónimo.", [],
                         evidencia)
    return Resultado(Estado.PARCIAL if len(malos) == 1 else Estado.NO_CUMPLE, " ".join(malos), malos, evidencia)


# --- Hojas de identificación del consultor (fichas) ---------------------------------------------------

def _fichas(inst) -> dict:
    from auditoria.fichas import de_instantanea

    return (de_instantanea(inst) or {}) if inst is not None else {}


def _sensibles(inst, hoja: str) -> set[str]:
    return {k.lower() for k, v in (_fichas(inst).get(hoja) or {}).items() if v == "sensible"}


def bajas_identificadas(_eqs, inst):
    """ACC-01: cuentas activas de personas que el cliente identifica como que ya no trabajan aquí."""
    from auditoria.fichas import candidatos

    marcados = _fichas(inst).get("usuarios") or {}
    if not marcados:
        return None
    usuarios = [(u, marcados.get(inst.seudonimo(u["clave"]))) for u in candidatos(inst)["usuarios"]]
    antiguos = [u for u, t in usuarios if t == "antiguo"]
    activos = [u for u in antiguos if u["activa"]]
    sin_marcar = [u for u, t in usuarios if t is None]
    proveedores = [u for u, t in usuarios if t == "proveedor" and u["activa"]]

    def nombres(lista):
        return ", ".join(f"{inst.seudonimo(u['clave'])} ({', '.join(u['origenes'])})" for u in lista[:20])

    detalles = [f"Ya no trabajan aquí y su cuenta sigue activa: {nombres(activos)}"] if activos else []
    if proveedores:
        detalles.append(f"Cuentas activas de proveedores o externos (confirmar que siguen haciendo falta): "
                        f"{nombres(proveedores)}")
    if sin_marcar:
        detalles.append(f"{len(sin_marcar)} cuentas sin identificar en las hojas del consultor.")
    evidencia = {"identificadas": len(usuarios) - len(sin_marcar), "sin_identificar": len(sin_marcar),
                 "antiguos": len(antiguos), "antiguos_activos": len(activos)}
    if activos:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(activos), 'cuenta activa', 'cuentas activas')} de "
                         f"{'alguien que ya no trabaja' if len(activos) == 1 else 'personas que ya no trabajan'} "
                         "en la empresa.", detalles, evidencia)
    if sin_marcar:
        return Resultado(Estado.PARCIAL, "Las cuentas identificadas con el cliente no son de antiguos empleados, "
                         f"pero quedan {len(sin_marcar)} sin identificar.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Identificadas con el cliente todas las cuentas: ninguna activa es de alguien "
                     "que ya no trabaja en la empresa.", detalles, evidencia)


def _con_sensibles(res, eqs, inst, sin_proteger) -> object:
    """Si algún equipo marcado con datos sensibles está mal, lo dice y el control no cumple."""
    if res is None:
        return res
    sensibles = _sensibles(inst, "equipos")
    malos = [e["nombre"] for e in eqs if e["nombre"].lower() in sensibles and sin_proteger(e)]
    if malos:
        res.estado = Estado.NO_CUMPLE
        res.detalles.insert(0, f"Con datos sensibles y sin cifrar: {', '.join(malos)}")
        res.evidencia["sensibles_sin_proteger"] = len(malos)
    return res


def _equipos_retirados(inst) -> list[str]:
    """Equipos que el cliente dice que ya no se usan y siguen activos en el dominio."""
    retirados = {k.upper() for k, v in (_fichas(inst).get("equipos") or {}).items() if v == "retirado"}
    ev = _directorio(inst)
    return [e["nombre"] for e in ((ev.datos.get("equipos") or []) if ev else [])
            if str(e.get("nombre", "")).upper() in retirados and e.get("activo")]


ESTADOS_SONDA = {"sin_respuesta": "no responde", "sin_credencial": "sin cuenta de administrador",
                 "sin_permiso": "la cuenta no es administradora", "wmi_bloqueado": "WMI bloqueado",
                 "sin_admin_share": "Admin$ no accesible", "error": "error"}


def equipos_sin_revisar(eqs, inst):
    revisados = {e["nombre"].split(".")[0].upper() for e in eqs}
    cobertura = inst.buscar(tipo="cobertura_sonda")
    if cobertura:
        objetivos = [o for ev in cobertura for o in ev.datos.get("objetivos") or []]
        faltan = [f"{o['equipo']} ({ESTADOS_SONDA.get(o.get('estado'), o.get('estado'))})" for o in objetivos
                  if o.get("estado") != "leido" and str(o.get("equipo") or "").split(".")[0].upper() not in revisados]
        total = len(objetivos) + 1  # más el equipo donde corrió la sonda
        evidencia = {"ordenadores_conocidos": total, "revisados": len(eqs), "sin_revisar": len(faltan),
                     "leidos_por_sonda": sum(1 for o in objetivos if o.get("estado") == "leido")}
        detalles = [f"Ordenadores sin revisar: {', '.join(faltan)}"] if faltan else []
        if not faltan:
            return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(total, 'ordenador conocido', 'ordenadores conocidos'))} (directorio y red) "
                             f"{'está revisado' if total == 1 else 'están revisados'}.",
                             detalles, evidencia)
        return Resultado(Estado.PARCIAL if len(faltan) <= 2 else Estado.NO_CUMPLE,
                         f"{len(faltan)} de {total} ordenadores sin revisar.", detalles, evidencia)
    disp = _dispositivos(inst)
    if not disp:
        return None
    ordenadores = [d for d in disp if _es_ordenador(d)]
    faltan = [_nombre_disp(d) for d in ordenadores if not d.get("es_este_equipo")
              and (not d.get("nombre") or d["nombre"].split(".")[0].upper() not in revisados)]
    evidencia = {"ordenadores_en_red": len(ordenadores), "revisados": len(eqs), "sin_revisar": len(faltan)}
    detalles = [f"Ordenadores en la red sin revisar: {', '.join(faltan)}"] if faltan else []
    # Aparatos sin ningún puerto abierto: no se sabe qué son. Un portátil con el cortafuegos cerrado también
    # se ve así, por eso se listan para que el consultor lo confirme con el cliente.
    sin_identificar = [d for d in disp if d not in ordenadores and not d.get("es_puerta_enlace")
                       and not _lista_ps(d.get("puertos"))]
    if sin_identificar:
        privadas = [d for d in sin_identificar if _mac_privada(d.get("fabricante_mac"))]
        detalles.append(
            f"{len(sin_identificar)} {'aparato' if len(sin_identificar) == 1 else 'aparatos'} sin identificar "
            f"({', '.join(_nombre_disp(d) for d in sin_identificar[:10])})"
            + (f"; {len(privadas)} con dirección MAC privada, lo habitual en móviles, tablets y portátiles por wifi"
               if privadas else "")
            + ". Confirmar con el cliente que no hay ordenadores de trabajo entre ellos.")
        evidencia["sin_identificar"] = len(sin_identificar)
    if not faltan:
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(ordenadores), 'ordenador Windows visto', 'ordenadores Windows vistos'))} "
                         f"en la red {'está revisado' if len(ordenadores) == 1 else 'están revisados'}.", detalles, evidencia)
    return Resultado(Estado.PARCIAL if len(faltan) <= 2 else Estado.NO_CUMPLE,
                     f"{_cuantos(len(faltan), 'ordenador', 'ordenadores')} de la red sin revisar con el recolector.", detalles, evidencia)


def escritorio_remoto(eqs, _inst):
    windows = [e for e in eqs if e["so"] == "windows" and e["servicios"]]
    if not windows:
        return None
    activos = [e for e in windows if e["servicios"].get("escritorio_remoto")]
    sin_nla = [e["nombre"] for e in activos if not e["servicios"].get("rdp_nla")]
    puestos = [e["nombre"] for e in activos if e["tipo"] != "servidor"]
    evidencia = {"equipos_windows": len(windows), "con_escritorio_remoto": len(activos), "sin_nla": len(sin_nla)}
    detalles = []
    if sin_nla:
        detalles.append(f"Escritorio remoto sin NLA: {', '.join(sin_nla)}")
    if puestos:
        detalles.append(f"Puestos con escritorio remoto activo: {', '.join(puestos)}")
    if sin_nla:
        return Resultado(Estado.NO_CUMPLE, f"{len(sin_nla)} {'equipo' if len(sin_nla) == 1 else 'equipos'} con "
                         "escritorio remoto sin autenticación previa (NLA).", detalles, evidencia)
    if puestos:
        return Resultado(Estado.PARCIAL, f"Escritorio remoto activo (con NLA) en {len(puestos)} de los puestos.",
                         detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Escritorio remoto desactivado en los puestos y con NLA donde se usa.", detalles,
                     evidencia)


def smb1(eqs, _inst):
    windows = [e for e in eqs if e["so"] == "windows" and e["servicios"]]
    if not windows:
        return None
    activos = [e for e in windows if e["servicios"].get("smb1_servidor")]
    r = _por_numero([e["nombre"] for e in activos], len(windows), "Equipos con SMBv1 activo",
                    f"SMBv1 desactivado en {_los(len(windows), 'equipo Windows revisado', 'equipos Windows revisados')}.")
    if any(e["tipo"] == "servidor" for e in activos):
        r.estado = Estado.NO_CUMPLE
    return r


def compartir_en_puestos(eqs, _inst):
    puestos = _puestos(eqs)
    if not puestos:
        return None
    textos = ("pantalla", "archivos", "SSH")
    malos = [f"{e['nombre']} ({'; '.join(x for x in e['servicios_riesgo'] if any(t in x for t in textos))})"
             for e in puestos if any(any(t in x for t in textos) for x in e["servicios_riesgo"])]
    return _por_numero(malos, len(puestos), "Puestos con servicios para entrar en ellos",
                       f"{_ninguno(len(puestos), 'puesto', 'puestos')} tiene activado compartir pantalla, archivos ni SSH.")


# --- Equipos ----------------------------------------------------------------------------------------------

def uac(eqs, _inst):
    windows = [e for e in eqs if e["so"] == "windows"]
    if not windows:
        return None
    # Sin valor en el registro, Windows lo deja activado.
    malos = [e["nombre"] for e in windows if str(e["original"].get("uac")) == "0"]
    return _por_numero(malos, len(windows), "Control de cuentas de usuario desactivado",
                       f"El control de cuentas de usuario está activado en "
                    f"{_los(len(windows), 'equipo Windows', 'equipos Windows')}.")


def protecciones_mac(eqs, _inst):
    macs = [e for e in eqs if e["so"] == "macos" and e["original"].get("protecciones")]
    if not macs:
        return None
    malos, sip_off = [], False
    for e in macs:
        pr = e["original"]["protecciones"]
        fallos = [n for n, k in (("Gatekeeper", "gatekeeper"), ("SIP", "sip")) if pr.get(k) is False]
        if fallos:
            malos.append(f"{e['nombre']} ({', '.join(fallos)} desactivado)")
            sip_off = sip_off or "SIP" in fallos
    r = _por_numero(malos, len(macs), "Mac con protecciones desactivadas",
                    "Gatekeeper y SIP activados " + ("en el Mac." if len(macs) == 1 else f"en los {len(macs)} Mac."))
    if sip_off:
        r.estado = Estado.NO_CUMPLE
    return r


def cifrado_fijos(eqs, inst):
    fijos = [e for e in eqs if e["tipo"] != "portatil"]
    if not fijos:
        return None
    return _con_sensibles(_agregado([(e["nombre"], e["cifrado_ok"]) for e in fijos], "cifrado",
                                    "(sobremesas y servidores) tienen el disco cifrado", "Sobremesa o servidor sin cifrar"),
                          fijos, inst, lambda e: e["cifrado_ok"] is False)


# --- Copias -------------------------------------------------------------------------------------------

def copia_puestos(eqs, _inst):
    puestos = _puestos(eqs)
    if not puestos:
        return None
    bien, sin_comprobar, solo_onedrive, sin_copia = [], [], [], []
    for e in puestos:
        copias = e.get("copias") or []
        reales = [c for c in copias if not c.startswith("Carpetas sincronizadas") and "(desactivada)" not in c]
        if e.get("copia_reciente"):
            bien.append(e["nombre"])
        elif reales:
            sin_comprobar.append(f"{e['nombre']} ({'; '.join(reales[:3])})")
        elif copias and any(c.startswith("Carpetas sincronizadas") for c in copias):
            solo_onedrive.append(e["nombre"])
        else:
            sin_copia.append(e["nombre"])
    detalles = []
    if sin_copia:
        detalles.append(f"Sin copia de lo guardado en el equipo: {', '.join(sin_copia[:20])}")
    if solo_onedrive:
        detalles.append(f"Solo Documentos y Escritorio en OneDrive: {', '.join(solo_onedrive[:20])}. OneDrive guarda "
                        "versiones y una papelera durante un tiempo, pero replica los borrados y no es una copia "
                        "independiente.")
    if sin_comprobar:
        detalles.append("Hay programa o tarea de copia, pero no se ha visto una copia correcta en los últimos "
                        f"{DIAS_COPIA_RECIENTE} días (comprobarlo en su consola): {'; '.join(sin_comprobar[:10])}")
    if not any(e.get("copias") for e in puestos) and not sin_comprobar:
        detalles.append("Sincronizar con OneDrive no cuenta como copia.")
    evidencia = {"equipos": len(puestos), "copia_reciente": len(bien), "sin_comprobar": len(sin_comprobar),
                 "solo_onedrive": len(solo_onedrive), "sin_copia": len(sin_copia)}
    if len(bien) == len(puestos):
        return Resultado(Estado.CUMPLE, (f"El único equipo revisado tiene" if len(puestos) == 1 else
                                         f"Los {len(puestos)} equipos revisados tienen")
                         + f" una copia correcta de los últimos {DIAS_COPIA_RECIENTE} días.", detalles, evidencia)
    if len(sin_copia) == len(puestos):
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(puestos), 'equipo revisado', 'equipos revisados', todos=True)}"
                         ": sin copia de lo guardado en el equipo.", detalles, evidencia)
    mal = len(puestos) - len(bien)
    return Resultado(Estado.PARCIAL, f"{mal} de {len(puestos)} equipos sin una copia comprobada de lo que guardan "
                     "en local.", detalles, evidencia)


# --- Software -----------------------------------------------------------------------------------------

def _version(texto: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", texto or "")[:3])


FUERA_DE_SOPORTE: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\bOffice\b.*\b(2007|2010|2013|2016|2019|2021)\b", re.I),
     "sin soporte de Microsoft (2016 y 2019 desde el 14-10-2025; 2021 desde el 13-10-2026)"),
    (re.compile(r"Flash Player", re.I), "sin soporte desde el 31-12-2020"),
    (re.compile(r"Silverlight", re.I), "sin soporte desde el 12-10-2021"),
    (re.compile(r"QuickTime", re.I), "sin soporte en Windows desde 2016"),
    (re.compile(r"(Reader|Acrobat)\s+(XI|X|2015|2017)\b", re.I), "versión clásica de Adobe sin soporte"),
    (re.compile(r"\bJava\s*(\(TM\)\s*)?[67]\b", re.I), "Java 6 o 7 sin soporte"),
]


def _problema_software(s: dict) -> str | None:
    nombre, version = str(s.get("nombre") or ""), str(s.get("version") or "")
    for patron, motivo in FUERA_DE_SOPORTE:
        if patron.search(nombre):
            return f"{nombre}: {motivo}"
    m = re.search(r"\bJava\s*8\s*Update\s*(\d+)", nombre, re.I)
    if m and int(m.group(1)) <= 202:
        return f"{nombre}: sin parches desde 2019 (la última versión gratuita de Java 8)"
    if re.match(r"WinRAR", nombre, re.I) and _version(version or nombre) and _version(version or nombre) < (7, 13):
        return f"{nombre}: versión con fallos explotados (CVE-2025-8088, corregido en 7.13)"
    if re.match(r"7-Zip", nombre, re.I) and _version(version or nombre) and _version(version or nombre) < (24, 9):
        return f"{nombre}: versión con fallos explotados (CVE-2025-0411, corregido en 24.09)"
    return None


def software_sin_soporte(eqs, _inst):
    con_lista = [e for e in eqs if e["software"]]
    if not con_lista:
        return None
    malos = []
    for e in con_lista:
        problemas = [p for p in (_problema_software(s) for s in e["software"]) if p]
        if problemas:
            malos.append(f"{e['nombre']}: {'; '.join(problemas)}")
    r = _por_numero(malos, len(con_lista), "Equipos con programas sin soporte o con fallos graves conocidos",
                    f"{_ninguno(len(con_lista), 'equipo', 'equipos')} tiene programas sin soporte conocidos.")
    r.detalles = [f"Sin soporte o vulnerable: {m}" for m in malos]
    return r


ACCESO_REMOTO = {
    "AnyDesk": r"AnyDesk", "TeamViewer": r"TeamViewer", "RustDesk": r"RustDesk", "Supremo": r"Supremo",
    "Splashtop": r"Splashtop", "ScreenConnect": r"ScreenConnect|ConnectWise Control", "LogMeIn": r"LogMeIn",
    "VNC": r"UltraVNC|TightVNC|RealVNC|VNC Server|TigerVNC", "Escritorio remoto de Chrome": r"Chrome Remote Desktop",
    "GoTo Resolve": r"GoTo Resolve", "Zoho Assist": r"Zoho Assist", "DWService": r"DWAgent",
}


def acceso_remoto(eqs, _inst):
    con_lista = [e for e in eqs if e["software"]]
    if not con_lista:
        return None
    marcas: dict[str, list[str]] = {}
    for e in con_lista:
        for s in e["software"]:
            for marca, patron in ACCESO_REMOTO.items():
                if re.search(patron, str(s.get("nombre") or ""), re.I):
                    marcas.setdefault(marca, [])
                    if e["nombre"] not in marcas[marca]:
                        marcas[marca].append(e["nombre"])
    detalles = [f"{m}: {', '.join(n)}" for m, n in sorted(marcas.items())]
    evidencia = {"equipos": len(con_lista), "marcas": sorted(marcas)}
    if not marcas:
        return Resultado(Estado.CUMPLE, "No hay herramientas de acceso remoto instaladas.", detalles, evidencia)
    if len(marcas) == 1:
        return Resultado(Estado.PARCIAL, f"Hay {next(iter(marcas))} instalado: confirmar que es la herramienta "
                         "acordada con el proveedor y que está protegida.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"{len(marcas)} herramientas distintas de acceso remoto instaladas.",
                     detalles, evidencia)


# --- Directorio activo (cuentas) ------------------------------------------------------------------------

def _fecha_iso(texto):
    return datetime.fromisoformat(texto.replace("Z", "+00:00")) if texto else None


def _ahora(ev):
    return ev.recogida if ev.recogida.tzinfo else ev.recogida.replace(tzinfo=timezone.utc)


def bloqueo_cuentas(_eqs, inst):
    ev = _directorio(inst)
    pol = (ev.datos.get("politica") or {}) if ev else {}
    if "bloqueo_intentos" not in pol:
        return None
    n = pol["bloqueo_intentos"] or 0
    evidencia = {"bloqueo_intentos": n}
    if n == 0:
        return Resultado(Estado.NO_CUMPLE, "Las cuentas del dominio no se bloquean por intentos fallidos.", [],
                         evidencia)
    if n <= 10:
        return Resultado(Estado.CUMPLE, f"Las cuentas se bloquean tras {n} intentos fallidos.", [], evidencia)
    return Resultado(Estado.PARCIAL, f"Las cuentas se bloquean tras {n} intentos: demasiados.", [], evidencia)


def cuentas_sin_clave(_eqs, inst):
    ev = _directorio(inst)
    usuarios = (ev.datos.get("usuarios") or []) if ev else []
    if not usuarios:
        return None
    activas = [u.get("cuenta") for u in usuarios if u.get("sin_clave") and u.get("activa")]
    inactivas = [u.get("cuenta") for u in usuarios if u.get("sin_clave") and not u.get("activa")]
    evidencia = {"cuentas": len(usuarios), "activas_sin_clave": len(activas), "desactivadas_sin_clave": len(inactivas)}
    if activas:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(activas), 'cuenta activa no necesita', 'cuentas activas no necesitan')} contraseña.",
                         [f"Cuentas activas sin contraseña exigida: {', '.join(map(str, activas))}"], evidencia)
    if inactivas:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(inactivas), 'cuenta desactivada no necesita', 'cuentas desactivadas no necesitan')} contraseña.",
                         [f"Cuentas desactivadas sin contraseña exigida: {', '.join(map(str, inactivas))}"], evidencia)
    return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(usuarios), 'cuenta', 'cuentas'))} del dominio "
                     f"{'exige' if len(usuarios) == 1 else 'exigen'} contraseña.", [], evidencia)


def _privilegiadas(ev):
    return [u for u in ev.datos.get("usuarios") or [] if u.get("privilegiada") and u.get("activa")]


def clave_admins(_eqs, inst):
    ev = _directorio(inst)
    if ev is None:
        return None
    privs = [u for u in _privilegiadas(ev) if u.get("clave_cambiada")]
    if not privs:
        return None
    ahora = _ahora(ev)
    edades = {u.get("cuenta"): (ahora - _fecha_iso(u["clave_cambiada"])).days for u in privs}
    viejas = {c: d for c, d in edades.items() if d > DIAS_CLAVE_ADMIN}
    evidencia = {"privilegiadas": len(privs), "dias_por_cuenta": edades}
    detalles = [f"{c}: contraseña cambiada {_hace(d)}" for c, d in viejas.items()]
    if not viejas:
        return Resultado(Estado.CUMPLE, f"{_mayuscula(_los(len(privs), 'cuenta privilegiada', 'cuentas privilegiadas'))} "
                         f"{'ha' if len(privs) == 1 else 'han'} cambiado la contraseña en el último año.", detalles, evidencia)
    estado = Estado.NO_CUMPLE if max(viejas.values()) > 3 * 365 else Estado.PARCIAL
    return Resultado(estado, f"{_cuantos(len(viejas), 'cuenta privilegiada', 'cuentas privilegiadas')} con la contraseña de hace más de un año.",
                     detalles, evidencia)


def pocos_admins_dominio(_eqs, inst):
    ev = _directorio(inst)
    if ev is None or not ev.datos.get("usuarios"):
        return None
    privs = [u.get("cuenta") for u in _privilegiadas(ev)]
    evidencia = {"privilegiadas": len(privs)}
    detalles = [f"Cuentas activas con privilegios: {', '.join(map(str, privs))}"] if privs else []
    n = len(privs)
    if n <= 3:
        return Resultado(Estado.CUMPLE, f"{_cuantos(n, 'cuenta', 'cuentas')} con privilegios de administrador del dominio.", detalles,
                         evidencia)
    return Resultado(Estado.PARCIAL if n <= 5 else Estado.NO_CUMPLE,
                     f"{n} cuentas con privilegios de administrador del dominio: demasiadas.", detalles, evidencia)


_INTEGRADO = re.compile(r"^(administrador|administrator)$", re.I)


def admin_integrado(_eqs, inst):
    ev = _directorio(inst)
    if ev is None or not ev.datos.get("usuarios"):
        return None
    usuarios = ev.datos["usuarios"]
    integrado = next((u for u in usuarios if _INTEGRADO.match(inst.revelar(str(u.get("cuenta") or "")))), None)
    if integrado is None:
        return None
    otros = [u for u in _privilegiadas(ev) if u is not integrado]
    ultimo = _fecha_iso(integrado.get("ultimo_inicio"))
    dias = (_ahora(ev) - ultimo).days if ultimo else None
    evidencia = {"activa": bool(integrado.get("activa")), "dias_desde_ultimo_uso": dias,
                 "otras_cuentas_admin": len(otros)}
    if not integrado.get("activa") or dias is None or dias > DIAS_ADMIN_INTEGRADO:
        return Resultado(Estado.CUMPLE, "La cuenta Administrador integrada no se usa en el día a día.", [], evidencia)
    detalle = [f"Último inicio de sesión de la cuenta Administrador integrada: {_hace(dias)}."]
    if otros:
        return Resultado(Estado.PARCIAL, f"La cuenta Administrador integrada se ha usado {_hace(dias)}, aunque "
                         "hay cuentas de administrador nominales.", detalle, evidencia)
    return Resultado(Estado.NO_CUMPLE, "La cuenta Administrador integrada es la única de administrador y se usa.",
                     detalle, evidencia)


# --- Wifi ---------------------------------------------------------------------------------------------

_TEXTO_WIFI = {"abierta": "abierta, sin contraseña", "wep": "WEP (se rompe en minutos)", "wpa": "WPA o TKIP (obsoleto)",
               "wpa2": "WPA2", "wpa3": "WPA3", "empresarial": "WPA2/WPA3 Empresarial", "desconocida": "desconocida"}


def wifi_protegida(eqs, _inst):
    """RED-01 con la red a la que estaban conectados los equipos al pasar el recolector."""
    redes: dict[str, tuple[str, list[str]]] = {}
    por_cable: dict[str, tuple[str, list[str]]] = {}
    invitados: set[str] = set()
    ultimas: list[str] = []
    for e in eqs:
        w = e.get("wifi") or {}
        cercanas = [c for c in _lista_ps(w.get("cercanas")) if isinstance(c, dict)]
        invitados |= {c["red"] for c in cercanas if c.get("invitados") and c.get("mismo_router")}
        if w.get("conectada"):
            seg = w.get("seguridad_conectada") or "desconocida"
            redes.setdefault(w["conectada"], (seg, []))[1].append(e["nombre"])
        else:
            # Equipo por cable: la wifi de la oficina es la que tiene guardada y está al alcance.
            vistas = [c for c in cercanas if c.get("guardada") and c.get("seguridad") != "desconocida"]
            for c in vistas:
                por_cable.setdefault(c["red"], (c["seguridad"], []))[1].append(e["nombre"])
            u = w.get("ultima") or {}
            if not vistas and u.get("red") and u.get("seguridad") not in (None, "desconocida"):
                # Sin redes al alcance (Windows 11 las oculta sin permiso de ubicación): la última wifi usada.
                ultimas.append(f"{u['red']} (última conexión {u.get('fecha') or 'sin fecha'})")
                por_cable.setdefault(u["red"], (u["seguridad"], []))[1].append(e["nombre"])
    cable = not redes
    if cable:
        redes = por_cable
    if not redes:
        return None
    detalles = [f"Red {red} ({_TEXTO_WIFI.get(seg, seg)}): {', '.join(nombres)}" for red, (seg, nombres) in redes.items()]
    if cable:
        detalles.insert(0, "Los equipos revisados van por cable: se ha mirado la wifi que tienen guardada y está al "
                           "alcance, con la seguridad que anuncia el router"
                        + (f", o la última wifi a la que se conectaron ({'; '.join(ultimas)})." if ultimas else "."))
    if invitados:
        detalles.append(f"El mismo router emite una red de invitados ({', '.join(sorted(invitados))}): confirmar que "
                        "está aislada de los equipos de trabajo (RED-02).")
    nota = ("La robustez de la clave y si se cambia cuando sale alguien no se comprueban (haría falta probarla): "
            "confírmalo con la empresa.")
    evidencia = {"redes": {red: seg for red, (seg, _) in redes.items()}}
    malas = [r for r, (seg, _) in redes.items() if seg in ("abierta", "wep")]
    debiles = [r for r, (seg, _) in redes.items() if seg == "wpa"]
    if malas:
        return Resultado(Estado.NO_CUMPLE, f"Hay equipos conectados a una wifi {_TEXTO_WIFI[redes[malas[0]][0]]}.",
                         detalles, evidencia)
    if debiles:
        return Resultado(Estado.PARCIAL, "Hay equipos conectados a una wifi con cifrado WPA o TKIP, ya obsoleto.",
                         detalles + [nota], evidencia)
    if all(seg == "desconocida" for seg, _ in redes.values()):
        return None
    return Resultado(Estado.CUMPLE, "Las redes wifi en uso tienen cifrado WPA2 o WPA3.", detalles + [nota], evidencia)


def wifi_abiertas_guardadas(eqs, _inst):
    """RED-12: redes abiertas o WEP guardadas con conexión automática (riesgo de red falsa con el mismo nombre)."""
    con_lista = [e for e in eqs if (e.get("wifi") or {}).get("perfiles") is not None]
    if not con_lista:
        return None
    malos = []
    for e in con_lista:
        redes = [p["red"] for p in e["wifi"]["perfiles"] if p.get("automatica")
                 and p.get("seguridad") in ("abierta", "wep")]
        if redes:
            malos.append(f"{e['nombre']} ({', '.join(redes[:5])})")
    return _por_numero(malos, len(con_lista), "Equipos que se conectan solos a wifis abiertas",
                       f"{_cuantos(len(con_lista), 'equipo revisado', 'equipos revisados', todos=True)} "
                       f"{'no tiene' if len(con_lista) == 1 else 'no tienen'} wifis abiertas de conexión automática.")


def restauracion_probada(_eqs, inst):
    """COP-03 con la prueba de restauración guiada (recolector/restauracion)."""
    pruebas = sorted(inst.buscar(tipo="prueba_restauracion"), key=lambda e: e.recogida)
    if not pruebas:
        return None
    ev = pruebas[-1]
    d = ev.datos
    sistema = f" ({d['sistema']})" if d.get("sistema") else ""
    detalles = [f"Copia del {d.get('fecha_copia')}{sistema}, "
                f"restaurada en {ev.sujeto}: {d['comparados']} ficheros comparados, {d['coinciden']} idénticos, "
                f"{d['distintos']} distintos, {d['faltan']} faltan."]
    if d.get("minutos") is not None:
        detalles.append(f"Tiempo de restauración: {d['minutos']} minutos.")
    detalles += [f"Ejemplo {x}" for x in (d.get("ejemplos") or [])[:5]]
    evidencia = {k: d.get(k) for k in ("fecha_copia", "comparados", "coinciden", "distintos", "faltan", "minutos")}
    if not d["comparados"]:
        return Resultado(Estado.NO_CUMPLE, "La prueba de restauración no recuperó ningún fichero comparable.",
                         detalles, evidencia)
    if d["distintos"] or d["faltan"]:
        estado = Estado.NO_CUMPLE if (d["distintos"] + d["faltan"]) > d["comparados"] * 0.1 else Estado.PARCIAL
        return Resultado(estado, f"La restauración no es completa: {d['distintos'] + d['faltan']} de "
                         f"{d['comparados']} ficheros distintos o ausentes.", detalles, evidencia)
    if d["comparados"] < 10:
        return Resultado(Estado.PARCIAL, f"Restauración correcta pero de solo {d['comparados']} ficheros: repetirla "
                         "con una carpeta de trabajo real.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Restauración probada el {ev.recogida:%d/%m/%Y}: los {d['comparados']} "
                     "ficheros comparados son idénticos al original.", detalles, evidencia)


OPERADORAS = {"Movistar", "Vodafone", "Orange / Jazztel", "Digi", "MásMóvil / Yoigo", "Operadora (O2 / Lowi / Simyo)"}


def vulnerabilidades_dispositivos(_eqs, inst):
    ev = next(iter(inst.buscar(tipo="vulnerabilidades_red")), None)
    if ev is None or not ev.datos.get("dispositivos"):
        return None
    graves, altas, sin_version, operadora, revisados = [], [], [], [], 0
    modelo_graves, modelo_altas, modelo_limpio, upnp = [], [], [], []
    for d in ev.datos["dispositivos"]:
        nombre = f"{d.get('ip')} ({' '.join(x for x in (d.get('tipo'), d.get('marca'), d.get('modelo')) if x) or 'dispositivo'})"
        if d.get("upnp_internet"):
            upnp.append(nombre)
        if not d.get("productos"):
            if d.get("tipo") in ("router", "camara", "nas"):
                firmware = f", firmware {d['firmware']}" if d.get("firmware") else ""
                del_modelo = d.get("cves_modelo")
                if isinstance(del_modelo, dict):
                    # Sin versión, pero el modelo sí se conoce: lo publicado para ese modelo en cualquier versión.
                    if del_modelo.get("graves"):
                        modelo_graves.append(f"{nombre}{firmware}: " + ", ".join(
                            f"{c['id']}{' (explotada)' if c.get('kev') else ''}" for c in del_modelo["graves"][:3]))
                    elif del_modelo.get("altas"):
                        modelo_altas.append(f"{nombre}{firmware}: " + ", ".join(c["id"] for c in del_modelo["altas"][:3]))
                    elif not del_modelo.get("total"):
                        modelo_limpio.append(nombre)
                        continue
                sin_version.append(nombre + firmware)
                if d.get("marca") in OPERADORAS:
                    operadora.append(d["marca"])
            continue
        revisados += 1
        for p in d["productos"]:
            cves = p.get("cves") or []
            criticas = [c for c in cves if c.get("kev") or c.get("cvss", 0) >= 9]
            importantes = [c for c in cves if 7 <= c.get("cvss", 0) < 9 and not c.get("kev")]
            if criticas:
                graves.append(f"{nombre}: {p['producto']} {p['version']} — "
                              + ", ".join(f"{c['id']}{' (explotada)' if c.get('kev') else ''}" for c in criticas[:3]))
            elif importantes:
                altas.append(f"{nombre}: {p['producto']} {p['version']} — " + ", ".join(c["id"] for c in importantes[:3]))
    detalles = [f"Críticas o explotadas: {d}" for d in graves] + [f"Altas: {d}" for d in altas]
    if sin_version:
        detalles.append("Sin versión visible (revisar el firmware y que no conserven la contraseña de fábrica): "
                        + ", ".join(sin_version))
    if operadora:
        detalles.append(f"Router de {operadora[0]}: el firmware lo actualiza la operadora. Comprobar en su panel la "
                        "versión instalada, cambiar la contraseña de administración y la de la wifi de la pegatina, y "
                        "desactivar WPS y la gestión remota si no se usan.")
    if modelo_graves or modelo_altas:
        detalles += ([f"Su modelo tiene vulnerabilidades críticas publicadas: {x}" for x in modelo_graves] +
                     [f"Su modelo tiene vulnerabilidades altas publicadas: {x}" for x in modelo_altas])
        detalles.append("Como el aparato no enseña su versión, no se sabe si su firmware ya las corrige: "
                        "comprobarlo en su panel o con el proveedor.")
    if modelo_limpio:
        detalles.append("Sin vulnerabilidades publicadas para el modelo en ninguna versión: " + ", ".join(modelo_limpio))
    if upnp:
        detalles.append("UPnP activado en " + ", ".join(upnp) + ": cualquier programa de la red puede abrir puertos "
                        "hacia internet sin pedir permiso. Desactivarlo en el router si no hace falta.")
    if ev.datos.get("avisos"):
        detalles.append("Avisos de la consulta: " + "; ".join(ev.datos["avisos"][:2]))
    evidencia = {"dispositivos_identificados": revisados, "criticas": len(graves), "altas": len(altas),
                 "sin_version": len(sin_version), "modelo_con_vulnerabilidades": len(modelo_graves) + len(modelo_altas),
                 "upnp": len(upnp), "base": ev.datos.get("base")}
    if graves:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(graves), 'programa', 'programas')} de dispositivos de la red con vulnerabilidades "
                         "críticas o explotadas.", detalles, evidencia)
    if altas:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(altas), 'programa', 'programas')} de dispositivos de la red con vulnerabilidades "
                         "altas conocidas.", detalles, evidencia)
    if modelo_graves or modelo_altas:
        n = len(modelo_graves) + len(modelo_altas)
        return Resultado(Estado.PARCIAL, f"{_cuantos(n, 'dispositivo', 'dispositivos')} de un modelo con "
                         "vulnerabilidades publicadas; falta confirmar que su firmware las corrige.", detalles, evidencia)
    if not revisados and modelo_limpio and not sin_version:
        return Resultado(Estado.CUMPLE, "No hay vulnerabilidades publicadas para los modelos de los dispositivos "
                         "de la red.", detalles, evidencia)
    if not revisados:
        return Resultado(Estado.NO_EVALUADO, "Ningún dispositivo muestra su versión ni hay datos de su modelo: no "
                         "se pueden cruzar con las vulnerabilidades conocidas.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Sin vulnerabilidades altas conocidas en los {revisados} dispositivos que "
                     "muestran su versión.", detalles, evidencia)


# --- Uso de IA -----------------------------------------------------------------------------------------

def herramientas_ia(eqs, _inst):
    """IA-01: herramientas de IA instaladas. Si no hay ninguna no se concluye nada (se puede usar por el navegador)."""
    from auditoria.recolector.ia import TEXTO_TIPO

    con_lista = [e for e in eqs if e.get("ia") is not None]
    usos: dict[str, tuple[str, list[str]]] = {}
    todas_webs: set[str] = set()
    for e in con_lista:
        for h in e["ia"]:
            usos.setdefault(h["herramienta"], (h["tipo"], []))[1].append(e["nombre"])
            if h.get("todas_las_webs"):
                todas_webs.add(h["herramienta"])
    if not usos:
        return None
    detalles = [f"{h} ({TEXTO_TIPO.get(t, t)}{', puede leer todas las webs que se abren' if h in todas_webs else ''}): "
                f"{', '.join(n)}" for h, (t, n) in sorted(usos.items())]
    detalles.append("Se ven los programas instalados y las extensiones de Chrome, Edge y Brave; el uso de webs de IA "
                    "(chatgpt.com, gemini.google.com...) no aparece.")
    equipos = {n for _, ns in usos.values() for n in ns}
    if todas_webs:
        detalles.insert(0, "Las extensiones que leen todas las webs pueden enviar al proveedor de IA lo que se ve en "
                           "pantalla: correo web, programas de gestión, datos de clientes.")
    una = len(usos) == 1
    resumen = (f"Hay {_cuantos(len(usos), 'herramienta de IA instalada', 'herramientas de IA instaladas')} en "
               f"{_cuantos(len(equipos), 'equipo', 'equipos')}: confirmar que "
               f"{'está aprobada' if una else 'están aprobadas'} y con qué datos se "
               f"{'usa' if una else 'usan'}.")
    return Resultado(Estado.PARCIAL, resumen,
                     detalles, {"herramientas": {h: n for h, (_, n) in usos.items()}, "revisados": len(con_lista)})


def ia_sin_garantias(eqs, _inst):
    """IA-02: herramientas de IA de proveedores sin garantías de protección de datos en la UE."""
    malos = {}
    for e in eqs:
        for h in e.get("ia") or []:
            if h["tipo"] == "sin_garantias":
                malos.setdefault(h["herramienta"], []).append(e["nombre"])
    if not malos:
        return None  # el plan (gratuito o de empresa) de las demás no se ve desde el equipo
    detalles = [f"{h}: {', '.join(n)}" for h, n in sorted(malos.items())]
    return Resultado(Estado.NO_CUMPLE, f"Hay IA de proveedores que tratan los datos fuera de la UE sin garantías "
                     f"reconocidas por el RGPD ({', '.join(sorted(malos))}).", detalles,
                     {"sin_garantias": sorted(malos)})


# --- Carpetas compartidas (DAT-04) --------------------------------------------------------------------

_ESCRITURA_NTFS = ("FullControl", "Modify", "Write", "CreateFiles", "AppendData", "WriteData", "Delete")
_LECTURA_NTFS = ("Read", "ListDirectory", "ReadData", "ReadAndExecute")


def _nivel_recurso(permisos: list[dict]) -> int:
    """0 sin acceso, 1 lectura, 2 escritura para los grupos amplios en los permisos del recurso compartido."""
    from auditoria.recolector.importar import es_sid_amplio

    nivel = 0
    for p in permisos:
        if str(p.get("tipo")) not in ("Allow", "0") or not es_sid_amplio(p.get("sid")):
            continue
        derecho = str(p.get("derecho"))
        nivel = max(nivel, 2 if derecho in ("Full", "Change", "0", "1") else 1 if derecho in ("Read", "2") else 0)
    return nivel


def _nivel_ntfs(permisos: list[dict] | None) -> int | None:
    from auditoria.recolector.importar import es_sid_amplio

    if permisos is None:
        return None
    nivel = 0
    for p in permisos:
        if str(p.get("tipo")) not in ("Allow", "0") or not es_sid_amplio(p.get("sid")):
            continue
        derechos = str(p.get("derechos"))
        if any(d in derechos for d in _ESCRITURA_NTFS) or re.fullmatch(r"-?\d+", derechos) and int(derechos) & (0x116 | 0x10000 | 0x10000000 | 0x40000000):
            nivel = 2
        elif any(d in derechos for d in _LECTURA_NTFS) or re.fullmatch(r"-?\d+", derechos):
            nivel = max(nivel, 1)
    return nivel


def _nombres_amplios(c: dict) -> str:
    from auditoria.recolector.importar import SID_AMPLIOS, es_sid_amplio

    nombres = []
    for p in _lista_ps(c.get("permisos")) + _lista_ps(c.get("ntfs")):
        if es_sid_amplio(p.get("sid")):
            n = SID_AMPLIOS.get(p.get("sid")) or ("Usuarios del dominio" if str(p.get("sid")).endswith("-513")
                                                 else p.get("cuenta") or "?")
            if n not in nombres:
                nombres.append(n)
    return ", ".join(nombres)


def carpetas_compartidas(eqs, inst):
    con_dato = [e for e in eqs if e.get("compartidos") is not None]
    if not con_dato:
        return None
    sensibles = _sensibles(inst, "compartidos")
    escritura, lectura, sensible_abierta, total = [], [], [], 0
    for e in con_dato:
        for c in e["compartidos"]:
            total += 1
            recurso, ntfs = _nivel_recurso(_lista_ps(c.get("permisos"))), _nivel_ntfs(c.get("ntfs"))
            nivel = recurso if ntfs is None else min(recurso, ntfs)
            es_sensible = f"{e['nombre']}\\{c.get('nombre')}".lower() in sensibles
            texto = f"{e['nombre']}: «{c.get('nombre')}»{' [datos sensibles]' if es_sensible else ''} ({_nombres_amplios(c)})"
            if nivel and es_sensible:
                sensible_abierta.append(texto)
            if nivel == 2:
                escritura.append(texto)
            elif nivel == 1:
                lectura.append(texto)
    nota = "Las carpetas compartidas de los NAS no se ven desde los equipos: revisa sus permisos aparte."
    if not total:
        return Resultado(Estado.CUMPLE, f"{_ninguno(len(con_dato), 'equipo revisado', 'equipos revisados')} "
                         "comparte carpetas.", [nota], {"compartidas": 0})
    detalles = ([f"Cualquier usuario puede modificar: {x}" for x in escritura] +
                [f"Cualquier usuario puede leer: {x}" for x in lectura] + [nota])
    evidencia = {"compartidas": total, "escritura_todos": len(escritura), "lectura_todos": len(lectura),
                 "sensibles_abiertas": len(sensible_abierta)}
    if sensible_abierta and not escritura:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(sensible_abierta), 'carpeta', 'carpetas')} con datos "
                         "sensibles que cualquier usuario puede leer.", detalles, evidencia)
    if escritura:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(escritura), 'carpeta compartida', 'carpetas compartidas')} "
                         f"que cualquier usuario puede modificar o borrar: un ransomware en un solo equipo "
                         f"{'la cifraría' if len(escritura) == 1 else 'las cifraría'}.", detalles, evidencia)
    if lectura:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(lectura), 'carpeta compartida', 'carpetas compartidas')} "
                         "que cualquier usuario puede leer.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"{_cuantos(total, 'carpeta compartida', 'carpetas compartidas', todos=True)} "
                     f"{'da' if total == 1 else 'dan'} acceso solo a grupos concretos.", [nota], evidencia)


# --- Administrador local y LAPS (ACC-07) --------------------------------------------------------------

def _laps_activo(laps: dict | None) -> bool:
    if not laps:
        return False
    return any(str(laps.get(k)) in ("1", "2") for k in ("windows_csp", "windows_gpo", "windows_local")) or \
        str(laps.get("heredado")) == "1"


_ADMIN_GENERICO = re.compile(r"^(admin\w*|administra\w*|soporte\w*|support\w*|it|informatica\w*|sistemas|tecnico\w*|"
                             r"local ?admin\w*)$", re.I)


def administrador_local(eqs, _inst):
    # En un controlador de dominio no hay cuentas locales (Get-LocalUser falla): no se cuenta.
    windows = [e for e in eqs if e["so"] == "windows" and (e.get("cuentas_locales") or {}).get("cuentas")]
    if not windows:
        return None
    sin_laps: list[str] = []
    cuentas_por_nombre: dict[str, list[str]] = {}
    personales: list[str] = []
    con_laps = 0
    # LAPS protege la cuenta de administrador que se repite en los equipos (la integrada, «soporte», «admin»...).
    # La cuenta personal de quien usa el equipo, si solo está en ese equipo, no se reutiliza: que trabaje como
    # administrador se valora en PRO-05, no aquí.
    veces: dict[str, int] = {}
    for e in windows:
        for c in _lista_ps(e["cuentas_locales"].get("cuentas")):
            n = str((c or {}).get("nombre") or "").lower()
            veces[n] = veces.get(n, 0) + 1

    def compartible(c) -> bool:
        nombre = str(c.get("nombre") or "")
        return (str(c.get("sid") or "").endswith("-500") or veces.get(nombre.lower(), 0) > 1
                or bool(_ADMIN_GENERICO.search(nombre)))

    for e in windows:
        datos = e["cuentas_locales"]
        sids_admin = {str(a.get("sid")) for a in _lista_ps(datos.get("administradores")) if a.get("sid")}
        activas = [c for c in _lista_ps(datos.get("cuentas")) if c.get("activa") and str(c.get("sid")) in sids_admin]
        if _laps_activo(datos.get("laps")):
            con_laps += 1
            continue
        personales += [f"{c.get('nombre')} en {e['nombre']}" for c in activas if not compartible(c)]
        activas = [c for c in activas if compartible(c)]
        if activas:
            nombres = [str(c.get("nombre")) for c in activas]
            sin_laps.append(f"{e['nombre']} ({', '.join(nombres)})")
            for n in nombres:
                cuentas_por_nombre.setdefault(n, []).append(e["nombre"])
    evidencia = {"revisados": len(windows), "con_laps": con_laps, "sin_laps": len(sin_laps),
                 "personales": len(personales)}
    nota = ([f"Cuentas de administrador personales, que no se repiten en otros equipos: {', '.join(personales)}. "
             "LAPS no aplica a ellas; trabajar a diario como administrador se valora en PRO-05."]
            if personales else [])
    if not sin_laps:
        return Resultado(Estado.CUMPLE, f"{_cuantos(len(windows), 'equipo Windows', 'equipos Windows', todos=True)} "
                         f"{'tiene' if len(windows) == 1 else 'tienen'} LAPS o ninguna cuenta de administrador "
                         "local compartida activa.", nota, evidencia)
    detalles = [f"Administrador local activo sin LAPS: {', '.join(sin_laps)}"]
    for nombre, equipos in sorted(cuentas_por_nombre.items()):
        if len(equipos) > 1:
            detalles.append(f"La cuenta «{nombre}» es administradora en {len(equipos)} equipos "
                            f"({', '.join(equipos)}): lo habitual es que tenga la misma contraseña en todos.")
    detalles.append("No se ha probado ninguna contraseña: con LAPS cada equipo tendría una distinta que cambia sola.")
    detalles += nota
    estado = Estado.NO_CUMPLE if len(sin_laps) > 1 else Estado.PARCIAL
    resumen = (f"{_cuantos(len(sin_laps), 'equipo', 'equipos')} con cuenta de administrador local activa y sin LAPS"
               + (": si comparten contraseña, quien entra en uno entra en todos." if len(sin_laps) > 1 else "."))
    return Resultado(estado, resumen, detalles, evidencia)


# --- Navegadores (PAR-07) -----------------------------------------------------------------------------
# Fechas conocidas de versiones estables: con ellas se calcula, sin consultar internet, qué versión es la actual y
# cuándo salió la instalada. Los tres navegadores pasaron de una versión cada 4 semanas a una cada 2 en la primera
# fecha de su lista; las demás corrigen los parones de Navidad. En la revisión semanal, añadir una fecha solo si el
# calendario se desvía de las 2 semanas.
#   Chrome: developer.chrome.com/blog/chrome-two-week-start y clearcotelabs.com/chrome-releases.
#   Edge: learn.microsoft.com/deployedge/microsoft-edge-release-schedule.
#   Firefox: whattrainisitnow.com/release y tecadmin.net/software/firefox.
NAVEGADORES = {
    "Chrome": (r"^Google Chrome$", {153: date(2026, 9, 8), 159: date(2026, 12, 8), 160: date(2027, 1, 5)}),
    "Edge": (r"^Microsoft Edge$", {152: date(2026, 8, 27), 153: date(2026, 9, 10), 159: date(2026, 12, 10),
                                   160: date(2027, 1, 7)}),
    "Firefox": (r"^Mozilla Firefox(?! ESR)", {155: date(2026, 9, 1), 162: date(2026, 12, 8),
                                              163: date(2027, 1, 12)}),
}
SEMANAS_ANTES, SEMANAS_AHORA = 4, 2  # semanas entre versiones antes y después de la primera fecha de cada lista
MESES_RETRASO = 2  # más de 2 meses de retraso: parcial; más de 6: no cumple


def _fecha_version(fechas: dict[int, date], version: int) -> date:
    """Cuándo salió (o saldrá) una versión, a partir de la fecha conocida más cercana por debajo."""
    primera = min(fechas)
    if version < primera:
        return fechas[primera] - timedelta(weeks=SEMANAS_ANTES * (primera - version))
    base = max(v for v in fechas if v <= version)
    return fechas[base] + timedelta(weeks=SEMANAS_AHORA * (version - base))


def _version_esperada(fechas: dict[int, date], hoy: date) -> int:
    """La versión más reciente publicada ese día."""
    version = min(fechas)
    while _fecha_version(fechas, version + 1) <= hoy:
        version += 1
    return version


def navegadores(eqs, _inst, hoy: datetime | None = None):
    hoy = hoy or datetime.now(timezone.utc)
    con_lista = [e for e in eqs if e["software"]]
    if not con_lista:
        return None
    vistos, atrasados, muy_atrasados, bloqueados = 0, [], [], []
    for e in con_lista:
        for s in e["software"]:
            nombre = str(s.get("nombre") or "").strip()
            for navegador, (patron, fechas) in NAVEGADORES.items():
                if not re.search(patron, nombre):
                    continue
                m = re.match(r"(\d+)", str(s.get("version") or ""))
                if not m:
                    continue
                vistos += 1
                instalada, esperada = int(m.group(1)), _version_esperada(fechas, hoy.date())
                meses = (_fecha_version(fechas, esperada) - _fecha_version(fechas, instalada)).days / 30.4
                texto = f"{e['nombre']}: {navegador} {instalada} (actual {esperada})"
                if meses > 3 * MESES_RETRASO:
                    muy_atrasados.append(texto)
                elif meses > MESES_RETRASO:
                    atrasados.append(texto)
        d = e.get("navegadores") or {}
        if str(d.get("chrome_actualizar")) == "0" or str(d.get("chrome_periodo")) == "0":
            bloqueados.append(f"{e['nombre']}: Chrome")
        if str(d.get("edge_actualizar")) == "0":
            bloqueados.append(f"{e['nombre']}: Edge")
        if str(d.get("firefox_bloqueado")) == "1":
            bloqueados.append(f"{e['nombre']}: Firefox")
    if not vistos and not bloqueados:
        return None
    detalles = ([f"Más de medio año de retraso: {x}" for x in muy_atrasados] +
                [f"Más de {MESES_RETRASO} meses de retraso: {x}" for x in atrasados] +
                [f"Actualización bloqueada por directiva: {x}" for x in bloqueados])
    evidencia = {"navegadores": vistos, "atrasados": len(atrasados), "muy_atrasados": len(muy_atrasados),
                 "bloqueados": len(bloqueados)}
    if muy_atrasados:
        return Resultado(Estado.NO_CUMPLE, f"{_cuantos(len(muy_atrasados), 'navegador', 'navegadores')} con más de "
                         "medio año sin actualizar.", detalles, evidencia)
    if atrasados or bloqueados:
        n = len(atrasados) + len(bloqueados)
        return Resultado(Estado.PARCIAL, f"{_cuantos(n, 'navegador', 'navegadores')} sin actualizar o con la "
                         "actualización bloqueada.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"{_cuantos(vistos, 'navegador instalado', 'navegadores instalados', todos=True)} "
                     f"{'está' if vistos == 1 else 'están'} al día.", [], evidencia)


# --- Navegadores protegidos (PRO-16) ------------------------------------------------------------------
# Extensiones que suelen necesitar leer todas las webs y son de confianza (gestores de contraseñas, bloqueadores).
_EXTENSIONES_CONOCIDAS = re.compile(
    r"1Password|Bitwarden|LastPass|Dashlane|Keeper|NordPass|Proton Pass|KeePass|Microsoft Autofill|"
    r"uBlock|AdBlock|Adblock Plus|AdGuard|Ghostery|Privacy Badger|Microsoft Defender|Google Docs Offline|"
    r"Grammarly|LanguageTool|Zoom|Microsoft Teams|Claude|Okta|Duo", re.I)


# Extensiones retiradas o señaladas públicamente por recoger datos de sus usuarios (por ejemplo, las conversaciones
# con ChatGPT, Claude o Gemini). Fuente: Koi Security, The Register y Malwarebytes, diciembre de 2025.
_EXTENSIONES_MALICIOSAS = re.compile(r"^(Urban VPN|Urban Browser Guard|Urban Ad ?Blocker|1ClickVPN)", re.I)


def navegadores_protegidos(eqs, _inst):
    con_dato = [e for e in eqs if e.get("extensiones") is not None or e.get("navegadores")]
    if not con_dato:
        return None
    graves, revisar, sin_segura, controladas, total = [], [], [], 0, 0
    for e in con_dato:
        d = e.get("navegadores") or {}
        if str(d.get("chrome_navegacion_segura")) == "0":
            sin_segura.append(f"{e['nombre']}: Chrome, quitada por directiva")
        if str(d.get("edge_smartscreen")) == "0":
            sin_segura.append(f"{e['nombre']}: Edge (SmartScreen), quitada por directiva")
        if d.get("perfiles_sin_navegacion_segura"):
            sin_segura.append(f"{e['nombre']}: {_cuantos(int(d['perfiles_sin_navegacion_segura']), 'perfil', 'perfiles')}"
                              " del navegador con la navegación segura desactivada")
        if d.get("chrome_extensiones_controladas") or d.get("edge_extensiones_controladas"):
            controladas += 1
        for x in _lista_ps(e.get("extensiones")):
            if not isinstance(x, dict):
                continue
            total += 1
            nombre = f"{x.get('nombre') or x.get('id')} ({x.get('navegador')}) en {e['nombre']}"
            delicados = [str(p) for p in _lista_ps(x.get("permisos_delicados"))]
            fuera = x.get("de_la_tienda") is False
            if _EXTENSIONES_MALICIOSAS.search(str(x.get("nombre") or "")):
                graves.append(f"{nombre}: señalada públicamente por recoger las conversaciones con asistentes de IA "
                              "y datos de navegación de sus usuarios. Quitarla")
            elif x.get("todas_las_webs") and (fuera or "debugger" in delicados):
                motivo = "instalada fuera de la tienda" if fuera else "puede depurar las pestañas (debugger)"
                graves.append(f"{nombre}: lee todas las webs y {motivo}")
            elif x.get("todas_las_webs") and not _EXTENSIONES_CONOCIDAS.search(str(x.get("nombre") or "")):
                revisar.append(nombre + (f" (permisos: {', '.join(delicados)})" if delicados else ""))
    detalles = ([f"Navegación segura desactivada: {x}" for x in sin_segura] +
                [f"Extensión de riesgo: {x}" for x in graves])
    if revisar:
        detalles.append("Extensiones que pueden leer todo lo que se ve en cualquier web (confirmar que hacen falta): "
                        + "; ".join(revisar[:8]) + (f" y {len(revisar) - 8} más" if len(revisar) > 8 else ""))
    if total and not controladas:
        detalles.append("Ningún equipo limita por directiva qué extensiones se pueden instalar.")
    evidencia = {"equipos": len(con_dato), "extensiones": total, "de_riesgo": len(graves), "a_revisar": len(revisar),
                 "sin_navegacion_segura": len(sin_segura), "con_control_de_extensiones": controladas}
    if sin_segura or graves:
        return Resultado(Estado.NO_CUMPLE, "Navegadores con la navegación segura desactivada o con extensiones de "
                         "riesgo.", detalles, evidencia)
    if revisar:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(revisar), 'extensión', 'extensiones')} con acceso a todas "
                         "las webs que conviene revisar.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "Navegación segura activa y sin extensiones de riesgo"
                     + (f" ({_cuantos(total, 'extensión revisada', 'extensiones revisadas')})." if total else "."),
                     detalles, evidencia)


# --- Inicios de sesión fallidos en Windows (INC-04) ---------------------------------------------------

UMBRAL_FALLIDOS_CUENTA = 20  # en 7 días
_REDES_PRIVADAS = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1$|fe80:|f[cd]|local$)",
                             re.I)


def inicios_fallidos(eqs, _inst):
    con_dato = [e for e in eqs if e.get("inicios_fallidos") is not None]
    if not con_dato:
        return None
    externos, rafagas, total = [], [], 0
    for e in con_dato:
        d = e["inicios_fallidos"]
        total += int(d.get("total") or 0)
        for o in _lista_ps(d.get("por_origen")):
            if not _REDES_PRIVADAS.match(str(o.get("clave"))):
                externos.append(f"{e['nombre']}: {o['veces']} desde {o['clave']}")
        for c in _lista_ps(d.get("por_cuenta")):
            if int(c.get("veces") or 0) >= UMBRAL_FALLIDOS_CUENTA:
                rafagas.append(f"{e['nombre']}: {c['veces']} contra {c['clave']}")
    dias = con_dato[0]["inicios_fallidos"].get("dias") or 7
    # Si el registro de seguridad guarda menos días, solo se ha podido mirar ese tramo: decirlo tal cual.
    guardan = [r.get("dias_seguridad") for e in con_dato for r in [e.get("registros") or {}]
               if isinstance(r.get("dias_seguridad"), int)]
    corto = min(guardan) if guardan and min(guardan) < dias else None
    evidencia = {"equipos": len(con_dato), "total": total, "externos": len(externos), "rafagas": len(rafagas),
                 "dias_mirados": corto or dias}
    detalles = ([f"Intentos desde internet: {x}" for x in externos] +
                [f"Muchos intentos contra una cuenta: {x}" for x in rafagas])
    if corto is not None:
        detalles.append(f"El registro de seguridad solo guarda {corto} {'día' if corto == 1 else 'días'}: no se "
                        "puede ver lo anterior (ver INC-05).")
        dias = max(corto, 1)
    if externos:
        return Resultado(Estado.NO_CUMPLE, f"Hay intentos de inicio de sesión desde internet contra "
                         f"{_cuantos(len({x.split(':')[0] for x in externos}), 'equipo', 'equipos')} en los últimos "
                         f"{dias} días: alguien está probando contraseñas.", detalles, evidencia)
    if rafagas:
        return Resultado(Estado.PARCIAL, f"{_cuantos(len(rafagas), 'cuenta', 'cuentas')} con {UMBRAL_FALLIDOS_CUENTA} "
                         f"o más contraseñas fallidas en {dias} días: confirmar si es un error o un ataque.",
                         detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Sin ataques de contraseña en {'el último día' if dias == 1 else f'los últimos {dias} días'} "
                     f"({total} {'intento fallido' if total == 1 else 'intentos fallidos'} en "
                     f"{_los(len(con_dato), 'equipo revisado', 'equipos revisados')}).", detalles, evidencia)


# --- Salida a internet (RED-13 y RED-14) --------------------------------------------------------------

def _pruebas_internet(eqs):
    return [(e["nombre"], e["internet"]) for e in eqs if e.get("internet")]


def filtrado_dns(eqs, _inst):
    pruebas = _pruebas_internet(eqs)
    if not pruebas:
        return None
    equipo, d = pruebas[0]
    if d.get("control_dns") != "resuelve":
        return None  # el DNS no funciona en este equipo: no se puede concluir
    bloqueados, abiertos = [], []
    for x in d.get("dns") or []:
        local = (x.get("local") or {}).get("estado")
        referencia = (x.get("referencia") or {}).get("estado")
        if local == "bloqueado" or (local in ("sin_respuesta", "error") and referencia == "resuelve"):
            bloqueados.append(x["dominio"])
        elif local == "resuelve":
            abiertos.append(x["dominio"])
    if not bloqueados and not abiertos:
        return None
    publico = d.get("dns_publico") == "resuelve"
    detalles = [f"Prueba desde {equipo}."]
    if bloqueados:
        detalles.append(f"Bloqueados: {', '.join(bloqueados)}")
    if abiertos:
        detalles.append(f"Sin bloquear: {', '.join(abiertos)}")
    if publico:
        detalles.append("Los equipos pueden preguntar a un DNS público (8.8.8.8), así que un programa puede saltarse el filtro.")
    evidencia = {"bloqueados": len(bloqueados), "sin_bloquear": len(abiertos), "dns_publico_accesible": publico}
    if not bloqueados:
        return Resultado(Estado.NO_CUMPLE, "Sin filtrado DNS: los dominios de prueba de malware y phishing se "
                         "resuelven con normalidad.", detalles, evidencia)
    if publico or abiertos:
        return Resultado(Estado.PARCIAL, "Hay filtrado DNS, pero " + ("se puede saltar usando un DNS público."
                         if publico else "no bloquea todos los dominios de prueba."), detalles, evidencia)
    return Resultado(Estado.CUMPLE, "El DNS bloquea los dominios de prueba de malware y phishing y no se puede usar "
                     "otro DNS.", detalles, evidencia)


PUERTOS_RIESGO = {"25": "SMTP directo (spam desde un equipo infectado)", "445": "SMB (robo de credenciales de Windows)",
                  "23": "Telnet", "6667": "IRC (control de redes de bots)", "4444": "puerto típico de troyanos",
                  "1433": "SQL Server", "3389": "escritorio remoto hacia fuera", "21": "FTP sin cifrar"}


def salida_internet(eqs, _inst):
    pruebas = _pruebas_internet(eqs)
    if not pruebas:
        return None
    equipo, d = pruebas[0]
    puertos = {str(k): v for k, v in (d.get("puertos") or {}).items()}
    if not puertos.get("80"):
        return None  # sin conexión con el servidor de prueba: no se puede concluir
    abiertos = [p for p in PUERTOS_RIESGO if puertos.get(p)]
    probados = [p for p in PUERTOS_RIESGO if p in puertos]
    evidencia = {"abiertos": abiertos, "probados": probados}
    detalles = [f"Prueba desde {equipo} contra portquiz.net."] + [f"Sale por {p}: {PUERTOS_RIESGO[p]}" for p in abiertos]
    if not abiertos:
        return Resultado(Estado.CUMPLE, f"El router bloquea la salida por los {len(probados)} puertos de riesgo probados.",
                         detalles, evidencia)
    if len(abiertos) >= len(probados) - 1:
        return Resultado(Estado.NO_CUMPLE, "La salida a internet no tiene ningún filtro: un equipo infectado puede "
                         "comunicarse por cualquier puerto.", detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"Se puede salir a internet por {_cuantos(len(abiertos), 'puerto', 'puertos')} "
                     "de riesgo.", detalles, evidencia)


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
    "RED-04": (protocolos_en_claro, ("descubrimiento_red",)),
    "RED-05": (video_en_red, ("descubrimiento_red",)),
    "RED-06": (escritorio_remoto, ("equipo_servicios",)),
    "RED-07": (smb1, ("equipo_servicios",)),
    "RED-08": (compartir_en_puestos, ("equipo_servicios",)),
    "RED-09": (equipos_sin_revisar, ("descubrimiento_red", "equipo_servicios", "cobertura_sonda")),
    "RED-10": (panel_sin_cifrar, ("descubrimiento_red",)),
    "RED-11": (vulnerabilidades_dispositivos, ("vulnerabilidades_red", "descubrimiento_red")),
    "RED-16": (segmentacion, ("descubrimiento_red",)),
    "PRO-13": (linux_bastionado, ("equipo_proteccion",)),
    "PRO-14": (edr, ("equipo_proteccion",)),
    "PRO-16": (navegadores_protegidos, ("equipo_extensiones",)),
    "INC-05": (registros_equipos, ("equipo_registros",)),
    "INC-06": (registros_centralizados, ("equipo_registros",)),
    "RED-01": (wifi_protegida, ("equipo_wifi",)),
    "RED-12": (wifi_abiertas_guardadas, ("equipo_wifi",)),
    "PRO-08": (uac, ("equipo_proteccion",)),
    "PRO-09": (protecciones_mac, ("equipo_proteccion",)),
    "PRO-10": (cifrado_fijos, ("equipo_proteccion",)),
    "COP-05": (copia_puestos, ("equipo_copias",)),
    "COP-03": (restauracion_probada, ("prueba_restauracion",)),
    "IA-01": (herramientas_ia, ("equipo_ia",)),
    "IA-02": (ia_sin_garantias, ("equipo_ia",)),
    "PAR-05": (software_sin_soporte, ("software_instalado",)),
    "PAR-06": (acceso_remoto, ("software_instalado",)),
    "CON-04": (bloqueo_cuentas, ("directorio_activo",)),
    "CON-05": (cuentas_sin_clave, ("directorio_activo",)),
    "CON-06": (clave_admins, ("directorio_activo",)),
    "ACC-04": (pocos_admins_dominio, ("directorio_activo",)),
    "ACC-05": (admin_integrado, ("directorio_activo",)),
    "DAT-04": (carpetas_compartidas, ("equipo_compartidos",)),
    "ACC-07": (administrador_local, ("equipo_cuentas_locales",)),
    "PAR-07": (navegadores, ("software_instalado", "equipo_navegadores")),
    "INC-04": (inicios_fallidos, ("equipo_inicios_fallidos",)),
    "RED-13": (filtrado_dns, ("salida_internet",)),
    "RED-14": (salida_internet, ("salida_internet",)),
    "RED-15": (snmp_publico, ("descubrimiento_red",)),
    "ACC-01": (bajas_identificadas, ("fichas_consultor", "directorio_activo", "equipo_cuentas_locales")),
    "PAR-02": (vulnerabilidades_programas, ("vulnerabilidades_software", "software_instalado")),
    "ACC-08": (_solo_con_dominio(cuentas_servicio), ("directorio_activo",)),
    "ACC-09": (_solo_con_dominio(delegacion_total), ("directorio_activo",)),
    "ACC-10": (_solo_con_dominio(clave_krbtgt), ("directorio_activo",)),
    "ACC-11": (_solo_con_dominio(grupos_ocultos), ("directorio_activo",)),
    "ACC-12": (_solo_con_dominio(plantillas_certificado), ("directorio_activo",)),
    "ACC-13": (_solo_con_dominio(contrasenas_gpo), ("directorio_activo",)),
    "ACC-14": (_solo_con_dominio(controladores), ("directorio_activo",)),
    "ACC-15": (_solo_con_dominio(unir_y_anonimo), ("directorio_activo",)),
}


def evaluar_recolector(inst: Instantanea, catalogo: dict[str, Control]) -> list[Hallazgo]:
    eqs = equipos_de(inst)
    hallazgos = []
    for control_id, (funcion, tipos) in COMPROBACIONES.items():
        res = funcion(eqs, inst)
        if res is None:
            continue
        citas = sorted(e.id for t in tipos for e in inst.buscar(tipo=t) if e.fuente in ("recolector", "declaracion"))
        detalles = [inst.revelar(d) for d in res.detalles]
        if "usuarios_admin" in res.evidencia:
            res.evidencia["usuarios_admin"] = [inst.revelar(u) for u in res.evidencia["usuarios_admin"]]
        control = catalogo[control_id]
        hallazgos.append(Hallazgo(
            control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado), resumen=res.resumen, detalles=detalles,
            evidencia={"fuente": "Recolector", "citas": citas, **res.evidencia}))
    return hallazgos
