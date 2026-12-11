"""Orquesta la revisión web: recorrido, comprobaciones, verificador y guardado (cifrado si hay contraseña)."""

from __future__ import annotations

import json
from pathlib import Path

from auditoria import cifrado
from auditoria.seguridad_web import comprobaciones as comp
from auditoria.seguridad_web import revision, superficie, verificador, wordpress
from auditoria.seguridad_web.alcance import Alcance, ClientePrudente, Parado
from auditoria.seguridad_web.modelos import EstadoRevision, ResultadoWeb
from auditoria.seguridad_web.motores import MOTORES
from auditoria.seguridad_web.recorrido import MAX_PAGINAS, recorrer


def ruta_resultado(carpeta: Path, dominio: str) -> Path:
    return Path(carpeta) / "seguridad-web" / f"{dominio}.json"


def abrir(carpeta: Path, dominio: str) -> ResultadoWeb | None:
    ruta = ruta_resultado(carpeta, dominio)
    if not ruta.exists():
        return None
    return ResultadoWeb.model_validate_json(cifrado.leer_texto(ruta))


def guardar(carpeta: Path, res: ResultadoWeb) -> Path:
    ruta = ruta_resultado(carpeta, res.dominio)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    return cifrado.escribir_texto(ruta, res.model_dump_json(indent=2))


def _host_principal(cliente: ClientePrudente, alcance: Alcance) -> str:
    for host in (alcance.dominio, f"www.{alcance.dominio}"):
        for esquema in ("https", "http"):
            try:
                resp = cliente.obtener(f"{esquema}://{host}/")
            except Parado:
                raise
            except Exception:  # noqa: BLE001 - se prueba la siguiente forma
                continue
            destino = resp.cabecera("location") or ""
            if 300 <= resp.estado < 400 and destino.startswith(("https://www.", "https://")) and alcance.permite(destino):
                partes = destino.split("/")
                return f"{partes[0]}//{partes[2]}"
            if resp.estado < 400:
                return f"{esquema}://{host}"
    raise ValueError(f"La web de {alcance.dominio} no responde ni en el dominio ni en www.")


def analizar(dominio: str, cliente_base, alcance: Alcance, resolutor, fuente_wp=None, kev: set[str] | None = None,
             parada: Path | None = None, por_segundo: float = 2.0, max_peticiones: int = 400,
             max_paginas: int = MAX_PAGINAS, previo: ResultadoWeb | None = None, demo: bool = False,
             verificacion: str = "", dormir=None, escaneo=None, catalogo=None) -> ResultadoWeb:
    """escaneo: Contexto con DNS, CT, RDAP (y exposición si se paga) para la superficie externa y lo legal."""
    extra = {"dormir": dormir} if dormir else {}
    cliente = ClientePrudente(cliente_base, alcance, parada=parada, por_segundo=por_segundo,
                              max_peticiones=max_peticiones, **extra)
    res = ResultadoWeb(dominio=dominio, hosts=alcance.hosts, demo=demo, verificacion=verificacion,
                       motores=[{"nombre": m.nombre, "descripcion": m.descripcion, "usado": m.nombre == "auditoria",
                                 "nota": m.motivo} for m in MOTORES.values()])
    try:
        base = _host_principal(cliente, alcance)
        recorrido = recorrer(cliente, base + "/", alcance, max_paginas=max_paginas)
        if escaneo is not None:
            escaneo.web = cliente  # lo legal de la web también pasa por alcance, ritmo y parada
        ctx = comp.ContextoWeb(cliente=cliente, alcance=alcance, dominio=dominio, base=base, recorrido=recorrido,
                               resolutor=resolutor, fuente_wp=fuente_wp, kev=kev or set(), escaneo=escaneo)
        comp.tecnologias(ctx)
        extra = [wordpress.wordpress]
        if escaneo is not None:
            if catalogo is None:
                from auditoria.catalogo import cargar_catalogo

                catalogo = cargar_catalogo()
            extra.append(lambda c: superficie.superficie(c, catalogo, escaneo))
        hallazgos, motivo = ([], recorrido.parado) if recorrido.parado else \
            comp.ejecutar_todas(ctx, extra=extra)
        if not motivo:
            motivo = verificador.verificar(ctx, hallazgos)
        res.paginas = sorted(recorrido.paginas)
        res.tecnologias = ctx.tecnologias
        res.hallazgos = hallazgos
        res.parado, res.motivo_parada = bool(motivo), motivo
    except Parado as exc:
        res.parado, res.motivo_parada = True, str(exc)
    except KeyboardInterrupt:
        res.parado, res.motivo_parada = True, "Parada a mano (Ctrl+C)."
    res.peticiones = cliente.peticiones
    res.registro_peticiones = cliente.registro
    res.manuales = revision.manuales_nuevos()
    if previo:
        conservar(previo, res)
    return res


def conservar(previo: ResultadoWeb, nuevo: ResultadoWeb) -> None:
    """Al repetir la revisión (p. ej. tras los arreglos) se mantienen las decisiones del consultor, lo importado
    de otros motores y las respuestas con el cliente."""
    anteriores = {h.id: h for h in previo.hallazgos}
    for h in nuevo.hallazgos:
        viejo = anteriores.get(h.id)
        if viejo and viejo.revision.estado != EstadoRevision.PENDIENTE and viejo.revision.revisor != \
                verificador.REVISOR and h.confirmado is not False:
            h.revision = viejo.revision
    ids = {h.id for h in nuevo.hallazgos}
    nuevo.hallazgos += [h for h in previo.hallazgos if h.motor != "auditoria" and h.id not in ids]
    respuestas = {m.id: m for m in previo.manuales}
    for m in nuevo.manuales:
        if m.id in respuestas:
            m.respuesta, m.nota = respuestas[m.id].respuesta, respuestas[m.id].nota


def resumen_texto(res: ResultadoWeb) -> str:
    from auditoria.seguridad_web.modelos import nota

    confirmados = [h for h in res.hallazgos if h.confirmado is not False]
    lineas = [f"Revisión web de {res.dominio}{' (DEMOSTRACIÓN)' if res.demo else ''}",
              f"Páginas recorridas: {len(res.paginas)} · peticiones: {res.peticiones}"
              + (f" · PARADA: {res.motivo_parada}" if res.parado else ""),
              f"Tecnología: {json.dumps(res.tecnologias, ensure_ascii=False)}",
              f"Nota provisional (antes de la revisión humana): {nota(confirmados)}", ""]
    for h in res.ordenados():
        marca = {True: "confirmado", False: "DESCARTADO por el verificador", None: "a confirmar por el consultor"}[
            h.confirmado]
        lineas.append(f"[{h.severidad.value.upper():7}] {h.titulo}{' · KEV' if h.kev else ''} ({marca}) · {h.id}")
    lineas += ["", f"Pendiente de revisión humana: {len(res.pendientes())} hallazgo(s) y "
                   f"{len(res.manuales_pendientes())} comprobación(es) con el cliente."]
    return "\n".join(lineas)
