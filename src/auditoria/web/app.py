"""Aplicación web local (FastAPI). Arranque: `auditoria web` (escucha solo en 127.0.0.1).

- Panel del consultor (/): clientes, escaneo, conectores de demostración, ficheros del recolector de equipos,
  auditoría con agentes (estado por área, riesgos, datos que faltan), evidencias citadas por cada hallazgo,
  revisión de cada control, pruebas aportadas, firma e informe imprimible en PDF.
- Portal del cliente (/c/<enlace>): entrevista por formulario (sin IA), datos que pide la auditoría y subida
  de pruebas.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from html import escape as html_escape
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from auditoria import cifrado, registro
from auditoria.catalogo import AREAS, ORDEN_AREAS, cargar_catalogo
from auditoria.entrevista.entrevistador import (Entrevistador, controles_de_entrevista, por_importancia,
                                               resueltos_sin_preguntar)
from auditoria.entrevista.sin_ia import ModeloSinIA
from auditoria.evidencias.evaluador import Veredicto, aplicar_veredicto
from auditoria.evidencias.lector import ErrorPrueba, leer_prueba
from auditoria.legal import no_aplican
from auditoria.informe import combinar_hallazgos
from auditoria.modelos import Estado
from auditoria.perfil import FACTORES, Autorizacion, Perfil
from auditoria.revision import ajustar, aplicar_revision, firma_vigente, firmar, pendientes, revision_vacia
from auditoria.web.almacen import AlmacenLocal

PLANTILLAS = Path(__file__).with_name("plantillas")
MAX_SUBIDA = 30 * 1024 * 1024
TEXTO_ESTADO = {"cumple": "Cumple", "parcial": "Parcial", "no_cumple": "No cumple", "no_aplica": "No aplica",
                "no_evaluado": "Sin evaluar"}
FUENTES = ("escaneo", "filtraciones", "m365", "azure", "google", "recolector", "auditoria")
TEXTO_AGENTE = {"ok": "Revisado", "sin_evidencias": "Sin evidencias", "incompleto": "Incompleto",
                "presupuesto": "Sin presupuesto", "error": "Error", "sin_ia": "Comprobaciones automáticas"}
GRAVEDADES = ["critica", "alta", "media", "baja"]


HOSTS_LOCALES = {"127.0.0.1", "localhost", "testserver"}  # testserver: el cliente de pruebas de FastAPI
CABECERAS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; "
                               "form-action 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    # El enlace del portal lleva el token: que no salga hacia otras webs. Con «no-referrer» el navegador manda
    # «Origin: null» en los formularios del propio panel y la comprobación de origen los rechazaría.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",  # datos de clientes: que el navegador no los guarde en caché
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# Ficheros de los clientes que el navegador puede mostrar sin riesgo; el resto se descarga.
TIPOS_EN_LINEA = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
                  ".webp": "image/webp", ".pdf": "application/pdf"}
MAX_FICHEROS = 300
MAX_TOTAL = 1024 * 1024 * 1024  # de una subida entera, ya descomprimida: varios .zip no pueden llenar el disco



_ICONO_ESTADO = {"cumple": "🟢", "parcial": "🟡", "no_cumple": "🔴", "no_aplica": "⚪", "no_evaluado": "❔"}


def _recuento(hallazgos: list) -> dict:
    """Cuántos controles de un área están bien, a medias, mal o sin datos."""
    n = {e: 0 for e in _ICONO_ESTADO}
    for h in hallazgos:
        estado = str((h or {}).get("estado") or "no_evaluado")
        n[estado] = n.get(estado, 0) + 1
    return n


def _agente(area: str) -> str:
    from auditoria.instantanea import ErrorInstantanea, agente_de_area

    try:
        return agente_de_area(area)
    except ErrorInstantanea:
        return ""

def _host(valor: str) -> str:
    from urllib.parse import urlsplit

    if "://" in valor:
        valor = urlsplit(valor).netloc
    return valor.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]").lower()


def proteger(app: FastAPI) -> None:
    """La web no tiene usuarios: solo escucha en 127.0.0.1. Esto impide que una página de internet abierta en el
    mismo navegador la use (DNS rebinding con un Host falso, o formularios enviados desde otro sitio) y añade
    cabeceras de seguridad a todas las respuestas."""
    from fastapi.responses import PlainTextResponse

    @app.middleware("http")
    async def _seguridad(request: Request, siguiente):
        if _host(request.headers.get("host", "")) not in HOSTS_LOCALES:
            return PlainTextResponse("Host no permitido", status_code=400)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
                return PlainTextResponse("Origen no permitido", status_code=403)
            origen = request.headers.get("origin") or request.headers.get("referer")
            if origen is not None and (origen == "null" or _host(origen) not in HOSTS_LOCALES):
                return PlainTextResponse("Origen no permitido", status_code=403)
        respuesta = await siguiente(request)
        for clave, valor in CABECERAS.items():
            respuesta.headers.setdefault(clave, valor)
        return respuesta


def crear_app(carpeta: Path, usar_ia: bool = False, escanear=None, catalogo=None, modelo_asistente=None,
              fuente_vulnerabilidades=None) -> FastAPI:
    app = FastAPI(title="AuditorIA", docs_url=None, redoc_url=None, openapi_url=None)
    proteger(app)

    @app.exception_handler(cifrado.ErrorCifrado)
    async def error_cifrado(_request: Request, exc: cifrado.ErrorCifrado):
        return HTMLResponse(f"<p>{html_escape(str(exc))}</p>", status_code=503)
    plantillas = Jinja2Templates(directory=str(PLANTILLAS))
    plantillas.env.globals.update(TEXTO_ESTADO=TEXTO_ESTADO, AREAS=AREAS)
    almacen = AlmacenLocal(carpeta)
    catalogo = catalogo or cargar_catalogo()
    app.state.almacen = almacen

    @app.middleware("http")
    async def anotar_acceso(request: Request, siguiente):
        """Cada página o acción sobre un cliente queda en el registro de accesos (sin el enlace secreto)."""
        respuesta = await siguiente(request)
        partes = request.url.path.strip("/").split("/")
        dominio = ""
        if len(partes) >= 2 and partes[0] == "clientes":
            dominio, quien = partes[1], "panel"
        elif len(partes) >= 2 and partes[0] == "c":
            dominio, quien = almacen.dominio_de(partes[1]) or "", "portal del cliente"
            partes = ["c", "(enlace)", *partes[2:]]
        if dominio and respuesta.status_code < 400:
            registro.registrar(carpeta, f"{quien}: {request.method} /{'/'.join(partes)}", dominio)
        return respuesta

    def pagina(request: Request, plantilla: str, **datos):
        return plantillas.TemplateResponse(request, plantilla, datos)

    def exigir(dominio: str):
        if not almacen.existe(dominio):
            raise HTTPException(404, "Cliente no encontrado")

    def estado_cliente(dominio: str):
        sesion = almacen.sesion(dominio)
        fuentes = [almacen.hallazgos(dominio, s) for s in FUENTES]
        hallazgos = aplicar_revision(catalogo, combinar_hallazgos(catalogo, *fuentes, sesion.hallazgos(),
                                                                  no_aplican(catalogo, Perfil.model_validate(sesion.perfil)
                                                                             if sesion.perfil else None)),
                                     sesion.revision)
        return sesion, fuentes, hallazgos

    def temas_cliente(dominio: str):
        sesion, fuentes, _ = estado_cliente(dominio)
        escaneo, *verificadores = fuentes
        verificados = resueltos_sin_preguntar(verificadores, no_aplican(
            catalogo, Perfil.model_validate(sesion.perfil) if sesion.perfil else None))
        sin_escaneo = {h.control_id for h in escaneo if h.estado == Estado.NO_EVALUADO}
        temas = por_importancia([c for c in controles_de_entrevista(catalogo, None, sin_escaneo)
                                 if c.id not in verificados])
        hechos = {cid for cid, e in sesion.controles.items() if "hallazgo" in e}
        return sesion, temas, hechos

    # ---------------- panel del consultor

    @app.get("/", response_class=HTMLResponse)
    def inicio(request: Request):
        filas = []
        for d in almacen.dominios():
            sesion, _, hallazgos = estado_cliente(d)
            filas.append({"dominio": d, "empresa": sesion.empresa, "firmado": bool(firma_vigente(sesion.revision,
                                                                                                  hallazgos)),
                          "pendientes": len(pendientes(hallazgos)) + _sin_revisar(sesion),
                          "evaluados": sum(1 for h in hallazgos.values() if h.estado != Estado.NO_EVALUADO)})
        return pagina(request, "inicio.html", filas=filas, factores=FACTORES, total=len(catalogo))

    @app.post("/clientes")
    def alta(empresa: str = Form(...), dominio: str = Form(...), sector: str = Form(""),
             empleados: str = Form(""), herramientas: str = Form(""), factores: list[str] = Form([]),
             firmada: str = Form(""), firmante: str = Form(""), cargo: str = Form(""), fecha: str = Form(""),
             alcance: str = Form("")):
        dominio = dominio.strip().lower().removeprefix("www.")
        try:
            sesion = almacen.sesion(dominio, empresa.strip())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        autorizacion = Autorizacion()
        if firmada:
            autorizacion = Autorizacion(firmada=True, firmante=firmante, cargo=cargo, fecha=fecha, alcance=alcance or
                                        f"{dominio}, escaneo pasivo, entrevista, Microsoft 365 o Google Workspace "
                                        "de solo lectura")
        sesion.empresa = empresa.strip() or dominio
        sesion.perfil = Perfil(sector=sector, empleados=int(empleados) if empleados.isdigit() else None,
                               herramientas=herramientas, factores={k: k in factores for k in FACTORES},
                               autorizacion=autorizacion).model_dump()
        sesion.guardar()
        return RedirectResponse(f"/clientes/{dominio}", status_code=303)

    @app.get("/clientes/{dominio}", response_class=HTMLResponse)
    def cliente(request: Request, dominio: str):
        exigir(dominio)
        sesion, fuentes, hallazgos = estado_cliente(dominio)
        orden = {a: i for i, a in enumerate(ORDEN_AREAS)}
        controles = sorted(catalogo.values(), key=lambda c: (orden.get(c.area, 99), c.id))
        por_revisar = [(cid, p) for cid, e in sesion.controles.items() for p in e.get("pruebas", [])
                       if p.get("revisor") == "pendiente"]
        return pagina(request, "cliente.html", dominio=dominio, sesion=sesion, controles=controles,
                      hallazgos=hallazgos, pendientes=set(pendientes(hallazgos)), por_revisar=por_revisar,
                      firma=firma_vigente(sesion.revision, hallazgos),
                      fuentes={f: bool(h) for f, h in zip(FUENTES, fuentes)}, tecnica=revision_tecnica(dominio),
                      usar_ia=usar_ia,
                      enlace=f"/c/{almacen.token(dominio)}", perfil=Perfil.model_validate(sesion.perfil)
                      if sesion.perfil else None, ajustes=(sesion.revision or {}).get("ajustes", {}))

    @app.post("/clientes/{dominio}/escanear")
    def lanzar_escaneo(dominio: str):
        exigir(dominio)
        almacen.guardar_hallazgos(dominio, "escaneo", (escanear or escanear_real)(dominio))
        return RedirectResponse(f"/clientes/{dominio}", status_code=303)

    def escanear_real(dominio: str):
        from auditoria.escaneo.contexto import Contexto
        from auditoria.escaneo.fuentes import ClienteWebReal, FuenteCrtSh, FuenteInternetDB, FuenteRDAP
        from auditoria.escaneo.orquestador import escanear_dominio
        from auditoria.escaneo.resolutor import ResolutorDNS

        ctx = Contexto(resolutor=ResolutorDNS(), web=ClienteWebReal(), ct=FuenteCrtSh(), rdap=FuenteRDAP(),
                       exposicion=FuenteInternetDB())
        return escanear_dominio(dominio, ctx, catalogo)

    @app.post("/clientes/{dominio}/demo/{conector}")
    def demo(dominio: str, conector: str):
        exigir(dominio)
        if conector == "m365":
            from auditoria.conectores import evidencias_m365
            from auditoria.conectores.demo import ClienteDefenderDemo, ClienteGraphDemo
            from auditoria.conectores.m365 import evaluar_m365

            graph = ClienteGraphDemo("premium")
            hallazgos, _ = evaluar_m365(graph, catalogo)
            crudo = evidencias_m365.recoger(graph, ClienteDefenderDemo())
            crudo["demostracion"] = True
            evidencias_m365.guardar(crudo, almacen.ruta(dominio, "m365.crudo.json"))
            hallazgos += evidencias_m365.evaluar_crudo(crudo, catalogo)
        elif conector == "google":
            from auditoria.conectores.demo import ClienteGoogleDemo
            from auditoria.conectores.workspace import evaluar_workspace

            hallazgos, _ = evaluar_workspace(ClienteGoogleDemo(), catalogo)
        elif conector == "azure":
            from auditoria.conectores.azure import evaluar_azure
            from auditoria.conectores.demo import ClienteAzureDemo

            hallazgos, _ = evaluar_azure(ClienteAzureDemo(), catalogo)
        elif conector == "filtraciones":
            from auditoria.escaneo.filtraciones import ClienteHibpDemo, hallazgo

            hallazgos = [hallazgo(ClienteHibpDemo(), dominio, catalogo, demostracion=True)]
        else:
            raise HTTPException(404)
        almacen.guardar_hallazgos(dominio, conector, hallazgos)
        return RedirectResponse(f"/clientes/{dominio}", status_code=303)

    @app.post("/clientes/{dominio}/ajuste")
    def ajuste(dominio: str, control: str = Form(...), estado: str = Form(...), nota: str = Form(""),
               consultor: str = Form(...)):
        exigir(dominio)
        if control not in catalogo or not consultor.strip():
            raise HTTPException(400, "Falta el control o el nombre del consultor")
        sesion = almacen.sesion(dominio)
        sesion.revision = sesion.revision or revision_vacia()
        ajustar(sesion.revision, control, Estado(estado), nota, consultor)
        sesion.guardar()
        return RedirectResponse(f"/clientes/{dominio}#{control}", status_code=303)

    @app.post("/clientes/{dominio}/prueba")
    def revisar_prueba(dominio: str, control: str = Form(...), fichero: str = Form(...), estado: str = Form(...),
                       observado: str = Form("")):
        """El consultor revisa a mano una prueba que subió el cliente."""
        exigir(dominio)
        ruta = almacen.fichero(dominio, fichero)
        if ruta is None or control not in catalogo:
            raise HTTPException(404)
        sesion = almacen.sesion(dominio)
        entrada = sesion.controles.get(control, {})
        entrada["pruebas"] = [p for p in entrada.get("pruebas", []) if p.get("guardado") != ruta.name]
        veredicto = Veredicto(pertinente=estado != "no_concluyente", estado=estado,
                              observado=observado or "Sin descripción.", motivo="Revisada por el consultor.")
        aplicar_veredicto(sesion, catalogo[control], leer_prueba(ruta), veredicto, "el consultor")
        sesion.controles[control]["pruebas"][-1]["guardado"] = ruta.name
        sesion.guardar()
        return RedirectResponse(f"/clientes/{dominio}#{control}", status_code=303)

    @app.get("/clientes/{dominio}/pruebas/{nombre}")
    def ver_fichero(dominio: str, nombre: str):
        exigir(dominio)
        ruta = almacen.fichero(dominio, nombre)
        if ruta is None:
            raise HTTPException(404)
        # Lo sube el cliente: solo se muestran imágenes y PDF, y aislados. Un .html o .svg se descarga, para que
        # no pueda ejecutar código con los permisos del panel.
        tipo = TIPOS_EN_LINEA.get(ruta.suffix.lower())
        cabeceras = {"Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"}
        contenido = cifrado.leer_bytes(ruta)  # se descifra en memoria; en disco sigue cifrado
        nombre = re.sub(r"[^\w.-]", "_", ruta.name)
        disposicion = "inline" if tipo else "attachment"
        return Response(contenido, media_type=tipo or "application/octet-stream",
                        headers={**cabeceras, "Content-Disposition": f'{disposicion}; filename="{nombre}"'})

    @app.post("/clientes/{dominio}/firmar")
    def firmar_cliente(dominio: str, consultor: str = Form(...)):
        exigir(dominio)
        sesion, _, hallazgos = estado_cliente(dominio)
        if _sin_revisar(sesion):
            raise HTTPException(400, "Quedan pruebas del cliente sin revisar.")
        sesion.revision = sesion.revision or revision_vacia()
        try:
            firmar(sesion.revision, hallazgos, consultor)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        sesion.guardar()
        return RedirectResponse(f"/clientes/{dominio}/informe", status_code=303)

    @app.get("/clientes/{dominio}/informe", response_class=HTMLResponse)
    def informe(dominio: str):
        return pagina_informe(dominio, "html")

    @app.get("/clientes/{dominio}/resumen", response_class=HTMLResponse)
    def resumen(dominio: str):
        return pagina_informe(dominio, "resumen.html")

    def pagina_informe(dominio: str, sufijo: str):
        from auditoria.cli import _generar_informe

        exigir(dominio)
        sesion, fuentes, _ = estado_cliente(dominio)
        perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
        salida = almacen.ruta(dominio, "md")
        _generar_informe(catalogo, [*fuentes, sesion.hallazgos()], sesion.empresa, dominio, salida, perfil,
                         sesion.revision)
        html = cifrado.leer_texto(almacen.ruta(dominio, sufijo))
        boton = ('<p class="no-imprimir" style="text-align:right"><button onclick="window.print()">Guardar como PDF'
                 '</button> <a href="/clientes/' + dominio + '">Volver</a></p>')
        return html.replace("<body>", "<body>\n" + boton, 1)

    @app.get("/clientes/{dominio}/documento/{tipo}", response_class=HTMLResponse)
    def documento(dominio: str, tipo: str):
        from auditoria import documentos

        exigir(dominio)
        if tipo not in documentos.TIPOS:
            raise HTTPException(404)
        md = documentos.desde_almacen(almacen, catalogo, dominio, tipo, FUENTES)
        cifrado.escribir_texto(almacen.ruta(dominio, f"{tipo}.md"), md)
        html = documentos.a_html(md, f"{documentos.TIPOS[tipo].capitalize()} · {dominio}")
        boton = ('<p class="no-imprimir" style="text-align:right"><button onclick="window.print()">Guardar como PDF'
                 '</button> <a href="/clientes/' + dominio + '">Volver</a></p>')
        return html.replace("<body>", "<body>\n" + boton, 1)

    # ---------------- revisión técnica: recolector, instantánea y agentes

    def ruta_instantanea(dominio: str) -> Path:
        return almacen.ruta(dominio, "instantanea.json")

    def rehacer_instantanea(dominio: str):
        from auditoria.cli import _construir_instantanea

        inst = _construir_instantanea(almacen.carpeta, dominio, almacen.sesion(dominio).empresa,
                                      mostrar=lambda *_: None)
        if inst.recogidas:
            inst.guardar(ruta_instantanea(dominio))
        return inst

    def instantanea(dominio: str):
        from auditoria.instantanea import Instantanea

        ruta = ruta_instantanea(dominio)
        return Instantanea.cargar(ruta) if ruta.exists() else None

    def carpeta_recolector(dominio: str) -> Path:
        almacen.ruta(dominio, "x")  # valida el dominio
        return almacen.carpeta / "recolector" / dominio

    def evaluar_equipos(dominio: str) -> None:
        from auditoria.recolector import vulnerabilidades_red
        from auditoria.recolector.reglas import evaluar_recolector

        carpeta = carpeta_recolector(dominio)
        (carpeta / vulnerabilidades_red.FICHERO).unlink(missing_ok=True)
        inst = rehacer_instantanea(dominio)
        fuente = vulnerabilidades_red.FuenteDemo() if (carpeta / ".demo").exists() else (
            fuente_vulnerabilidades or vulnerabilidades_red.fuente_para(almacen.carpeta, False))
        vulnerabilidades_red.actualizar(inst, carpeta, fuente)
        from auditoria.recolector import vulnerabilidades_software

        (carpeta / vulnerabilidades_software.FICHERO).unlink(missing_ok=True)
        vulnerabilidades_software.actualizar(inst, carpeta, fuente)
        inst.guardar(ruta_instantanea(dominio))
        almacen.guardar_hallazgos(dominio, "recolector", evaluar_recolector(inst, catalogo))

    def revision_tecnica(dominio: str) -> dict:
        from auditoria.agentes.cierre import cargar_para_informe
        from auditoria.instantanea import AGENTES
        from auditoria.recolector.importar import es_de_equipo

        carpeta = carpeta_recolector(dominio)
        equipos = sorted(p.name for p in carpeta.glob("*.json") if es_de_equipo(p)) if carpeta.exists() else []
        inst = instantanea(dominio)
        ruta = almacen.ruta(dominio, "agentes.json")
        datos = json.loads(cifrado.leer_texto(ruta)) if ruta.exists() else None
        agentes, riesgos, peticiones, cierre = [], [], [], None
        if datos:
            resumen = inst.resumen() if inst else {}
            for a in datos.get("agentes", []):
                agentes.append({**a, "titulo": AGENTES.get(a["agente"], (a["agente"],))[0],
                                "texto": TEXTO_AGENTE.get(a["estado"], a["estado"]),
                                "evidencias": sum(resumen.get(a["agente"], {}).values()),
                                "recuento": _recuento(a.get("hallazgos") or [])})
            extra = cargar_para_informe(ruta) or {}
            riesgos = sorted(extra.get("riesgos_agentes", []),
                             key=lambda r: GRAVEDADES.index(r["gravedad"]) if r.get("gravedad") in GRAVEDADES else 9)
            peticiones = extra.get("peticiones", [])
            cierre = datos.get("cierre")
        if inst:
            revelar = inst.revelar
            riesgos = [{**r, "titulo": revelar(r.get("titulo", "")), "descripcion": revelar(r.get("descripcion", ""))}
                       for r in riesgos]
            peticiones = [{**p, "que_falta": revelar(p.get("que_falta", ""))} for p in peticiones]
        return {"equipos": equipos, "demo": (carpeta / ".demo").exists(), "instantanea": inst,
                "evidencias": len(inst.evidencias) if inst else 0, "auditoria": datos, "agentes": agentes,
                "riesgos": riesgos, "peticiones": peticiones, "cierre": cierre}

    @app.post("/clientes/{dominio}/recolector")
    async def subir_recolector(dominio: str, ficheros: list[UploadFile] = File(...)):
        """Ficheros JSON del recolector (uno por equipo). Se validan todos antes de guardar ninguno."""
        from auditoria.recolector.importar import ErrorRecolector, es_resultado_sonda, extraer_zip, leer

        exigir(dominio)
        if len(ficheros) > MAX_FICHEROS:
            raise HTTPException(400, f"Como mucho {MAX_FICHEROS} ficheros a la vez.")
        carpeta = carpeta_recolector(dominio)
        temporal = almacen.carpeta / "recolector" / f".subida-{dominio}"
        shutil.rmtree(temporal, ignore_errors=True)
        temporal.mkdir(parents=True)
        try:
            for f in ficheros:
                datos = await f.read(MAX_SUBIDA + 1)
                nombre = re.sub(r"[^\w.-]", "_", Path(f.filename or "equipo.json").name)[-80:]
                if len(datos) > MAX_SUBIDA:
                    raise HTTPException(400, f"{nombre}: pasa de 30 MB")
                total = sum(r.stat().st_size for r in temporal.iterdir()) + len(datos)
                if total > MAX_TOTAL:
                    raise HTTPException(400, "La subida pasa de 1 GB en total: súbela en varias veces.")
                try:
                    if es_resultado_sonda(Path(nombre)):  # resultado de la sonda (cifrado o no)
                        zip_ = temporal / f".{nombre}"
                        zip_.write_bytes(datos)
                        extraer_zip(zip_, temporal, almacen.carpeta)
                        zip_.unlink()
                        continue
                    ruta = temporal / (nombre if nombre.endswith(".json") else nombre + ".json")
                    ruta.write_bytes(datos)
                    leer(ruta)
                except ErrorRecolector as exc:
                    raise HTTPException(400, str(exc)) from exc
            carpeta.mkdir(parents=True, exist_ok=True)
            (carpeta / ".demo").unlink(missing_ok=True)
            for ruta in temporal.iterdir():
                cifrado.escribir_bytes(carpeta / ruta.name, ruta.read_bytes())
        finally:
            shutil.rmtree(temporal, ignore_errors=True)
        evaluar_equipos(dominio)
        return RedirectResponse(f"/clientes/{dominio}#tecnica", status_code=303)

    @app.post("/clientes/{dominio}/recolector/demo")
    def demo_recolector(dominio: str):
        from auditoria.recolector.importar import ficheros_demo

        exigir(dominio)
        carpeta = carpeta_recolector(dominio)
        shutil.rmtree(carpeta, ignore_errors=True)
        carpeta.mkdir(parents=True)
        for ruta in ficheros_demo():
            shutil.copy2(ruta, carpeta / ruta.name)
        (carpeta / ".demo").write_text("Ficheros de demostración", encoding="utf-8")
        evaluar_equipos(dominio)
        return RedirectResponse(f"/clientes/{dominio}#tecnica", status_code=303)

    @app.post("/clientes/{dominio}/auditar")
    def lanzar_auditoria(dominio: str, con_ia: str = Form("")):
        """Agentes por área sobre una instantánea nueva de todo lo recogido. Con IA solo si la web arrancó con
        clave de la API; si no, cada área se queda con las comprobaciones automáticas."""
        from auditoria.agentes.coordinador import auditar
        from auditoria.agentes.motor import Config
        from auditoria.entrevista.modelo import ErrorModeloFatal

        exigir(dominio)
        inst = rehacer_instantanea(dominio)
        if not inst.recogidas:
            raise HTTPException(400, "No hay nada recogido todavía: lanza el escaneo, un conector o sube los "
                                     "ficheros del recolector.")
        previos = [h for s in FUENTES[:-1] for h in almacen.hallazgos(dominio, s)]
        config = Config.cargar()
        modelo = None
        if con_ia and usar_ia:
            from auditoria.agentes.motor import ModeloClaudeAgente

            modelo = ModeloClaudeAgente()
        try:
            resultado = auditar(inst, catalogo, config, modelo, previos)
            if modelo is not None:
                from auditoria.cli import _cierre_auditoria

                resultado.cierre = _cierre_auditoria(almacen.carpeta, dominio, inst, catalogo, config, previos,
                                                     resultado)
        except ErrorModeloFatal as exc:
            raise HTTPException(502, f"Auditoría detenida: {exc}") from exc
        resultado.guardar(almacen.ruta(dominio, "agentes.json"))
        almacen.guardar_hallazgos(dominio, "auditoria", resultado.hallazgos())
        return RedirectResponse(f"/clientes/{dominio}#tecnica", status_code=303)

    @app.get("/clientes/{dominio}/evidencias/{ident:path}", response_class=HTMLResponse)
    def ver_evidencia(request: Request, dominio: str, ident: str):
        """Una evidencia de la instantánea, con los nombres reales (solo el consultor la ve así)."""
        exigir(dominio)
        inst = instantanea(dominio)
        evidencia = inst.obtener(ident) if inst else None
        if evidencia is None:
            raise HTTPException(404, "Evidencia no encontrada")
        datos = inst.revelar(json.dumps(evidencia.datos, ensure_ascii=False, indent=2))
        citado = [h for h in estado_cliente(dominio)[2].values() if ident in h.evidencia.get("citas", [])]
        return pagina(request, "evidencia.html", dominio=dominio, ev=evidencia, sujeto=inst.revelar(evidencia.sujeto),
                      datos=datos, citado=citado, recogida=next((r for r in inst.recogidas
                                                                 if r.fuente == evidencia.fuente), None))

    @app.get("/clientes/{dominio}/fichas", response_class=HTMLResponse)
    def ver_fichas(request: Request, dominio: str):
        from auditoria import fichas

        exigir(dominio)
        from auditoria import asistente_fichas as asis

        inst = rehacer_instantanea(dominio)
        candidatos = fichas.candidatos(inst)
        conversacion = asis.cargar(asis.ruta(almacen.carpeta, dominio))
        tabla = asis.codigos(candidatos)
        charla = [{"rol": m["rol"], "texto": asis.mostrar(m["texto"], tabla) if m["rol"] == "asistente" else m["texto"]}
                  for m in conversacion["mensajes"][1:]]
        return pagina(request, "fichas.html", dominio=dominio, candidatos=candidatos,
                      propuestas=conversacion["propuestas"], notas=conversacion["notas"], charla=charla,
                      marcadas=fichas.cargar(fichas.ruta(almacen.carpeta, dominio)), tipos=fichas.HOJAS,
                      titulos={"usuarios": "Usuarios: ¿quién es cada cuenta?",
                               "equipos": "Equipos: datos sensibles y equipos que ya no se usan",
                               "compartidos": "Carpetas compartidas: ¿tienen datos sensibles?"})

    @app.post("/clientes/{dominio}/fichas")
    async def guardar_fichas(request: Request, dominio: str):
        from auditoria import fichas

        exigir(dominio)
        formulario = await request.form()
        consultor = str(formulario.get("consultor") or "").strip()
        if not consultor:
            raise HTTPException(400, "Falta el nombre del consultor")
        marcadas = fichas.vacia()
        for clave, valor in formulario.items():
            hoja, _, elemento = str(clave).partition("::")
            if hoja in fichas.HOJAS and valor in fichas.HOJAS[hoja] and elemento:
                marcadas[hoja][elemento[:300]] = valor
        fichas.guardar(fichas.ruta(almacen.carpeta, dominio), marcadas, consultor[:100])
        if carpeta_recolector(dominio).exists():
            evaluar_equipos(dominio)
        else:
            rehacer_instantanea(dominio)
        return RedirectResponse(f"/clientes/{dominio}#tecnica", status_code=303)

    @app.get("/clientes/{dominio}/evidencias", response_class=HTMLResponse)
    def lista_evidencias(request: Request, dominio: str, agente: str = ""):
        from auditoria.instantanea import AGENTES

        exigir(dominio)
        inst = instantanea(dominio)
        evidencias = [e for e in (inst.evidencias if inst else []) if not agente or e.agente == agente]
        # Qué controles se han decidido con cada evidencia y con qué resultado: así se ve qué está bien y qué mal.
        catalogo = cargar_catalogo()
        hallazgos = estado_cliente(dominio)[2]
        usos: dict[str, list] = {}
        for h in hallazgos.values():
            for cita in h.evidencia.get("citas", []) if isinstance(h.evidencia, dict) else []:
                usos.setdefault(cita, []).append(h)
        controles = []
        if agente:
            ids = {c for e in evidencias for c in [h.control_id for h in usos.get(e.id, [])]}
            ids |= {c.id for c in catalogo.values() if _agente(c.area) == agente}
            controles = sorted((hallazgos.get(i) for i in ids if i in hallazgos), key=lambda h: h.control_id)
        return pagina(request, "evidencias.html", dominio=dominio, evidencias=evidencias, agente=agente,
                      AGENTES=AGENTES, revelar=inst.revelar if inst else str, inst=inst, usos=usos,
                      controles=controles, catalogo=catalogo, ICONO=_ICONO_ESTADO)

    # ---------------- portal del cliente

    def dominio_portal(token: str) -> str:
        dominio = almacen.dominio_de(token)
        if not dominio or not almacen.existe(dominio):
            raise HTTPException(404, "Enlace no válido")
        return dominio

    @app.get("/c/{token}", response_class=HTMLResponse)
    def portal(request: Request, token: str):
        dominio = dominio_portal(token)
        sesion, temas, hechos = temas_cliente(dominio)
        siguiente = next((c for c in temas if c.id not in hechos), None)
        return pagina(request, "portal.html", token=token, sesion=sesion, temas=temas, hechos=hechos,
                      peticiones=revision_tecnica(dominio)["peticiones"],
                      control=siguiente, numero=len([c for c in temas if c.id in hechos]) + 1)

    @app.post("/c/{token}/responder")
    def responder(token: str, control: str = Form(...), opcion: str = Form(...),
                  detalle: str = Form("")):
        dominio = dominio_portal(token)
        if control not in catalogo or opcion not in ("1", "2", "3", "4", "0"):
            raise HTTPException(400)
        sesion = almacen.sesion(dominio)
        c = catalogo[control]
        guion = iter([opcion, " ".join(detalle.split())[:1000]])
        resultado = Entrevistador(catalogo, ModeloSinIA(), lambda _: next(guion), lambda _: None)._control(c)
        sesion.controles[control] = {**sesion.controles.get(control, {}), **resultado}
        sesion.guardar()
        return RedirectResponse(f"/c/{token}", status_code=303)

    @app.get("/c/{token}/pruebas", response_class=HTMLResponse)
    def portal_pruebas(request: Request, token: str, aviso: str = ""):
        dominio = dominio_portal(token)
        sesion = almacen.sesion(dominio)
        pedidos = {p["control_id"]: p["que_falta"] for p in revision_tecnica(dominio)["peticiones"]
                   if p.get("control_id") in catalogo}
        con_pruebas = [c for c in catalogo.values() if c.id in pedidos] + [
            c for c in catalogo.values() if c.pruebas_aceptadas and c.id not in pedidos]
        return pagina(request, "pruebas.html", token=token, sesion=sesion, controles=con_pruebas, aviso=aviso,
                      pedidos=pedidos)

    @app.post("/c/{token}/pruebas")
    async def subir(token: str, control: str = Form(...), fichero: UploadFile = File(...)):
        dominio = dominio_portal(token)
        if control not in catalogo:
            raise HTTPException(400)
        datos = await fichero.read(MAX_SUBIDA + 1)
        if len(datos) > MAX_SUBIDA:
            return RedirectResponse(f"/c/{token}/pruebas?aviso=El+fichero+pasa+de+30+MB", status_code=303)
        ruta = almacen.guardar_fichero(dominio, fichero.filename or "prueba", datos)
        try:
            prueba = leer_prueba(ruta)
        except ErrorPrueba as exc:
            ruta.unlink(missing_ok=True)
            return RedirectResponse(f"/c/{token}/pruebas?aviso={exc}", status_code=303)
        sesion = almacen.sesion(dominio)
        if usar_ia:
            from auditoria.entrevista.modelo import ErrorModelo, ErrorModeloFatal, ModeloClaude
            from auditoria.evidencias.evaluador import revisar_con_ia

            try:
                veredicto = revisar_con_ia(ModeloClaude(), catalogo[control], prueba)
                aplicar_veredicto(sesion, catalogo[control], prueba, veredicto, "IA")
                sesion.controles[control]["pruebas"][-1]["guardado"] = ruta.name
                sesion.guardar()
                return RedirectResponse(f"/c/{token}/pruebas?aviso=Recibida+y+revisada", status_code=303)
            except (ErrorModelo, ErrorModeloFatal):
                pass  # queda pendiente para el consultor
        entrada = sesion.controles.setdefault(control, {})
        entrada.setdefault("pruebas", []).append({**prueba.ficha(), "revisor": "pendiente", "guardado": ruta.name})
        sesion.guardar()
        return RedirectResponse(f"/c/{token}/pruebas?aviso=Recibida.+La+revisará+el+consultor", status_code=303)

    # ---------------- portal: repaso de cuentas, equipos y carpetas (con asistente de IA o formulario)

    def candidatos_portal(dominio: str):
        from auditoria import fichas

        inst = instantanea(dominio) or rehacer_instantanea(dominio)
        return fichas.candidatos(inst)

    @app.get("/c/{token}/identificacion", response_class=HTMLResponse)
    def portal_identificacion(request: Request, token: str, aviso: str = ""):
        from auditoria import asistente_fichas as asis
        from auditoria import fichas

        dominio = dominio_portal(token)
        candidatos = candidatos_portal(dominio)
        conversacion = asis.cargar(asis.ruta(almacen.carpeta, dominio))
        tabla = asis.codigos(candidatos)
        charla = [{"rol": m["rol"], "texto": asis.mostrar(m["texto"], tabla) if m["rol"] == "asistente" else m["texto"]}
                  for m in conversacion["mensajes"]]
        return pagina(request, "identificacion.html", token=token, sesion=almacen.sesion(dominio), con_ia=usar_ia,
                      charla=charla, terminado=conversacion["terminado"], candidatos=candidatos,
                      propuestas=conversacion["propuestas"], tipos=fichas.HOJAS, aviso=aviso,
                      hay=any(candidatos.values()))

    @app.post("/c/{token}/identificacion/mensaje")
    def portal_identificacion_mensaje(token: str, texto: str = Form("")):
        from auditoria import asistente_fichas as asis
        from auditoria.entrevista.modelo import ErrorModelo, ErrorModeloFatal, ModeloClaude

        dominio = dominio_portal(token)
        if not usar_ia:
            raise HTTPException(400, "El asistente no está activo")
        candidatos = candidatos_portal(dominio)
        ruta = asis.ruta(almacen.carpeta, dominio)
        conversacion = asis.cargar(ruta)
        primero = not any(m["rol"] == "cliente" for m in conversacion["mensajes"]) and not texto.strip()
        try:
            asis.turno(conversacion, candidatos, None if primero else texto, modelo_asistente or
                       ModeloClaude(modelo=asis.MODELO), almacen.sesion(dominio).empresa)
        except (ErrorModelo, ErrorModeloFatal):
            return RedirectResponse(f"/c/{token}/identificacion?aviso=El+asistente+no+responde+ahora.+Puedes+usar+el+formulario.",
                                    status_code=303)
        asis.guardar(ruta, conversacion)
        return RedirectResponse(f"/c/{token}/identificacion#final", status_code=303)

    @app.post("/c/{token}/identificacion/formulario")
    async def portal_identificacion_formulario(request: Request, token: str):
        from auditoria import asistente_fichas as asis
        from auditoria import fichas

        dominio = dominio_portal(token)
        validas = {h: {x["clave"] for x in lista} for h, lista in candidatos_portal(dominio).items()}
        ruta = asis.ruta(almacen.carpeta, dominio)
        conversacion = asis.cargar(ruta)
        formulario = await request.form()
        for clave, valor in formulario.items():
            hoja, _, elemento = str(clave).partition("::")
            if hoja in fichas.HOJAS and valor in fichas.HOJAS[hoja] and elemento in validas.get(hoja, ()):
                conversacion["propuestas"].setdefault(hoja, {})[elemento] = valor
        asis.guardar(ruta, conversacion)
        return RedirectResponse(f"/c/{token}/identificacion?aviso=Guardado.+El+consultor+lo+revisará.",
                                status_code=303)

    return app


def _sin_revisar(sesion) -> int:
    return sum(1 for e in sesion.controles.values() for p in e.get("pruebas", []) if p.get("revisor") == "pendiente")


def puerto_ocupado(puerto: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", puerto))
        except OSError:
            return True
    return False


def arrancar(carpeta: str = "informes", puerto: int = 8765, usar_ia: bool = False, abrir: str | None = None) -> None:
    """abrir: ruta del panel que se abre en el navegador (p. ej. /clientes/DOMINIO) al arrancar."""
    import threading
    import webbrowser

    url = f"http://127.0.0.1:{puerto}"
    if puerto_ocupado(puerto):
        # Lo normal es que el panel ya esté abierto en otra ventana: se usa ese en vez de fallar.
        print(f"El panel ya está abierto en otra ventana ({url}). Lo abro en el navegador; para pararlo, "
              "pulsa Ctrl+C en esa ventana.")
        if abrir is not None:
            webbrowser.open(url + abrir)
        return
    import uvicorn

    usar_ia = usar_ia and bool(os.environ.get("ANTHROPIC_API_KEY"))
    print(f"AuditorIA en {url}  (Ctrl+C para parar; solo accesible desde este equipo)")
    if abrir is not None:
        threading.Timer(1.5, webbrowser.open, args=(url + abrir,)).start()
    uvicorn.run(crear_app(Path(carpeta), usar_ia=usar_ia), host="127.0.0.1", port=puerto, log_level="warning")
