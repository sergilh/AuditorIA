"""Aplicación web local (FastAPI). Arranque: `auditoria web` (escucha solo en 127.0.0.1).

- Panel del consultor (/): clientes, escaneo, conectores de demostración, revisión de cada control,
  pruebas aportadas, firma e informe imprimible en PDF.
- Portal del cliente (/c/<enlace>): entrevista por formulario (sin IA) y subida de pruebas.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from auditoria.catalogo import AREAS, ORDEN_AREAS, cargar_catalogo
from auditoria.entrevista.entrevistador import Entrevistador, controles_de_entrevista
from auditoria.entrevista.sin_ia import ModeloSinIA, _preguntas
from auditoria.evidencias.evaluador import Veredicto, aplicar_veredicto
from auditoria.evidencias.lector import ErrorPrueba, leer_prueba
from auditoria.informe import combinar_hallazgos
from auditoria.modelos import Estado
from auditoria.perfil import FACTORES, Autorizacion, Perfil
from auditoria.revision import ajustar, aplicar_revision, firma_vigente, firmar, pendientes, revision_vacia
from auditoria.web.almacen import AlmacenLocal

PLANTILLAS = Path(__file__).with_name("plantillas")
MAX_SUBIDA = 30 * 1024 * 1024
TEXTO_ESTADO = {"cumple": "Cumple", "parcial": "Parcial", "no_cumple": "No cumple", "no_aplica": "No aplica",
                "no_evaluado": "Sin evaluar"}


def crear_app(carpeta: Path, usar_ia: bool = False, escanear=None, catalogo=None) -> FastAPI:
    app = FastAPI(title="AuditorIA", docs_url=None, redoc_url=None, openapi_url=None)
    plantillas = Jinja2Templates(directory=str(PLANTILLAS))
    plantillas.env.globals.update(TEXTO_ESTADO=TEXTO_ESTADO, AREAS=AREAS)
    almacen = AlmacenLocal(carpeta)
    catalogo = catalogo or cargar_catalogo()
    app.state.almacen = almacen

    def pagina(request: Request, plantilla: str, **datos):
        return plantillas.TemplateResponse(request, plantilla, datos)

    def exigir(dominio: str):
        if not almacen.existe(dominio):
            raise HTTPException(404, "Cliente no encontrado")

    def estado_cliente(dominio: str):
        sesion = almacen.sesion(dominio)
        fuentes = [almacen.hallazgos(dominio, s) for s in ("escaneo", "m365", "google")]
        hallazgos = aplicar_revision(catalogo, combinar_hallazgos(catalogo, *fuentes, sesion.hallazgos()),
                                     sesion.revision)
        return sesion, fuentes, hallazgos

    def temas_cliente(dominio: str):
        sesion, fuentes, _ = estado_cliente(dominio)
        escaneo, m365, google = fuentes
        verificados = {h.control_id for h in m365 + google if h.estado != Estado.NO_EVALUADO}
        sin_escaneo = {h.control_id for h in escaneo if h.estado == Estado.NO_EVALUADO}
        temas = [c for c in controles_de_entrevista(catalogo, None, sin_escaneo) if c.id not in verificados]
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
                      firma=firma_vigente(sesion.revision, hallazgos), fuentes={
                          "escaneo": bool(fuentes[0]), "m365": bool(fuentes[1]), "google": bool(fuentes[2])},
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
            from auditoria.conectores.demo import ClienteGraphDemo
            from auditoria.conectores.m365 import evaluar_m365

            hallazgos, _ = evaluar_m365(ClienteGraphDemo("premium"), catalogo)
        elif conector == "google":
            from auditoria.conectores.demo import ClienteGoogleDemo
            from auditoria.conectores.workspace import evaluar_workspace

            hallazgos, _ = evaluar_workspace(ClienteGoogleDemo(), catalogo)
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
        return FileResponse(ruta)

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
        from auditoria.cli import _generar_informe

        exigir(dominio)
        sesion, fuentes, _ = estado_cliente(dominio)
        perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
        salida = almacen.ruta(dominio, "md")
        _generar_informe(catalogo, [*fuentes, sesion.hallazgos()], sesion.empresa, dominio, salida, perfil,
                         sesion.revision)
        html = salida.with_suffix(".html").read_text(encoding="utf-8")
        boton = ('<p class="no-imprimir" style="text-align:right"><button onclick="window.print()">Guardar como PDF'
                 '</button> <a href="/clientes/' + dominio + '">Volver</a></p>')
        return html.replace("<body>", "<body>\n" + boton, 1)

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
                      control=siguiente, preguntas=_preguntas({"preguntas_de_referencia": siguiente.preguntas})
                      if siguiente else [], numero=len([c for c in temas if c.id in hechos]) + 1)

    @app.post("/c/{token}/responder")
    def responder(token: str, control: str = Form(...), opcion: str = Form(...),
                  respuestas: list[str] = Form([])):
        dominio = dominio_portal(token)
        if control not in catalogo or opcion not in ("1", "2", "3", "4", "0"):
            raise HTTPException(400)
        sesion = almacen.sesion(dominio)
        c = catalogo[control]
        n = len(_preguntas({"preguntas_de_referencia": c.preguntas}))
        guion = iter([(r.strip() or "sin respuesta") for r in (respuestas + [""] * n)[:n]] + [opcion])
        resultado = Entrevistador(catalogo, ModeloSinIA(), lambda _: next(guion), lambda _: None)._control(c)
        sesion.controles[control] = {**sesion.controles.get(control, {}), **resultado}
        sesion.guardar()
        return RedirectResponse(f"/c/{token}", status_code=303)

    @app.get("/c/{token}/pruebas", response_class=HTMLResponse)
    def portal_pruebas(request: Request, token: str, aviso: str = ""):
        dominio = dominio_portal(token)
        sesion = almacen.sesion(dominio)
        con_pruebas = [c for c in catalogo.values() if c.pruebas_aceptadas]
        return pagina(request, "pruebas.html", token=token, sesion=sesion, controles=con_pruebas, aviso=aviso)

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

    return app


def _sin_revisar(sesion) -> int:
    return sum(1 for e in sesion.controles.values() for p in e.get("pruebas", []) if p.get("revisor") == "pendiente")


def arrancar(carpeta: str = "informes", puerto: int = 8765, usar_ia: bool = False) -> None:
    import uvicorn

    usar_ia = usar_ia and bool(os.environ.get("ANTHROPIC_API_KEY"))
    print(f"AuditorIA en http://127.0.0.1:{puerto}  (Ctrl+C para parar; solo accesible desde este equipo)")
    uvicorn.run(crear_app(Path(carpeta), usar_ia=usar_ia), host="127.0.0.1", port=puerto, log_level="warning")
