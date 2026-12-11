"""Línea de comandos: catalogo, escanear, m365, google, alta, entrevistar, prueba, politica, informe, diagnosticar,
instantanea, recolector y auditar."""

from __future__ import annotations

import argparse
import json
import sys

from auditoria import cifrado
from auditoria.catalogo import cargar_catalogo
from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.fuentes import ClienteWebReal, FuenteCrtSh, FuenteInternetDB, FuenteRDAP
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.escaneo.resolutor import ResolutorDNS
from auditoria.modelos import Estado

_ICONO = {
    Estado.CUMPLE: "OK ",
    Estado.PARCIAL: "~~ ",
    Estado.NO_CUMPLE: "XX ",
    Estado.NO_EVALUADO: "?? ",
    Estado.NO_APLICA: "-- ",
}


def _cmd_catalogo(_args) -> int:
    catalogo = cargar_catalogo()
    por_area: dict[str, int] = {}
    for c in catalogo.values():
        por_area[c.area] = por_area.get(c.area, 0) + 1
    print(f"Catálogo válido: {len(catalogo)} controles")
    for area, n in sorted(por_area.items()):
        print(f"  {area:<12} {n}")
    return 0


def _cmd_escanear(args) -> int:
    catalogo = cargar_catalogo()
    try:
        ctx = Contexto(
            resolutor=ResolutorDNS(),
            web=None if args.sin_web else ClienteWebReal(),
            ct=None if args.sin_subdominios else FuenteCrtSh(),
            rdap=FuenteRDAP(),
            exposicion=None if args.sin_exposicion else FuenteInternetDB(),
        )
        hallazgos = escanear_dominio(args.dominio, ctx, catalogo)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    datos = json.dumps([h.model_dump(mode="json") for h in hallazgos], ensure_ascii=False, indent=2)
    if args.salida:
        from pathlib import Path

        ruta = Path(args.salida)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        cifrado.escribir_texto(ruta, datos)
        print(f"Resultado guardado en {ruta}")
    if args.json:
        print(datos)
        return 0
    for h in hallazgos:
        control = catalogo[h.control_id]
        print(f"{_ICONO[h.estado]}{h.control_id}  {control.titulo}")
        etiqueta = f"  [severidad: {h.severidad.value}]" if h.estado in (Estado.NO_CUMPLE, Estado.PARCIAL) else ""
        print(f"     {h.resumen}{etiqueta}")
        for d in h.detalles[:8]:
            print(f"     - {d}")
    if not args.salida:
        from pathlib import Path

        from auditoria.escaneo.correo_dns import normalizar_dominio

        dominio = normalizar_dominio(args.dominio)
        base = Path(args.carpeta)
        _guardar_hallazgos(base / f"{dominio}.escaneo.json", hallazgos)
        _actualizar_informe(base, dominio)
    return 0


def _cmd_entrevistar(args) -> int:
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Entrevistador, Sesion
    from auditoria.entrevista.modelo import ModeloClaude

    catalogo = cargar_catalogo()
    ruta = Path(args.sesion)
    sesion = Sesion.abrir(ruta, args.empresa or _empresa_de_sesion(ruta))
    extra = {}
    if args.sin_ia:
        from auditoria.entrevista.sin_ia import AVISO_SIN_IA, ModeloSinIA

        modelo = ModeloSinIA()
        extra["aviso"] = AVISO_SIN_IA
    else:
        try:
            modelo = ModeloClaude(modelo=args.modelo)
        except ImportError:
            print("Falta el paquete anthropic: python -m pip install -e .", file=sys.stderr)
            return 2
    areas = args.areas.split(",") if args.areas else None
    omitir, incluir = set(), set()
    base, dominio = _cliente_de_sesion(ruta)
    if dominio and not args.todas:
        omitir, incluir = _temas_resueltos(base, dominio, sesion)
    Entrevistador(catalogo, modelo, preguntar=input, mostrar=print, **extra).entrevistar(sesion, areas, omitir,
                                                                                        incluir)

    print(f"\nResultado guardado en {ruta}")
    for h in sesion.hallazgos():
        print(f"{_ICONO[h.estado]}{h.control_id}  {catalogo[h.control_id].titulo}: {h.resumen}")
    _tras_sesion(ruta)
    return 0


def _leer_json(ruta) -> object:
    """Lee JSON en UTF-8 o UTF-16 (PowerShell guarda en UTF-16 al redirigir con >)."""
    crudo = cifrado.leer_bytes(ruta)
    if crudo[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return json.loads(crudo.decode("utf-16"))
    return json.loads(crudo.decode("utf-8-sig"))


def _generar_informe(catalogo, fuentes, empresa, dominio, salida, perfil=None, revision=None, anterior=None,
                     agentes=None):
    """Combina hallazgos, aplica la revisión del consultor, calcula riesgos y plan, y escribe el informe.

    Guarda también una instantánea de los hallazgos finales (.hallazgos.json) para compararla el año siguiente.
    Si junto al informe hay un DOMINIO.agentes.json (auditoría con agentes), se usan su resumen y sus riesgos.
    """
    from pathlib import Path

    from auditoria.agentes.cierre import cargar_para_informe

    if agentes is None and dominio:
        agentes = cargar_para_informe(Path(salida).parent / f"{dominio}.agentes.json")

    from auditoria.html import markdown_a_html
    from auditoria.informe import DatosInforme, combinar_hallazgos, generar_informe
    from auditoria.revision import aplicar_revision, comparar, firma_vigente, instantanea
    from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion

    from auditoria.legal import no_aplican

    hallazgos = aplicar_revision(catalogo, combinar_hallazgos(catalogo, *fuentes, no_aplican(catalogo, perfil)),
                                 revision)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos, perfil)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos, basico_primero=not (perfil and perfil.es_mediana()))
    nombre = empresa or dominio or "Empresa"
    evolucion = comparar(catalogo, anterior, hallazgos) if anterior else None
    firma = firma_vigente(revision, hallazgos)
    texto = generar_informe(DatosInforme(nombre, dominio, catalogo, hallazgos, riesgos, acciones, perfil=perfil,
                                         firma=firma, evolucion=evolucion, agentes=agentes))
    salida = Path(salida).with_suffix(".md")
    salida.parent.mkdir(parents=True, exist_ok=True)
    cifrado.escribir_texto(salida, texto)
    pagina = salida.with_suffix(".html")
    cifrado.escribir_texto(pagina, markdown_a_html(texto, f"Diagnóstico de ciberseguridad: {nombre}"))
    from auditoria.resumen import generar_resumen

    resumen = generar_resumen(DatosInforme(nombre, dominio, catalogo, hallazgos, riesgos, acciones, perfil=perfil,
                                           firma=firma, agentes=agentes))
    ruta_resumen = salida.with_name(salida.stem + ".resumen.md")
    cifrado.escribir_texto(ruta_resumen, resumen)
    cifrado.escribir_texto(ruta_resumen.with_suffix(".html"),
                           markdown_a_html(resumen, f"Resumen para dirección: {nombre}", documento_corto=True,
                                           cabecera_compacta=True))
    cifrado.escribir_texto(salida.with_suffix(".hallazgos.json"),
                           json.dumps(instantanea(hallazgos), ensure_ascii=False, indent=2))
    abrir = ("cifrado: ábrelo en el panel o sácalo con `auditoria descifrar`" if cifrado.activo()
             else "ábrelo con doble clic")
    print(f"Informe guardado en {pagina} ({abrir}) y en {salida}"
          f"{' · FIRMADO' if firma else ' · borrador'}")
    print(f"Resumen para dirección (2 páginas) en {ruta_resumen.with_suffix('.html')}")
    for r in riesgos[:3]:
        print(f"  Riesgo {r.nivel_texto:<8} {r.nivel:>2}/25  {r.escenario.nombre}")
    print(f"  Acciones: {sum(a.plazo_dias == 30 for a in acciones)} a 30 días, "
          f"{sum(a.plazo_dias == 90 for a in acciones)} a 90, {sum(a.plazo_dias == 180 for a in acciones)} a 180")
    return hallazgos


def _cmd_informe(args) -> int:
    from pathlib import Path

    from auditoria.modelos import Hallazgo

    if args.cliente and not (args.escaneo or args.sesion or args.m365 or args.google or args.recolector
                             or args.agentes):
        anterior = _leer_json(Path(args.anterior)) if args.anterior else None
        if _actualizar_informe(Path(args.carpeta), args.cliente, args.empresa, anterior) is None:
            print(f"No hay nada recogido de {args.cliente} en {args.carpeta}.", file=sys.stderr)
            return 2
        return 0
    if not (args.escaneo or args.sesion or args.m365 or args.google or args.recolector or args.agentes):
        print("Indica el dominio del cliente (informe DOMINIO) o al menos --escaneo, --m365, --google, "
              "--recolector, --agentes o --sesion.", file=sys.stderr)
        return 2
    catalogo = cargar_catalogo()
    from auditoria.perfil import Perfil

    fuentes, empresa, dominio, perfil, revision, anterior = [], args.empresa, args.dominio, None, None, None
    try:
        if args.anterior:
            anterior = _leer_json(Path(args.anterior))
        if args.escaneo:
            datos = _leer_json(Path(args.escaneo))
            escaneo = [Hallazgo.model_validate(h) for h in datos]
            fuentes.append(escaneo)
            dominio = dominio or next((h.evidencia.get("dominio") for h in escaneo if h.evidencia.get("dominio")), None)
        for conector in (args.m365, args.google, args.recolector, args.agentes):
            if conector:
                fuentes.append([Hallazgo.model_validate(h) for h in _leer_json(Path(conector))])
        if args.sesion:
            sesion = _leer_json(Path(args.sesion))
            fuentes.append([Hallazgo.model_validate(c["hallazgo"]) for c in sesion["controles"].values()
                            if "hallazgo" in c])
            empresa = empresa or sesion.get("empresa")
            perfil = Perfil.model_validate(sesion["perfil"]) if sesion.get("perfil") else None
            revision = sesion.get("revision")
    except (OSError, ValueError, KeyError) as exc:
        print(f"No se pudo leer la entrada: {exc}", file=sys.stderr)
        return 2
    agentes = None
    if args.agentes:
        from auditoria.agentes.cierre import cargar_para_informe

        agentes = cargar_para_informe(Path(str(args.agentes).replace(".auditoria.json", ".agentes.json")))
    _generar_informe(catalogo, fuentes, empresa, dominio, args.salida, perfil, revision, anterior, agentes)
    return 0


# Lo que cada paso deja en la carpeta del cliente (DOMINIO.<sufijo>.json). El informe del cliente es uno solo,
# DOMINIO.html, y se rehace con todo lo que haya cada vez que se añade algo.
FUENTES_CLIENTE = ("escaneo", "filtraciones", "m365", "azure", "google", "recolector", "auditoria")


def _fuentes_cliente(base, dominio):
    """Hallazgos guardados de un cliente y su sesión (entrevista, perfil, revisión), si la hay."""
    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.modelos import Hallazgo

    fuentes = []
    for sufijo in FUENTES_CLIENTE:
        ruta = base / f"{dominio}.{sufijo}.json"
        if ruta.exists():
            fuentes.append([Hallazgo.model_validate(h) for h in _leer_json(ruta)])
    ruta_sesion = base / f"{dominio}.sesion.json"
    sesion = Sesion.abrir(ruta_sesion, dominio) if ruta_sesion.exists() else None
    return fuentes, sesion


def _temas_resueltos(base, dominio, sesion=None):
    """Qué no hace falta preguntar en la entrevista y qué sí, con lo ya recogido del cliente.

    omitir: lo ya comprobado por la herramienta (verificado) y lo que el perfil deja fuera de alcance.
    incluir: lo que el escaneo externo no pudo comprobar y se puede preguntar."""
    from pathlib import Path

    from auditoria.entrevista.entrevistador import resueltos_sin_preguntar
    from auditoria.legal import no_aplican
    from auditoria.modelos import Hallazgo
    from auditoria.perfil import Perfil

    base = Path(base)
    automaticos, incluir = [], set()
    for sufijo in FUENTES_CLIENTE:
        ruta = base / f"{dominio}.{sufijo}.json"
        if not ruta.exists():
            continue
        try:
            hallazgos = [Hallazgo.model_validate(h) for h in _leer_json(ruta)]
        except (OSError, ValueError):
            continue  # si no se puede leer, se pregunta: nunca se omite sin datos
        automaticos.append(hallazgos)
        if sufijo == "escaneo":
            incluir = {h.control_id for h in hallazgos if h.estado == Estado.NO_EVALUADO}
    perfil = Perfil.model_validate(sesion.perfil) if sesion is not None and sesion.perfil else None
    return resueltos_sin_preguntar(automaticos, no_aplican(cargar_catalogo(), perfil)), incluir


def _empresa_guardada(base, dominio) -> str:
    ruta = base / f"{dominio}.instantanea.json"
    if ruta.exists():
        try:
            return _leer_json(ruta).get("empresa") or ""
        except (OSError, ValueError, AttributeError):
            return ""
    return ""


def _actualizar_informe(base, dominio, empresa=None, anterior=None):
    """Rehace el informe único del cliente (DOMINIO.md y .html) con todo lo recogido hasta ahora."""
    from pathlib import Path

    from auditoria.perfil import Perfil

    base = Path(base)
    from auditoria.conservacion import purgado

    if purgado(base, dominio):
        print(f"Los datos en bruto de {dominio} ya se borraron tras la entrega: el informe entregado no se rehace.")
        return None
    try:
        fuentes, sesion = _fuentes_cliente(base, dominio)
    except (OSError, ValueError) as exc:
        print(f"No se pudo actualizar el informe: {exc}", file=sys.stderr)
        return None
    perfil = revision = None
    if sesion is not None:
        fuentes.append(sesion.hallazgos())
        perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
        revision = sesion.revision
        if sesion.empresa and sesion.empresa != dominio:
            empresa = empresa or sesion.empresa
    if not fuentes:
        return None
    empresa = empresa or _empresa_guardada(base, dominio) or dominio
    print("\nInforme del cliente actualizado con todo lo recogido:")
    return _generar_informe(cargar_catalogo(), fuentes, empresa, dominio, base / f"{dominio}.md", perfil, revision,
                            anterior)


def _cliente_de_sesion(ruta):
    """Si la sesión es la del cliente en su carpeta (DOMINIO.sesion.json), su carpeta y dominio."""
    from pathlib import Path

    ruta = Path(ruta)
    if ruta.name.endswith(".sesion.json"):
        return ruta.parent, ruta.name[: -len(".sesion.json")]
    return None, None


def _tras_sesion(ruta) -> None:
    """Tras cambiar la sesión del cliente (entrevista, alta, pruebas), rehace su informe."""
    base, dominio = _cliente_de_sesion(ruta)
    if dominio:
        _actualizar_informe(base, dominio)


def _diagnostico_guardado(carpeta, dominio):
    """Fuentes, sesión y perfil de un diagnóstico hecho con `diagnosticar` en esa carpeta."""
    from pathlib import Path

    from auditoria.perfil import Perfil

    base = Path(carpeta)
    ruta_sesion = base / f"{dominio}.sesion.json"
    if not ruta_sesion.exists():
        raise ValueError(f"No hay diagnóstico de {dominio} en {base} (falta {ruta_sesion.name}).")
    fuentes, sesion = _fuentes_cliente(base, dominio)
    fuentes.append(sesion.hallazgos())
    perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
    from auditoria.legal import no_aplican

    fuentes.append(no_aplican(cargar_catalogo(), perfil))  # igual que en el informe, para que la firma cuadre
    return base, sesion, fuentes, perfil


def _cmd_revisar(args) -> int:
    from auditoria.informe import combinar_hallazgos
    from auditoria.revision import ajustar, aplicar_revision, pendientes, revision_vacia

    catalogo = cargar_catalogo()
    try:
        base, sesion, fuentes, perfil = _diagnostico_guardado(args.carpeta, args.dominio)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    sesion.revision = sesion.revision or revision_vacia()
    if args.control:
        cid = args.control.upper()
        if cid not in catalogo or not args.estado or not args.consultor:
            print("Indica un control del catálogo, --estado y --consultor.", file=sys.stderr)
            return 2
        ajustar(sesion.revision, cid, Estado(args.estado), args.nota or "", args.consultor)
        sesion.guardar()
        print(f"{cid} fijado en «{args.estado}». La firma anterior, si la había, queda anulada.")
        _actualizar_informe(base, args.dominio)
    hallazgos = aplicar_revision(catalogo, combinar_hallazgos(catalogo, *fuentes), sesion.revision)
    faltan = pendientes(hallazgos)
    if faltan:
        print("Revisado por IA y pendiente de confirmar:")
        for cid in faltan:
            h = hallazgos[cid]
            print(f"  {_ICONO[h.estado]}{cid}  {catalogo[cid].titulo}: {h.resumen}")
        print("Confírmalo o corrígelo con: revisar DOMINIO --control ID --estado ESTADO --consultor NOMBRE")
    else:
        print("No queda nada revisado por IA sin confirmar. Puedes firmar con: firmar DOMINIO --consultor NOMBRE")
    for cid, a in sesion.revision["ajustes"].items():
        print(f"  Ajuste {cid}: {a['estado']} por {a['consultor']} ({a['fecha'][:10]}) {a['nota']}")
    return 0


def _cmd_firmar(args) -> int:
    from auditoria.informe import combinar_hallazgos
    from auditoria.revision import aplicar_revision, firmar, revision_vacia

    catalogo = cargar_catalogo()
    try:
        base, sesion, fuentes, perfil = _diagnostico_guardado(args.carpeta, args.dominio)
        sesion.revision = sesion.revision or revision_vacia()
        hallazgos = aplicar_revision(catalogo, combinar_hallazgos(catalogo, *fuentes), sesion.revision)
        firma = firmar(sesion.revision, hallazgos, args.consultor)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    sesion.guardar()
    print(f"Firmado por {firma['consultor']} el {firma['fecha'][:10]}.")
    from pathlib import Path

    anterior = _leer_json(Path(args.anterior)) if args.anterior else None
    _generar_informe(catalogo, fuentes, sesion.empresa, args.dominio, base / f"{args.dominio}.md", perfil,
                     sesion.revision, anterior)
    return 0


def _ejecutar_m365(args, catalogo, ruta_crudo=None):
    """Lee Microsoft 365 del cliente. El secreto se toma de la variable de entorno, nunca de la línea de órdenes.

    Con `ruta_crudo`, guarda también los datos en bruto para los agentes (y Defender, si se pidió).
    """
    import os

    from auditoria.conectores.graph import ClienteDefenderReal, ClienteGraphReal
    from auditoria.conectores.m365 import evaluar_m365

    defender = None
    if getattr(args, "m365_demo", None):
        from auditoria.conectores.demo import ClienteDefenderDemo, ClienteGraphDemo

        print(f"    (DEMOSTRACIÓN: empresa ficticia con licencia {args.m365_demo}, no es un tenant real)")
        graph = ClienteGraphDemo(args.m365_demo)
        if args.m365_demo == "premium":
            defender = ClienteDefenderDemo()
    else:
        client_id = args.m365_app or os.environ.get("AUDITORIA_M365_APP")
        secreto = os.environ.get("AUDITORIA_M365_SECRETO")
        if not client_id or not secreto:
            raise SystemExit("Faltan AUDITORIA_M365_APP (o --m365-app) y AUDITORIA_M365_SECRETO. Ver docs/m365.md.")
        graph = ClienteGraphReal(args.m365_tenant, client_id, secreto)
        if getattr(args, "defender", False):
            defender = ClienteDefenderReal(args.m365_tenant, client_id, secreto)
    hallazgos, faltan = evaluar_m365(graph, catalogo)
    if ruta_crudo is not None:
        from auditoria.conectores import evidencias_m365

        crudo = evidencias_m365.recoger(graph, defender)
        crudo["demostracion"] = bool(getattr(args, "m365_demo", None))
        evidencias_m365.guardar(crudo, ruta_crudo)
        hallazgos += evidencias_m365.evaluar_crudo(crudo, catalogo)
        faltan = {**faltan, **crudo["faltan"]}
    _mostrar_conector(hallazgos, faltan)
    return hallazgos


def _mostrar_conector(hallazgos, faltan) -> None:
    for h in hallazgos:
        print(f"    {_ICONO[h.estado]}{h.control_id}  {h.resumen}")
        for d in h.detalles[:3]:
            print(f"         - {d}")
    for motivo in sorted(set(faltan.values())):
        print(f"    (no se pudo leer: {motivo})")


def _ejecutar_google(args, catalogo):
    """Lee Google Workspace del cliente con la cuenta de servicio de AuditorIA (fichero de clave fuera del repo)."""
    import os

    from auditoria.conectores.workspace import evaluar_workspace

    if getattr(args, "google_demo", False):
        from auditoria.conectores.demo import ClienteGoogleDemo

        print("    (DEMOSTRACIÓN: empresa ficticia con Google Workspace, no es un dominio real)")
        cliente = ClienteGoogleDemo()
    else:
        from auditoria.conectores.google import ClienteGoogleReal

        clave = os.environ.get("AUDITORIA_GOOGLE_CLAVE")
        if not clave:
            raise SystemExit("Falta AUDITORIA_GOOGLE_CLAVE (ruta del fichero de clave de la cuenta de servicio). "
                             "Ver docs/google.md.")
        cliente = ClienteGoogleReal(clave, args.google_admin)
    hallazgos, faltan = evaluar_workspace(cliente, catalogo)
    _mostrar_conector(hallazgos, faltan)
    return hallazgos


def _guardar_hallazgos(ruta, hallazgos) -> None:
    from pathlib import Path

    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    cifrado.escribir_texto(ruta, json.dumps([h.model_dump(mode="json") for h in hallazgos], ensure_ascii=False,
                                            indent=2))


def _autorizado(carpeta, dominio, que: str) -> bool:
    """Sin autorización firmada registrada en el alta no se accede a ningún sistema real del cliente."""
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.perfil import Perfil

    if not dominio:
        print(f"Para leer {que} real hace falta --dominio, para comprobar que el cliente firmó la autorización.",
              file=sys.stderr)
        return False
    ruta = Path(carpeta) / f"{dominio}.sesion.json"
    perfil = None
    if ruta.exists():
        sesion = Sesion.abrir(ruta, dominio)
        perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
    if perfil and perfil.autorizacion.firmada:
        if not cifrado.activo():
            print("AVISO: son datos reales de un cliente y AUDITORIA_CLAVE_DATOS no está definida, así que se "
                  "guardarán sin cifrar. Ver docs/seguridad.md.", file=sys.stderr)
        return True
    print(f"No consta autorización firmada de {dominio}: no se accede a {que}. Regístrala antes con "
          f"`auditoria alta --sesion {ruta} --dominio {dominio}`.", file=sys.stderr)
    return False


def _dominio_cliente(texto):
    """Dominio validado (también evita rutas raras al guardar en la carpeta del cliente)."""
    from auditoria.escaneo.correo_dns import normalizar_dominio

    if not texto:
        return None
    try:
        return normalizar_dominio(texto)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(2) from exc


def _cmd_google(args) -> int:
    import os
    from pathlib import Path

    if args.delegacion:
        from auditoria.conectores.google import instrucciones_delegacion

        clave = os.environ.get("AUDITORIA_GOOGLE_CLAVE")
        if not clave:
            print("Falta AUDITORIA_GOOGLE_CLAVE (ruta del fichero de clave de la cuenta de servicio).", file=sys.stderr)
            return 2
        from pathlib import Path

        client_id = _leer_json(Path(clave)).get("client_id")
        print("El superadministrador de Google Workspace del cliente debe ir a admin.google.com > Seguridad > "
              "Acceso y control de datos > Controles de API > Delegación en todo el dominio > Añadir, y pegar:")
        print(instrucciones_delegacion(client_id))
        return 0
    if not args.google_admin and not args.google_demo:
        print("Indica --google-admin (cuenta de administrador del cliente) o --demo.", file=sys.stderr)
        return 2
    args.dominio = _dominio_cliente(args.dominio)
    if args.google_admin and not args.google_demo and not _autorizado(args.carpeta, args.dominio,
                                                                       "Google Workspace"):
        return 2
    catalogo = cargar_catalogo()
    print(f"Leyendo Google Workspace de {args.google_admin or 'la empresa de demostración'}...")
    hallazgos = _ejecutar_google(args, catalogo)
    salida = args.salida or (Path(args.carpeta) / f"{args.dominio}.google.json" if args.dominio else None)
    if salida:
        _guardar_hallazgos(salida, hallazgos)
        print(f"Resultado guardado en {salida}")
    if args.dominio and not args.salida:
        _actualizar_informe(Path(args.carpeta), args.dominio)
    return 0


def _cmd_m365(args) -> int:
    import os
    from pathlib import Path

    from auditoria.conectores.graph import url_consentimiento

    if not args.m365_tenant and not args.m365_demo:
        print("Indica --m365-tenant (tenant real) o --demo.", file=sys.stderr)
        return 2
    if args.consentimiento:
        client_id = args.m365_app or os.environ.get("AUDITORIA_M365_APP")
        if not client_id:
            print("Indica --m365-app o la variable AUDITORIA_M365_APP.", file=sys.stderr)
            return 2
        print("Envía este enlace al administrador de Microsoft 365 del cliente para que conceda acceso de solo lectura:")
        print(url_consentimiento(args.m365_tenant, client_id))
        return 0
    args.dominio = _dominio_cliente(args.dominio)
    if not args.m365_demo and not _autorizado(args.carpeta, args.dominio, "Microsoft 365"):
        return 2
    catalogo = cargar_catalogo()
    print(f"Leyendo Microsoft 365 de {args.m365_tenant or 'la empresa de demostración'}...")
    from pathlib import Path

    salida = args.salida or (Path(args.carpeta) / f"{args.dominio}.m365.json" if args.dominio else None)
    crudo = Path(salida).with_suffix(".crudo.json") if salida else None
    hallazgos = _ejecutar_m365(args, catalogo, crudo)
    if salida:
        _guardar_hallazgos(salida, hallazgos)
        print(f"Resultado guardado en {salida} (datos para los agentes en {crudo})")
    if args.dominio and not args.salida:
        _actualizar_informe(Path(args.carpeta), args.dominio)
    return 0


def _cmd_azure(args) -> int:
    """Lee Azure del cliente (rol Lector) con la misma aplicación que Microsoft 365."""
    import os
    from pathlib import Path

    from auditoria.conectores.azure import ClienteAzureReal, evaluar_azure

    args.dominio = _dominio_cliente(args.dominio)
    catalogo = cargar_catalogo()
    if args.demo:
        from auditoria.conectores.demo import ClienteAzureDemo

        print("Leyendo Azure de la empresa de demostración...\n    (DEMOSTRACIÓN: suscripción ficticia, no es real)")
        arm = ClienteAzureDemo()
    else:
        if not args.tenant:
            print("Indica --tenant (empresa.onmicrosoft.com o id) o --demo.", file=sys.stderr)
            return 2
        if not _autorizado(args.carpeta, args.dominio, "Azure"):
            return 2
        client_id = args.app or os.environ.get("AUDITORIA_M365_APP")
        secreto = os.environ.get("AUDITORIA_M365_SECRETO")
        if not client_id or not secreto:
            print("Faltan AUDITORIA_M365_APP (o --app) y AUDITORIA_M365_SECRETO. Ver docs/azure.md.", file=sys.stderr)
            return 2
        print(f"Leyendo Azure de {args.tenant}...")
        arm = ClienteAzureReal(args.tenant, client_id, secreto)
    hallazgos, faltan = evaluar_azure(arm, catalogo)
    _mostrar_conector(hallazgos, faltan)
    salida = args.salida or (Path(args.carpeta) / f"{args.dominio}.azure.json" if args.dominio else None)
    if salida:
        _guardar_hallazgos(salida, hallazgos)
        print(f"Resultado guardado en {salida}")
    if args.dominio and not args.salida:
        _actualizar_informe(Path(args.carpeta), args.dominio)
    return 0


def _cmd_filtraciones(args) -> int:
    """Cuentas del dominio en filtraciones conocidas (Have I Been Pwned)."""
    import os
    from pathlib import Path

    from auditoria.escaneo.filtraciones import ClienteHibpDemo, ClienteHibpReal, ErrorFiltraciones, hallazgo

    args.dominio = _dominio_cliente(args.dominio)
    catalogo = cargar_catalogo()
    if args.demo:
        print("    (DEMOSTRACIÓN: filtraciones ficticias, no son datos reales del dominio)")
        cliente = ClienteHibpDemo()
    else:
        # Son datos personales de la plantilla (qué direcciones se filtraron): solo con el encargo firmado.
        if not _autorizado(args.carpeta, args.dominio, "las filtraciones de sus cuentas"):
            return 2
        clave = os.environ.get("AUDITORIA_HIBP_CLAVE")
        if not clave:
            print("Falta la variable AUDITORIA_HIBP_CLAVE (clave de Have I Been Pwned con el dominio verificado). "
                  "Ver docs/filtraciones.md.", file=sys.stderr)
            return 2
        cliente = ClienteHibpReal(clave)
    print(f"Buscando cuentas de @{args.dominio} en filtraciones conocidas...")
    try:
        h = hallazgo(cliente, args.dominio, catalogo, demostracion=args.demo)
    except ErrorFiltraciones as exc:
        print(exc, file=sys.stderr)
        return 1
    _mostrar_conector([h], {})
    ruta = Path(args.carpeta) / f"{args.dominio}.filtraciones.json"
    ruta.parent.mkdir(parents=True, exist_ok=True)
    _guardar_hallazgos(ruta, [h])
    print(f"Resultado guardado en {ruta}")
    _actualizar_informe(Path(args.carpeta), args.dominio)
    return 0


def _abrir_para_prueba(args):
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.evidencias.lector import ErrorPrueba, leer_prueba

    ruta = Path(args.sesion)
    if not ruta.exists():
        print(f"No existe la sesión {ruta}: primero haz el alta o la entrevista.", file=sys.stderr)
        return None, None
    try:
        prueba = leer_prueba(Path(args.fichero))
    except ErrorPrueba as exc:
        print(exc, file=sys.stderr)
        return None, None
    return Sesion.abrir(ruta, ""), prueba


def _modelo_ia(args):
    from auditoria.entrevista.modelo import ModeloClaude

    return ModeloClaude(modelo=args.modelo)


def _cmd_prueba(args) -> int:
    from auditoria.entrevista.modelo import ErrorModelo, ErrorModeloFatal
    from auditoria.evidencias.evaluador import aplicar_veredicto, revisar_a_mano, revisar_con_ia

    catalogo = cargar_catalogo()
    control = catalogo.get(args.control.upper())
    if control is None:
        print(f"No existe el control {args.control}.", file=sys.stderr)
        return 2
    sesion, prueba = _abrir_para_prueba(args)
    if sesion is None:
        return 2
    try:
        if args.sin_ia:
            veredicto, revisor = revisar_a_mano(control, prueba, input, print), "el consultor"
        else:
            print(f"Revisando «{prueba.nombre}» con IA para {control.id}...")
            veredicto, revisor = revisar_con_ia(_modelo_ia(args), control, prueba), "IA"
    except (ErrorModelo, ErrorModeloFatal) as exc:
        print(f"No se pudo revisar con IA: {exc}\nPuedes revisarla tú con --sin-ia.", file=sys.stderr)
        return 1
    estado = aplicar_veredicto(sesion, control, prueba, veredicto, revisor)
    if not veredicto.pertinente:
        print(f"La prueba no corresponde a {control.id}: {veredicto.observado}")
    elif veredicto.estado == "no_concluyente":
        print(f"La prueba no permite decidir: {veredicto.motivo}")
    else:
        print(f"{_ICONO[estado]}{control.id} queda en «{estado.value}» (verificado con prueba).")
        print(f"   Se ve: {veredicto.observado}")
    for alerta in veredicto.alertas:
        print(f"   Alerta: {alerta}")
    _tras_sesion(args.sesion)
    return 0


def _cmd_politica(args) -> int:
    from auditoria.entrevista.modelo import ErrorModelo, ErrorModeloFatal
    from auditoria.evidencias.politicas import (aplicar_revision, cargar_modelos, estado_revision,
                                                revisar_politica_a_mano, revisar_politica_con_ia)

    catalogo = cargar_catalogo()
    modelos = cargar_modelos(catalogo)
    if not args.tipo:
        for m in modelos.values():
            print(f"  {m.id:<22} {m.control}  {m.nombre} ({len(m.puntos)} puntos)")
        return 0
    if args.tipo not in modelos or not args.sesion or not args.fichero:
        print(f"Indica --tipo ({', '.join(modelos)}), --sesion y --fichero.", file=sys.stderr)
        return 2
    modelo = modelos[args.tipo]
    sesion, prueba = _abrir_para_prueba(args)
    if sesion is None:
        return 2
    try:
        if args.sin_ia:
            revision, revisor = revisar_politica_a_mano(modelo, prueba, input, print), "el consultor"
        else:
            print(f"Revisando «{prueba.nombre}» con IA contra «{modelo.nombre}»...")
            revision, revisor = revisar_politica_con_ia(_modelo_ia(args), modelo, prueba), "IA"
    except (ErrorModelo, ErrorModeloFatal) as exc:
        print(f"No se pudo revisar con IA: {exc}\nPuedes revisarlo tú con --sin-ia.", file=sys.stderr)
        return 1
    estado = aplicar_revision(sesion, catalogo[modelo.control], modelo, prueba, revision, revisor)
    _, faltan, incompletos = estado_revision(modelo, revision)
    print(f"{_ICONO[estado]}{modelo.control} queda en «{estado.value}» (documento revisado).")
    for texto in faltan:
        print(f"   Falta: {texto}")
    for texto in incompletos:
        print(f"   Incompleto: {texto}")
    _tras_sesion(args.sesion)
    return 0


def _avisar_cifrado() -> None:
    try:
        activo = cifrado.activo()
    except cifrado.ErrorCifrado as exc:
        print(f"AVISO: {exc}", file=sys.stderr)
        return
    if not activo:
        print(f"AVISO: los datos de clientes se guardan SIN CIFRAR. Crea una contraseña con «python -m auditoria.cli "
              f"clave-datos crear» o define {cifrado.VARIABLE} con una contraseña larga (ver docs/seguridad.md).",
              file=sys.stderr)


def _cmd_lite(args) -> int:
    """Diagnóstico lite: escaneo pasivo reducido + 10 preguntas de sí o no."""
    from auditoria import lite

    catalogo = cargar_catalogo()
    respuestas: dict[str, str] = {}
    if args.respuestas:
        for par in args.respuestas.split(","):
            clave, _, valor = par.partition("=")
            respuestas[clave.strip()] = valor.strip()
    else:
        print("Responde sí, no o no sé (s/n/ns). Las de la segunda tanda se pueden dejar en blanco.")
        for p in lite.PREGUNTAS:
            while True:
                r = input(f"{'' if p.tanda == 1 else '(opcional) '}{p.texto} ").strip()
                if not r and p.tanda == 2:
                    break
                try:
                    lite.normalizar_respuestas({**{q.id: "si" for q in lite.PREGUNTAS if q.tanda == 1},
                                                p.id: r})
                except ValueError:
                    print("  Contesta s, n o ns.")
                    continue
                respuestas[p.id] = r
                break
    try:
        if args.demo:
            from auditoria.escaneo.demo import contexto_demo

            ctx = contexto_demo(args.dominio)
        else:
            ctx = Contexto(resolutor=ResolutorDNS(), web=ClienteWebReal(solo_publicas=True), ct=FuenteCrtSh(),
                           rdap=FuenteRDAP(), exposicion=FuenteInternetDB() if args.con_exposicion else None)
        res = lite.diagnosticar(args.dominio, respuestas, ctx, catalogo, con_exposicion=args.con_exposicion,
                                modo="abierto" if args.abierto else "gancho")
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.json:
        print(res.model_dump_json(indent=2))
    else:
        print(lite.texto(res))
    return 0


def _cmd_lite_servidor(args) -> int:
    """API pública del lite para el chatbot. Escucha en local: se publica detrás de un proxy con HTTPS."""
    import os

    if args.prueba:
        os.environ["AUDITORIA_LITE_PRUEBA"] = "1"
    host = args.host
    if os.environ.get("AUDITORIA_LITE_PRUEBA") == "1" and host != "127.0.0.1":
        print("En modo prueba el código va en la respuesta: solo se permite escuchar en 127.0.0.1.", file=sys.stderr)
        return 2
    import uvicorn

    from auditoria.web.lite_api import app_desde_entorno

    try:
        app = app_desde_entorno(args.carpeta)
    except (RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"API del diagnóstico lite en http://{host}:{args.puerto}  (Ctrl+C para parar)")
    uvicorn.run(app, host=host, port=args.puerto, log_level="warning", access_log=False, server_header=False,
                proxy_headers=False, limit_concurrency=64, timeout_keep_alive=5)
    return 0


def _cmd_demo(args) -> int:
    """Monta de una vez la empresa de demostración completa y abre el panel con el informe hecho."""
    import argparse
    import shutil
    import webbrowser
    from datetime import date
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.escaneo.correo_dns import normalizar_dominio
    from auditoria.perfil import Autorizacion, Perfil

    dominio = normalizar_dominio(args.dominio)
    base = Path(args.carpeta)
    catalogo = cargar_catalogo()
    for viejo in base.glob(f"{dominio}.*"):  # la demo siempre empieza de cero
        viejo.unlink()
    shutil.rmtree(base / "recolector" / dominio, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)
    print(f"DEMOSTRACIÓN: {args.empresa} ({dominio}). Todos los datos son ficticios; no se conecta a nada real.\n")

    print("1/7 Alta del cliente y autorización firmada")
    sesion = Sesion.abrir(base / f"{dominio}.sesion.json", args.empresa)
    sesion.empresa = args.empresa
    sesion.perfil = Perfil(sector="Asesoría y gestoría", empleados=args.empleados,
                           herramientas="Microsoft 365, Azure, programa de contabilidad en servidor propio",
                           factores={"datos_sensibles": True, "pagos_frecuentes": True, "teletrabajo": True,
                                     "venta_online": False, "proveedor_nis2": False},
                           autorizacion=Autorizacion(firmada=True, firmante="Dirección (demostración)",
                                                     cargo="Gerente", fecha=date.today().isoformat(),
                                                     alcance=f"{dominio}, nube, equipos y red interna")).model_dump()
    sesion.guardar()

    print("2/7 Escaneo externo del dominio (correo, DNS, web y exposición)")
    from auditoria.escaneo.demo import contexto_demo

    _guardar_hallazgos(base / f"{dominio}.escaneo.json", escanear_dominio(dominio, contexto_demo(dominio), catalogo))

    print("3/7 Microsoft 365 y Defender")
    m365 = argparse.Namespace(m365_demo="premium")
    _guardar_hallazgos(base / f"{dominio}.m365.json",
                       _silencio(lambda: _ejecutar_m365(m365, catalogo, base / f"{dominio}.m365.crudo.json")))

    print("4/7 Azure")
    from auditoria.conectores.azure import evaluar_azure
    from auditoria.conectores.demo import ClienteAzureDemo

    _guardar_hallazgos(base / f"{dominio}.azure.json", evaluar_azure(ClienteAzureDemo(), catalogo)[0])

    print("5/7 Cuentas en filtraciones (web oscura)")
    from auditoria.escaneo.filtraciones import ClienteHibpDemo, hallazgo

    _guardar_hallazgos(base / f"{dominio}.filtraciones.json",
                       [hallazgo(ClienteHibpDemo(), dominio, catalogo, demostracion=True)])

    print("6/7 Sonda: equipos, servidores, red y vulnerabilidades")
    rc = argparse.Namespace(dominio=dominio, ficheros=[], carpeta=str(base), empresa=args.empresa, demo=True,
                            sin_vulnerabilidades=False)
    if _silencio(lambda: _cmd_recolector(rc)) != 0:
        print("No se pudo cargar la sonda de demostración.", file=sys.stderr)
        return 1

    print("7/7 Agentes por área (sin IA en la demo) e informe")
    au = argparse.Namespace(dominio=dominio, carpeta=str(base), empresa=args.empresa, agentes=None, sin_ia=True,
                            presupuesto=None, config=None, rehacer=True, sin_cierre=True)
    _silencio(lambda: _cmd_auditar(au))
    _actualizar_informe(base, dominio, args.empresa)
    if args.sin_web:
        return 0
    try:
        from auditoria.web.app import arrancar
    except ImportError:
        print('Para abrir el panel falta la parte web: python -m pip install -e ".[web]"', file=sys.stderr)
        return 0
    print(f"\nAbriendo el panel en http://127.0.0.1:{args.puerto}/clientes/{dominio}")
    arrancar(str(base), args.puerto, False, abrir=f"/clientes/{dominio}")
    return 0


def _silencio(funcion):
    """Ejecuta un paso de la demo sin su salida detallada (los avisos de error sí se ven)."""
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        return funcion()


def _cmd_web(args) -> int:
    try:
        from auditoria.web.app import arrancar
    except ImportError:
        print('Falta la parte web: python -m pip install -e ".[web]"', file=sys.stderr)
        return 2
    _avisar_cifrado()
    from auditoria import conservacion

    conservacion.aplicar(args.carpeta)
    arrancar(args.carpeta, args.puerto, args.ia, abrir="/")
    return 0


def _cmd_cliente(args) -> int:
    """Diagnóstico guiado de un cliente: enseña qué falta y lo hace en orden. Se retoma donde se quedó."""
    from pathlib import Path

    from auditoria.escaneo.correo_dns import normalizar_dominio
    from auditoria.guiado import Guia, hay_clave_ia

    try:
        dominio = normalizar_dominio(args.dominio)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.ia and not hay_clave_ia():
        print("--ia necesita ANTHROPIC_API_KEY (créditos de la API). Sigo sin IA.", file=sys.stderr)
        args.ia = False
    _avisar_cifrado()
    base = Path(args.carpeta)
    base.mkdir(parents=True, exist_ok=True)
    from auditoria import conservacion

    conservacion.aplicar(base)
    if conservacion.purgado(base, dominio):
        print(f"{dominio} ya se entregó y sus datos en bruto se borraron. Para un diagnóstico nuevo, guarda el "
              f"informe entregado y borra el cliente con «borrar {dominio} --confirmar».")
        return 2
    guia = Guia(dominio, base, ejecutar=main, usar_ia=args.ia, raiz=_raiz_repositorio() or Path.cwd())
    if args.estado:
        guia.enseñar()
        return 0
    codigo = guia.recorrer()
    if codigo != 0 or args.sin_panel:
        return codigo
    try:
        from auditoria.web.app import arrancar
    except ImportError:
        print(f'Informe en {base / (dominio + ".html")}. Para el panel: python -m pip install -e ".[web]"')
        return 0
    print("\n7. Panel: se abre en el navegador (Ctrl+C aquí para cerrarlo).")
    arrancar(str(base), args.puerto, args.ia, abrir=f"/clientes/{dominio}")
    return 0


def _cmd_alta(args) -> int:
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.perfil import preguntar_perfil

    ruta = Path(args.sesion)
    sesion = Sesion.abrir(ruta, args.empresa or _empresa_de_sesion(ruta))
    if args.empresa:
        sesion.empresa = args.empresa
    sesion.perfil = preguntar_perfil(input, print, args.dominio or "").model_dump()
    sesion.guardar()
    print(f"Alta guardada en {ruta}")
    _tras_sesion(ruta)
    return 0


def _cmd_diagnosticar(args) -> int:
    """Escaneo, entrevista e informe seguidos."""
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Entrevistador, Sesion
    from auditoria.escaneo.correo_dns import normalizar_dominio

    catalogo = cargar_catalogo()
    try:
        dominio = normalizar_dominio(args.dominio)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    base = Path(args.carpeta)
    from auditoria.perfil import Perfil, preguntar_perfil

    sesion = Sesion.abrir(Path(args.sesion) if args.sesion else base / f"{dominio}.sesion.json", args.empresa or dominio)
    if sesion.perfil is None:
        sesion.perfil = preguntar_perfil(input, print, dominio).model_dump()
        sesion.guardar()
    perfil = Perfil.model_validate(sesion.perfil)
    if (args.m365_tenant or args.google_admin) and not perfil.autorizacion.firmada:
        print("No consta autorización firmada: no se accede a Microsoft 365 ni a Google Workspace del cliente. "
              "Regístrala con `auditoria alta` y vuelve a lanzar.", file=sys.stderr)
        return 2
    usa_m365 = bool(args.m365_tenant or args.m365_demo)
    usa_google = bool(args.google_admin or args.google_demo)
    pasos = 3 + usa_m365 + usa_google
    paso = 1
    print(f"1/{pasos} Escaneo pasivo de {dominio}...")
    ctx = Contexto(resolutor=ResolutorDNS(), web=None if args.sin_web else ClienteWebReal(),
                   ct=None if args.sin_subdominios else FuenteCrtSh(), rdap=FuenteRDAP(),
                   exposicion=None if args.sin_exposicion else FuenteInternetDB())
    escaneo = escanear_dominio(dominio, ctx, catalogo)
    ruta_escaneo = base / f"{dominio}.escaneo.json"
    ruta_escaneo.parent.mkdir(parents=True, exist_ok=True)
    cifrado.escribir_texto(ruta_escaneo, json.dumps([h.model_dump(mode="json") for h in escaneo],
                                                    ensure_ascii=False, indent=2))
    n = {e: sum(1 for h in escaneo if h.estado == e) for e in Estado}
    print(f"    {n[Estado.CUMPLE]} cumplen, {n[Estado.PARCIAL]} parciales, {n[Estado.NO_CUMPLE]} no cumplen, "
          f"{n[Estado.NO_EVALUADO]} sin evaluar. Guardado en {ruta_escaneo}")

    m365, google = [], []
    if usa_m365:
        paso += 1
        print(f"\n{paso}/{pasos} Microsoft 365 (solo lectura)")
        m365 = _ejecutar_m365(args, catalogo, base / f"{dominio}.m365.crudo.json")
        _guardar_hallazgos(base / f"{dominio}.m365.json", m365)
    if usa_google:
        paso += 1
        print(f"\n{paso}/{pasos} Google Workspace (solo lectura)")
        google = _ejecutar_google(args, catalogo)
        _guardar_hallazgos(base / f"{dominio}.google.json", google)

    print(f"\n{pasos - 1}/{pasos} Entrevista")
    extra = {}
    if args.sin_ia:
        from auditoria.entrevista.sin_ia import AVISO_SIN_IA, ModeloSinIA

        modelo, extra["aviso"] = ModeloSinIA(), AVISO_SIN_IA
    else:
        from auditoria.entrevista.modelo import ModeloClaude

        modelo = ModeloClaude(modelo=args.modelo)
    areas = args.areas.split(",") if args.areas else None
    recolector = []
    ruta_recolector = base / f"{dominio}.recolector.json"
    if ruta_recolector.exists():
        from auditoria.modelos import Hallazgo

        recolector = [Hallazgo.model_validate(h) for h in _leer_json(ruta_recolector)]
        print(f"    Se usan {len(recolector)} controles ya verificados con el recolector ({ruta_recolector}).")
    ruta_agentes = base / f"{dominio}.auditoria.json"
    if ruta_agentes.exists():
        from auditoria.modelos import Hallazgo

        recolector += [Hallazgo.model_validate(h) for h in _leer_json(ruta_agentes)]
        print(f"    Se usan los hallazgos de los agentes ({ruta_agentes}).")
    from auditoria.entrevista.entrevistador import resueltos_sin_preguntar
    from auditoria.legal import no_aplican

    verificados = resueltos_sin_preguntar([m365, google, recolector], no_aplican(catalogo, perfil))
    sin_escaneo = {h.control_id for h in escaneo if h.estado == Estado.NO_EVALUADO}
    Entrevistador(catalogo, modelo, preguntar=input, mostrar=print, **extra).entrevistar(
        sesion, areas, verificados, sin_escaneo)

    print(f"\n{pasos}/{pasos} Informe")
    anterior = _leer_json(Path(args.anterior)) if args.anterior else None
    _generar_informe(catalogo, [escaneo, m365, google, recolector, sesion.hallazgos()], sesion.empresa, dominio, base / f"{dominio}.md",
                     perfil, sesion.revision, anterior)
    return 0


def _construir_instantanea(base, dominio, empresa="", escaneo=None, m365=None, google=None, mostrar=print):
    """Reúne en una instantánea lo recogido del cliente: escaneo, M365, Google y ficheros del recolector."""
    from pathlib import Path

    from auditoria.instantanea import Instantanea, Recogida, desde_hallazgos
    from auditoria.modelos import Hallazgo
    from auditoria.recolector.importar import importar

    catalogo = cargar_catalogo()
    inst = Instantanea(dominio=dominio, empresa=empresa or "")
    for fuente, opcion in (("escaneo", escaneo), ("m365", m365), ("google", google)):
        fichero = Path(opcion) if opcion else base / f"{dominio}.{fuente}.json"
        if not fichero.exists():
            if fuente == "escaneo":
                mostrar(f"  {'escaneo':<10} no hay escaneo externo en {fichero.resolve()}: lanza «escanear {dominio}» "
                        "desde esta misma carpeta para que correo, dominio y web entren en la auditoría")
            continue
        hallazgos = [Hallazgo.model_validate(h) for h in _leer_json(fichero)]
        nuevas = desde_hallazgos(inst, hallazgos, catalogo, fuente)
        inst.registrar(Recogida(fuente=fuente, alcance=str(fichero)))
        mostrar(f"  {fuente:<10} {len(nuevas)} evidencias de {fichero}")
    from auditoria.conectores import evidencias_m365

    crudo = Path(m365).with_suffix(".crudo.json") if m365 else base / f"{dominio}.m365.crudo.json"
    if crudo.exists():
        datos = evidencias_m365.leer(crudo)
        n = evidencias_m365.a_evidencias(inst, datos, demostracion=bool(datos.get("demostracion")))
        mostrar(f"  {'m365':<10} {n} evidencias en bruto de {crudo}")
    carpeta = base / "recolector" / dominio
    ficheros = sorted(carpeta.glob("*.json")) if carpeta.exists() else []
    if ficheros:
        demo = (carpeta / ".demo").exists()
        equipos = importar(inst, ficheros, demostracion=demo)
        mostrar(f"  {'recolector':<10} {len(equipos)} equipos de {carpeta}{' (DEMOSTRACIÓN)' if demo else ''}")
    from auditoria import fichas

    if fichas.a_evidencia(inst, fichas.cargar(fichas.ruta(base, dominio))):
        mostrar(f"  {'fichas':<10} lo identificado por el consultor ({fichas.ruta(base, dominio).name})")
    return inst


def _mostrar_instantanea(inst) -> None:
    from auditoria.instantanea import AGENTES

    print(f"{len(inst.evidencias)} evidencias · huella {inst.huella()[:16]}")
    for agente, fuentes in inst.resumen().items():
        total = sum(fuentes.values())
        detalle = ", ".join(f"{f} {n}" for f, n in sorted(fuentes.items())) or "sin datos"
        print(f"  {AGENTES[agente][0]:<26} {total:>3}  ({detalle})")


def _cmd_instantanea(args) -> int:
    """Reúne en una instantánea de evidencias lo ya recogido del cliente."""
    from pathlib import Path

    from auditoria.instantanea import Instantanea

    base = Path(args.carpeta)
    ruta = base / f"{args.dominio}.instantanea.json"
    if args.ver:
        inst = Instantanea.cargar(ruta)
    else:
        inst = _construir_instantanea(base, args.dominio, args.empresa, args.escaneo, args.m365, args.google)
        if not inst.recogidas:
            print(f"No hay nada recogido para {args.dominio} en {base}. Lanza antes escanear, m365 o google "
                  "con --salida, diagnosticar o recolector.", file=sys.stderr)
            return 2
        inst.guardar(ruta)
        print(f"Instantánea guardada en {ruta}")
    _mostrar_instantanea(inst)
    return 0


def _cmd_recolector(args) -> int:
    """Incorpora los ficheros del recolector de equipos y red, y comprueba los controles que cubren."""
    import shutil
    from pathlib import Path

    from auditoria.recolector.importar import ErrorRecolector, ficheros_demo, leer
    from auditoria.recolector.reglas import evaluar_recolector

    base = Path(args.carpeta)
    destino = base / "recolector" / args.dominio
    temporal = None
    if args.demo:
        print("(DEMOSTRACIÓN: gestoría ficticia con 4 equipos Windows, 1 Mac, red y dominio; no son equipos reales)")
        if destino.exists():
            shutil.rmtree(destino)
        rutas = ficheros_demo()
    else:
        import tempfile

        from auditoria.recolector.importar import es_resultado_sonda, extraer_zip

        rutas = []
        temporal = Path(tempfile.mkdtemp(prefix="auditoria-sonda-"))
        for r in args.ficheros:
            r = Path(r)
            if r.is_dir():
                rutas += sorted(r.glob("*.json")) + sorted(r.glob("*.zip")) + sorted(r.glob("*.zip.cifrado"))
            else:
                rutas.append(r)
        try:
            rutas = [x for r in rutas for x in (extraer_zip(r, temporal / r.name, base) if es_resultado_sonda(r)
                                                 else [r])]
        except (OSError, ErrorRecolector) as exc:
            shutil.rmtree(temporal, ignore_errors=True)
            print(exc, file=sys.stderr)
            return 2
        if not rutas and not destino.exists():
            print("Indica los ficheros (o la carpeta) que generó el recolector, o usa --demo.", file=sys.stderr)
            return 2
    try:
        for r in rutas:
            leer(r)  # se valida antes de copiar nada
    except (OSError, ErrorRecolector, cifrado.ErrorCifrado) as exc:
        if temporal is not None:
            shutil.rmtree(temporal, ignore_errors=True)
        print(exc, file=sys.stderr)
        return 2
    destino.mkdir(parents=True, exist_ok=True)
    (destino / "vulnerabilidades-red.json").unlink(missing_ok=True)  # se rehace con los datos nuevos
    for r in rutas:
        cifrado.escribir_bytes(destino / r.name, cifrado.leer_bytes(r))
    if temporal is not None:
        shutil.rmtree(temporal, ignore_errors=True)  # lo extraído del .zip ya está en su sitio (cifrado si toca)
    if args.demo:
        (destino / ".demo").write_text("Ficheros de demostración", encoding="utf-8")
    elif (destino / ".demo").exists() and rutas:
        (destino / ".demo").unlink()

    inst = _construir_instantanea(base, args.dominio, args.empresa)
    if not args.sin_vulnerabilidades:
        from auditoria.recolector import vulnerabilidades_red

        demo = (destino / ".demo").exists()
        print("Buscando vulnerabilidades conocidas de los dispositivos de la red"
              + (" (datos de ejemplo)..." if demo else " en NVD (NIST) y CISA (puede tardar unos minutos)..."))
        fuente = vulnerabilidades_red.fuente_para(base, demo)
        datos = vulnerabilidades_red.actualizar(inst, destino, fuente)
        if datos and datos.get("avisos"):
            print("  Aviso: " + "; ".join(datos["avisos"][:2]))
        from auditoria.recolector import vulnerabilidades_software

        print("Buscando vulnerabilidades conocidas de los programas instalados...")
        datos = vulnerabilidades_software.actualizar(inst, destino, fuente)
        if datos and datos.get("avisos"):
            print("  Aviso: " + "; ".join(datos["avisos"][:2]))
    ruta = inst.guardar(base / f"{args.dominio}.instantanea.json")
    catalogo = cargar_catalogo()
    hallazgos = evaluar_recolector(inst, catalogo)
    print(f"\nComprobaciones con los datos de los equipos:")
    for h in hallazgos:
        print(f"  {_ICONO[h.estado]}{h.control_id}  {catalogo[h.control_id].titulo}")
        print(f"       {h.resumen}")
        for d in h.detalles[:3]:
            print(f"       - {d}")
    _guardar_hallazgos(base / f"{args.dominio}.recolector.json", hallazgos)
    red = next(iter(inst.buscar(tipo="descubrimiento_red")), None)
    if red is None:
        print("\nAviso: no hay datos de la red local. Pasa la sonda (o el recolector con -Red) en un equipo "
              "de la oficina para revisar router, NAS, cámaras e impresoras.")
    elif not red.datos.get("dispositivos"):
        print(f"\nAviso: la revisión de la red ({red.datos.get('segmento')}, tarjeta "
              f"{red.datos.get('tarjeta') or '?'}) no encontró ningún dispositivo.")
    print(f"\nInstantánea guardada en {ruta}")
    _mostrar_instantanea(inst)
    _actualizar_informe(base, args.dominio, args.empresa)
    return 0


def _reevaluar_cliente(base, dominio, empresa=None):
    """Rehace instantánea y comprobaciones del recolector (p. ej. tras rellenar las fichas) y el informe."""
    from auditoria.recolector.reglas import evaluar_recolector

    inst = _construir_instantanea(base, dominio, empresa or _empresa_guardada(base, dominio), mostrar=lambda *_: None)
    inst.guardar(base / f"{dominio}.instantanea.json")
    if (base / "recolector" / dominio).exists() or (base / f"{dominio}.recolector.json").exists():
        _guardar_hallazgos(base / f"{dominio}.recolector.json", evaluar_recolector(inst, cargar_catalogo()))
    _actualizar_informe(base, dominio, empresa)
    return inst


def _cmd_fichas(args) -> int:
    """Hojas de identificación: el consultor marca con el cliente usuarios, equipos y carpetas."""
    from pathlib import Path

    from auditoria import fichas

    base = Path(args.carpeta)
    inst = _construir_instantanea(base, args.dominio, mostrar=lambda *_: None)
    cand = fichas.candidatos(inst)
    if not any(cand.values()):
        print(f"No hay usuarios, equipos ni carpetas de {args.dominio} en {base}. Pasa antes la sonda o conecta "
              "Microsoft 365.", file=sys.stderr)
        return 2
    ruta = fichas.ruta(base, args.dominio)
    marcadas = fichas.cargar(ruta)
    titulos = {"usuarios": "USUARIOS: ¿quién es cada cuenta?",
               "equipos": "EQUIPOS: ¿cuáles guardan datos sensibles y cuáles ya no se usan?",
               "compartidos": "CARPETAS COMPARTIDAS: ¿cuáles tienen datos sensibles?"}
    if args.ver:
        for hoja, tipos in fichas.HOJAS.items():
            print(f"\n{titulos[hoja]}")
            for x in cand[hoja]:
                t = marcadas[hoja].get(x["clave"])
                print(f"  {x['nombre'] if hoja != 'compartidos' else x['clave']:<40} {tipos.get(t, '(sin marcar)')}")
        return 0
    print("Marca cada elemento con el número de su tipo (Enter = dejar como está, 'fin' = guardar y salir).")
    for hoja, tipos in fichas.HOJAS.items():
        if not cand[hoja]:
            continue
        opciones = list(tipos)
        print(f"\n{titulos[hoja]}")
        print("  " + " · ".join(f"{i}) {tipos[o]}" for i, o in enumerate(opciones, 1)))
        for x in cand[hoja]:
            actual = marcadas[hoja].get(x["clave"])
            if hoja == "usuarios":
                info = f"{x['nombre']} [{', '.join(x['origenes'])}{'' if x['activa'] is not False else ', desactivada'}]"
            elif hoja == "equipos":
                info = f"{x['nombre']} [{', '.join(x['origenes'])}]"
            else:
                info = f"{x['equipo']}: «{x['nombre']}» {x.get('ruta') or ''}{' [abierta a todos]' if x['todos'] else ''}"
            r = input(f"  {info} ({tipos.get(actual, 'sin marcar')}): ").strip().lower()
            if r == "fin":
                break
            if r.isdigit() and 1 <= int(r) <= len(opciones):
                marcadas[hoja][x["clave"]] = opciones[int(r) - 1]
        else:
            continue
        break
    fichas.guardar(ruta, marcadas, args.consultor)
    print(f"\nGuardado en {ruta}.")
    _reevaluar_cliente(base, args.dominio)
    return 0


def _cmd_documento(args) -> int:
    """Plan de auditoría o acta de cierre del cliente, en Markdown y HTML imprimible."""
    from pathlib import Path

    from auditoria import documentos
    from auditoria.web.almacen import AlmacenLocal

    almacen = AlmacenLocal(Path(args.carpeta))
    try:
        if args.tipo in ("acta", "carta") and not almacen.existe(args.dominio):
            raise ValueError(f"No hay datos de {args.dominio} en {args.carpeta}: haz antes el alta y la recogida.")
        md = documentos.desde_almacen(almacen, cargar_catalogo(), args.dominio, args.tipo)
        ruta = almacen.ruta(args.dominio, f"{args.tipo}.md")
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    cifrado.escribir_texto(ruta, md)
    cifrado.escribir_texto(ruta.with_suffix(".html"),
                           documentos.a_html(md, f"{documentos.TIPOS[args.tipo].capitalize()} · {args.dominio}"))
    print(f"Documento guardado en {ruta} y {ruta.with_suffix('.html').name}"
          " (ábrelo en el navegador y guárdalo como PDF).")
    return 0


def _cmd_borrar(args) -> int:
    """Borra todos los datos de un cliente (al acabar el plazo de conservación pactado)."""
    from pathlib import Path

    from auditoria.web.almacen import AlmacenLocal

    almacen = AlmacenLocal(Path(args.carpeta))
    try:
        rutas = almacen.ficheros_de(args.dominio)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not rutas:
        print(f"No hay datos de {args.dominio} en {args.carpeta}.")
        return 0
    for r in rutas:
        print(f"  {r}{'/ (carpeta)' if r.is_dir() else ''}")
    if not args.confirmar:
        print("No se ha borrado nada. Repite con --confirmar para borrarlo (no se puede deshacer).")
        return 0
    almacen.borrar(args.dominio)
    print(f"Borrados {len(rutas)} elementos de {args.dominio}. Recuerda vaciar la papelera y las copias de este "
          "equipo si las hay.")
    return 0


def _cmd_cifrar(args) -> int:
    """Cifra lo que ya estaba guardado sin cifrar (los ficheros nuevos se cifran solos con la contraseña)."""
    from pathlib import Path

    carpeta = Path(args.carpeta)
    if not carpeta.is_dir():
        print(f"No existe la carpeta {carpeta}.", file=sys.stderr)
        return 2
    try:
        hechos = cifrado.cifrar_carpeta(carpeta)
    except cifrado.ErrorCifrado as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"Cifrados {len(hechos)} ficheros en {carpeta}." if hechos else f"Todo estaba ya cifrado en {carpeta}.")
    print("Guarda la contraseña en un gestor de contraseñas: sin ella no se pueden recuperar los datos.")
    return 0


def _cmd_claves(args) -> int:
    """Par de claves para que la sonda entregue su resultado cifrado."""
    from pathlib import Path

    from auditoria.recolector import paquete

    try:
        privada, publica = paquete.generar(Path(args.carpeta), args.reemplazar)
    except (paquete.ErrorPaquete, cifrado.ErrorCifrado) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"Clave privada (protegida con tu contraseña de datos): {privada}")
    print(f"Clave pública: {publica}")
    print("Copia la clave pública junto a sonda.ps1 (recolector\\windows\\clave-publica.xml). La sonda la usará "
          "sola y dejará un .zip.cifrado que solo se abre en este equipo. La clave pública no es secreta.")
    return 0


def _cmd_clave_datos(args) -> int:
    """Contraseña de datos guardada con la protección de Windows (DPAPI), para no depender de la variable."""
    import getpass
    import os
    import secrets

    if args.accion == "ver":
        print({"variable": f"en la variable {cifrado.VARIABLE}", "windows": "guardada en Windows (protegida, solo "
               "este usuario en este equipo)", None: "no hay: los datos se guardan SIN CIFRAR"}[cifrado.origen()])
        return 0
    if args.accion == "quitar":
        print("Quitada de Windows." if cifrado.quitar_de_windows() else "No había ninguna guardada en Windows.")
        return 0
    if args.accion == "mostrar":
        if cifrado.origen() != "windows":
            print("Solo se puede mostrar la guardada en Windows.", file=sys.stderr)
            return 2
        if input("Se verá en pantalla. Asegúrate de que nadie mira. ¿Mostrarla? [s/N] ").strip().lower() not in ("s", "si", "sí"):
            return 1
        print(cifrado._contrasena())
        return 0
    if args.accion == "crear":
        if cifrado.origen() is not None:
            print("Ya hay contraseña de datos (" + cifrado.origen() + "). Cambiarla dejaría sin abrir los ficheros "
                  "ya cifrados; si de verdad quieres otra, primero «clave-datos quitar».", file=sys.stderr)
            return 2
        contrasena = secrets.token_urlsafe(24)
    else:  # guardar: la de la variable, si existe, o una que se escribe sin que se vea
        contrasena = os.environ.get(cifrado.VARIABLE) or ""
        if contrasena:
            print(f"Se guarda la contraseña que tienes en {cifrado.VARIABLE}.")
        else:
            contrasena = getpass.getpass("Contraseña de datos (no se ve al escribir): ")
            if getpass.getpass("Repítela: ") != contrasena:
                print("No coinciden; no se guarda nada.", file=sys.stderr)
                return 2
    try:
        ruta = cifrado.guardar_en_windows(contrasena)
    except cifrado.ErrorCifrado as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"Guardada con la protección de Windows en {ruta} (solo la abre tu usuario en este equipo).")
    if args.accion == "crear":
        print("\nApúntala ahora en tu gestor de contraseñas: es la única forma de abrir los datos desde otro equipo "
              f"o si reinstalas Windows. No se volverá a enseñar salvo con «clave-datos mostrar»:\n\n    {contrasena}\n")
    if os.environ.get(cifrado.VARIABLE):
        print(f"Ya puedes borrar la variable {cifrado.VARIABLE} (Windows la guarda sin proteger):\n"
              f'    [Environment]::SetEnvironmentVariable("{cifrado.VARIABLE}", $null, "User")')
    return 0


def _cmd_registro(args) -> int:
    """Enseña el registro de accesos a datos de clientes y comprueba que nadie lo ha tocado."""
    from pathlib import Path

    from auditoria import registro

    carpeta = Path(args.carpeta)
    correcto, texto = registro.verificar(carpeta)
    if not args.verificar:
        for linea in [x for x in registro.leer(carpeta) if not args.dominio or x.get("dominio") == args.dominio][-args.ultimas:]:
            print(f"{linea['fecha'][:19].replace('T', ' ')}  {linea['usuario']:<12} {linea['dominio'] or '-':<22} "
                  f"{linea['accion']}{'  · ' + linea['detalle'] if linea.get('detalle') else ''}")
        print()
    print(("OK  " if correcto else "MAL ") + texto)
    return 0 if correcto else 1


def _cmd_conservacion(args) -> int:
    """Borra los datos en bruto de los clientes entregados hace más de los días de conservación."""
    from pathlib import Path

    from auditoria import conservacion
    from auditoria.web.almacen import AlmacenLocal

    almacen = AlmacenLocal(Path(args.carpeta))
    dias = args.dias if args.dias is not None else conservacion.dias_conservacion()
    pendientes = conservacion.caducados(almacen, dias=dias)
    print(f"Plazo de conservación: {dias} días desde la entrega (firma del consultor).")
    if not pendientes:
        print("No hay datos en bruto caducados.")
        return 0
    for dominio, entrega, rutas in pendientes:
        print(f"  {dominio} (entregado el {entrega.isoformat()}): {len(rutas)} elementos en bruto")
        for r in rutas:
            print(f"     {r.name}{'/' if r.is_dir() else ''}")
    if not args.confirmar:
        print("No se ha borrado nada. Repite con --confirmar (se hace solo al abrir el panel o la orden guiada).")
        return 0
    for dominio, entrega, rutas in pendientes:
        conservacion.purgar(almacen, dominio, entrega, rutas)
    print(f"Borrados los datos en bruto de {len(pendientes)} cliente(s).")
    return 0


def _cmd_descifrar(args) -> int:
    """Copia legible de un fichero cifrado (por ejemplo, el informe para entregarlo al cliente)."""
    from pathlib import Path

    origen = Path(args.fichero)
    destino = Path(args.salida) if args.salida else origen.with_name(origen.stem + "-legible" + origen.suffix)
    if destino.resolve() == origen.resolve():
        print("La salida no puede ser el mismo fichero.", file=sys.stderr)
        return 2
    try:
        cifrado.descifrar_a(origen, destino)
    except (OSError, cifrado.ErrorCifrado) as exc:
        print(exc, file=sys.stderr)
        return 2
    from auditoria import registro

    registro.registrar(_carpeta_informes(), "copia legible (descifrar)", "", f"{origen.name} -> {destino}")
    print(f"Copia legible en {destino}. Bórrala cuando ya no la necesites.")
    return 0


def _hay_datos_nuevos(base, dominio, instantanea) -> bool:
    """True si algo de lo que entra en la instantánea es posterior a ella (para no auditar datos viejos)."""
    limite = instantanea.stat().st_mtime
    candidatos = [base / f"{dominio}.{s}" for s in ("escaneo.json", "m365.json", "m365.crudo.json", "google.json",
                                                     "fichas.json")]
    carpeta = base / "recolector" / dominio
    if carpeta.exists():
        candidatos += list(carpeta.glob("*.json"))
    return any(c.exists() and c.stat().st_mtime > limite for c in candidatos)


def _cmd_seguridad_web(args) -> int:
    """Servicio de seguridad web: revisión sin atacar, verificador, revisión humana e informe."""
    from pathlib import Path

    from auditoria import registro
    from auditoria.seguridad_web import alcance as alc
    from auditoria.seguridad_web import informe as inf
    from auditoria.seguridad_web import motores, revision, servicio
    from auditoria.seguridad_web.modelos import Severidad

    carpeta = Path(args.carpeta)
    dominio = "gestoria-demo.es" if args.demo and not args.dominio else _dominio_cliente(args.dominio)
    if not dominio:
        print("Falta el dominio.", file=sys.stderr)
        return 2
    accion = args.accion

    if accion == "motores":
        for m in motores.MOTORES.values():
            print(f"- {m.nombre}: {m.descripcion} [{'disponible' if m.disponible else 'pendiente'}]"
                  + (f"\n    {m.motivo}" if m.motivo else ""))
        return 0

    if accion == "parar":
        ruta = alc.ruta_parada(carpeta, dominio)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text("parar\n", encoding="utf-8")
        registro.registrar(carpeta, "seguridad-web: parada", dominio)
        print(f"Parada pedida: la revisión de {dominio} se detiene antes de su próxima petición.")
        return 0

    if accion == "verificar":
        from auditoria.escaneo.resolutor import ErrorDNS, ResolutorDNS

        nombre, valor = alc.registro_txt(carpeta, dominio)
        try:
            ok = alc.dominio_verificado(ResolutorDNS(), carpeta, dominio)
        except ErrorDNS as exc:
            print(f"No se pudo consultar el DNS: {exc}", file=sys.stderr)
            return 1
        print(f"Registro que debe añadir el cliente en su DNS:\n  Tipo: TXT\n  Nombre: {nombre}\n  Valor: {valor}")
        print("Estado: " + ("VERIFICADO" if ok else "todavía no aparece (puede tardar unos minutos)."))
        return 0 if ok else 1

    if accion == "analizar":
        extra = [h.strip() for h in (args.hosts or "").split(",") if h.strip()]
        try:
            alcance = alc.Alcance(dominio, extra)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        parada = alc.ruta_parada(carpeta, dominio)
        if parada.exists():
            parada.unlink()
        if args.demo:
            from auditoria.seguridad_web.demo import (KEV_DEMO, FuenteWordPressDemo, ResolutorSeguridadDemo,
                                                      WebSeguridadDemo)

            print("    (DEMOSTRACIÓN: web ficticia, no se conecta a internet)")
            from auditoria.escaneo.demo import contexto_demo

            base, fuente, kev, resolutor = WebSeguridadDemo(), FuenteWordPressDemo(), KEV_DEMO, \
                ResolutorSeguridadDemo()
            verificacion, dormir = "demostración", (lambda _s: None)
            escaneo = None if args.sin_superficie else contexto_demo(dominio)
        else:
            from auditoria.escaneo.fuentes import ClienteWebReal
            from auditoria.escaneo.resolutor import ErrorDNS, ResolutorDNS
            from auditoria.recolector.vulnerabilidades_red import ErrorNVD, FuenteNVD
            from auditoria.seguridad_web.wordpress import FuenteWordPressReal

            if not _autorizado(carpeta, dominio, "la web"):
                return 2
            if extra:
                from auditoria.entrevista.entrevistador import Sesion

                texto = (Sesion.abrir(carpeta / f"{dominio}.sesion.json", dominio).perfil or {}).get(
                    "autorizacion", {}).get("alcance", "").lower()
                fuera = [h for h in extra if h.lower() not in texto]
                if fuera:
                    print(f"No figuran en el alcance firmado: {', '.join(fuera)}. Añádelos a la autorización.",
                          file=sys.stderr)
                    return 2
            resolutor = ResolutorDNS()
            try:
                verificado = alc.dominio_verificado(resolutor, carpeta, dominio)
            except ErrorDNS as exc:
                print(f"No se pudo consultar el DNS: {exc}", file=sys.stderr)
                return 1
            if not verificado:
                nombre, valor = alc.registro_txt(carpeta, dominio)
                print(f"El dominio no está verificado. El cliente tiene que añadir en su DNS un registro TXT "
                      f"{nombre} con el valor {valor} (ver `seguridad-web verificar {dominio}`).", file=sys.stderr)
                return 2
            base = ClienteWebReal(tiempo_limite=15, solo_publicas=True, agente=alc.AGENTE)
            fuente = FuenteWordPressReal(carpeta / "cache")
            if not fuente.clave:
                print("AVISO: sin AUDITORIA_WORDFENCE_CLAVE no se consultan las vulnerabilidades de WordPress; solo "
                      "se avisa de lo desactualizado.", file=sys.stderr)
            try:
                kev = FuenteNVD(carpeta / "cache").kev()
            except ErrorNVD as exc:
                print(f"AVISO: sin catálogo KEV ({exc}).", file=sys.stderr)
                kev = set()
            verificacion, dormir = f"registro TXT {alc.NOMBRE_TXT}.{dominio} comprobado", None
            escaneo = None
            if not args.sin_superficie:
                from auditoria.escaneo.contexto import Contexto
                from auditoria.escaneo.fuentes import FuenteCrtSh, FuenteInternetDB, FuenteRDAP

                escaneo = Contexto(resolutor=resolutor, ct=FuenteCrtSh(), rdap=FuenteRDAP(),
                                   exposicion=FuenteInternetDB() if args.con_exposicion else None)
        print(f"Revisando {', '.join(alcance.hosts)} a {args.ritmo:g} peticiones/s como mucho (tope "
              f"{args.max_peticiones}). Para parar: Ctrl+C o `seguridad-web parar {dominio}` en otra ventana.")
        res = servicio.analizar(dominio, base, alcance, resolutor, fuente_wp=fuente, kev=kev, parada=parada,
                                por_segundo=args.ritmo, max_peticiones=args.max_peticiones,
                                previo=servicio.abrir(carpeta, dominio), demo=args.demo, verificacion=verificacion,
                                dormir=dormir, escaneo=escaneo)
        ruta = servicio.guardar(carpeta, res)
        registro.registrar(carpeta, "seguridad-web: análisis", dominio, f"{res.peticiones} peticiones")
        print(servicio.resumen_texto(res))
        print(f"\nGuardado en {ruta}. Siguiente paso: `seguridad-web revisar {dominio}`.")
        return 0

    res = servicio.abrir(carpeta, dominio)
    if res is None:
        print(f"No hay revisión de {dominio}: lanza antes `seguridad-web analizar {dominio}`.", file=sys.stderr)
        return 2

    if accion == "estado":
        print(servicio.resumen_texto(res))
        return 0

    if accion == "importar":
        if not args.fichero:
            print("Indica el fichero a importar (SARIF o JSON).", file=sys.stderr)
            return 2
        try:
            nuevos, avisos = motores.importar(Path(args.fichero).read_text(encoding="utf-8"), args.motor,
                                              alc.Alcance(dominio, res.hosts[2:] if len(res.hosts) > 2 else []))
        except (OSError, ValueError) as exc:
            print(f"No se pudo importar: {exc}", file=sys.stderr)
            return 2
        ids = {h.id for h in res.hallazgos}
        res.hallazgos += [h for h in nuevos if h.id not in ids]
        for a in avisos:
            print(a)
        servicio.guardar(carpeta, res)
        registro.registrar(carpeta, f"seguridad-web: importar {args.motor}", dominio, Path(args.fichero).name)
        print(f"Importados {len(nuevos)} hallazgo(s) de {args.motor}, pendientes de revisión humana.")
        return 0

    if accion == "revisar":
        revisor = args.revisor or input("Tu nombre (queda en el informe): ").strip()
        if not revisor:
            print("La revisión necesita el nombre de quien revisa.", file=sys.stderr)
            return 2
        por_id = {h.id: h for h in res.hallazgos}
        lotes = [(args.aprobar, True), (args.descartar, False)]
        no_interactivo = any(x for x, _ in lotes) or args.respuestas
        for lista, aprobar in lotes:
            for hid in [x.strip() for x in (lista or "").split(",") if x.strip()]:
                if hid not in por_id:
                    print(f"No existe el hallazgo {hid}.", file=sys.stderr)
                    return 2
                revision.decidir(por_id[hid], aprobar, revisor, args.nota or "")
        if args.respuestas:
            manuales = {m.id: m for m in res.manuales}
            for par in args.respuestas.split(","):
                clave, _, valor = par.partition("=")
                if clave.strip() not in manuales:
                    print(f"No existe la comprobación {clave.strip()}.", file=sys.stderr)
                    return 2
                revision.responder_manual(res, manuales[clave.strip()], valor, revisor)
        if not no_interactivo:
            for h in res.ordenados():
                if h.revision.estado.value != "pendiente":
                    continue
                print(f"\n[{h.severidad.value.upper()}] {h.titulo}  ({h.id}, motor {h.motor})\n  {h.descripcion}")
                if h.url:
                    print(f"  Dónde: {h.url}")
                print("  " + {True: "Confirmado por el verificador: " + h.confirmacion, None: "Sin confirmación "
                              "automática: compruébalo tú (navegador o panel)."}.get(h.confirmado, ""))
                while True:
                    r = input("  [a]probar, [d]escartar, [g]ravedad, [s]altar: ").strip().lower()
                    if r in ("a", "d"):
                        revision.decidir(h, r == "a", revisor, input("  Nota (opcional): "))
                        break
                    if r == "g":
                        g = input("  Gravedad (critica/alta/media/baja): ").strip().lower()
                        if g in [s.value for s in Severidad]:
                            revision.decidir(h, True, revisor, input("  Nota (opcional): "), Severidad(g))
                            break
                    if r == "s":
                        break
            for m in res.manuales_pendientes():
                while True:
                    r = input(f"\n{m.pregunta} (s/n/ns/na, en blanco para saltar): ").strip().lower()
                    if not r:
                        break
                    try:
                        revision.responder_manual(res, m, {"na": "no_aplica"}.get(r, r), revisor,
                                                  input("  Nota (opcional): "))
                        break
                    except ValueError as exc:
                        print(f"  {exc}")
        servicio.guardar(carpeta, res)
        registro.registrar(carpeta, "seguridad-web: revisión humana", dominio, revisor)
        ok, motivo = revision.puede_entregarse(res)
        print("\nRevisión completa: ya se puede sacar el informe." if ok else f"\n{motivo}")
        return 0

    if accion == "informe":
        ok, motivo = revision.puede_entregarse(res)
        if not ok and not args.borrador:
            print(f"{motivo} (o saca un borrador con --borrador, que no se puede entregar).", file=sys.stderr)
            return 2
        empresa = args.empresa or ""
        destino = carpeta / f"{dominio}.seguridad-web{'.borrador' if not ok else ''}.html"
        cifrado.escribir_texto(destino, inf.html(res, empresa, borrador=not ok))
        registro.registrar(carpeta, "seguridad-web: informe", dominio, destino.name)
        print(f"Informe guardado en {destino}")
        return 0
    print(f"Acción desconocida: {accion}", file=sys.stderr)
    return 2


def _cmd_auditar(args) -> int:
    """Auditoría multiagente sobre la instantánea de evidencias."""
    from pathlib import Path

    from auditoria.agentes.coordinador import auditar
    from auditoria.agentes.motor import Config
    from auditoria.entrevista.modelo import ErrorModeloFatal
    from auditoria.instantanea import Instantanea
    from auditoria.modelos import Hallazgo

    base = Path(args.carpeta)
    ruta = base / f"{args.dominio}.instantanea.json"
    if ruta.exists() and not args.rehacer and _hay_datos_nuevos(base, args.dominio, ruta):
        print("Hay datos más nuevos que la instantánea (escaneo, conectores, equipos o fichas): se rehace.")
        args.rehacer = True
    if ruta.exists() and not args.rehacer:
        inst = Instantanea.cargar(ruta)
    else:
        inst = _construir_instantanea(base, args.dominio, args.empresa)
        if not inst.recogidas:
            print(f"No hay nada recogido para {args.dominio} en {base}. Lanza antes escanear, m365, google o "
                  "recolector.", file=sys.stderr)
            return 2
        inst.guardar(ruta)
    previos = []
    for sufijo in ("escaneo", "filtraciones", "m365", "azure", "google", "recolector"):
        fichero = base / f"{args.dominio}.{sufijo}.json"
        if fichero.exists():
            previos += [Hallazgo.model_validate(h) for h in _leer_json(fichero)]
    config = Config.cargar(Path(args.config) if args.config else None)
    if args.presupuesto is not None:
        config.presupuesto = args.presupuesto
    catalogo = cargar_catalogo()
    agentes = args.agentes.split(",") if args.agentes else None
    if args.sin_ia:
        modelo = None
        print("Sin IA: cada área se queda con las comprobaciones automáticas.")
    else:
        from auditoria.agentes.motor import ModeloClaudeAgente

        modelo = ModeloClaudeAgente()
        print(f"Auditoría con agentes de IA. Gasto máximo: {config.presupuesto:.2f} $ (se cobra en tu cuenta "
              "de la API de Anthropic).")
    print(f"{len(inst.evidencias)} evidencias · huella {inst.huella()[:16]}")
    try:
        resultado = auditar(inst, catalogo, config, modelo, previos, agentes, avisar=print)
    except ErrorModeloFatal as exc:
        print(f"Auditoría detenida: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if modelo is not None and not args.sin_cierre:
        resultado.cierre = _cierre_auditoria(base, args.dominio, inst, catalogo, config, previos, resultado)
    resultado.guardar(base / f"{args.dominio}.agentes.json")
    _guardar_hallazgos(base / f"{args.dominio}.auditoria.json", resultado.hallazgos())
    _actualizar_informe(base, args.dominio, args.empresa)
    print(f"\nGasto total: {resultado.coste:.3f} $ · {len(resultado.hallazgos())} hallazgos con evidencia")
    riesgos = resultado.riesgos()
    if riesgos:
        print("\nRiesgos señalados por los agentes:")
        for r in sorted(riesgos, key=lambda r: ["critica", "alta", "media", "baja"].index(r["gravedad"]))[:12]:
            print(f"  [{r['gravedad']}] {r['titulo']} ({_titulo_agente(r['agente'])})")
    peticiones = resultado.peticiones()
    if peticiones:
        print("\nDatos que faltan (pedir al cliente):")
        for p in peticiones:
            print(f"  {p['control_id']}: {p['que_falta']}")
    print(f"\nGuardado en {base / (args.dominio + '.agentes.json')}. El informe los incluye con "
          f"`informe --agentes` o al relanzar diagnosticar.")
    return 0


def _cierre_auditoria(base, dominio, inst, catalogo, config, previos, resultado, modelos=None):
    """Analista de riesgos, redactor y revisor sobre todos los hallazgos reunidos (con la entrevista, si la hay)."""
    from auditoria.agentes.cierre import cerrar
    from auditoria.agentes.motor import Gasto
    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.informe import combinar_hallazgos
    from auditoria.perfil import Perfil
    from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion

    fuentes, perfil = [previos, resultado.hallazgos()], None
    ruta_sesion = base / f"{dominio}.sesion.json"
    if ruta_sesion.exists():
        sesion = Sesion.abrir(ruta_sesion, dominio)
        fuentes.append(sesion.hallazgos())
        perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
    hallazgos = combinar_hallazgos(catalogo, *fuentes)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos, perfil)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos, basico_primero=not (perfil and perfil.es_mediana()))
    if modelos is None:
        from auditoria.entrevista.modelo import ModeloClaude

        modelos = {papel: ModeloClaude(modelo=c["modelo"]) for papel, c in config.cierre.items()}
    gasto = Gasto(config.presupuesto, config.precios)
    gasto.total = resultado.coste
    print("\nCierre: analista de riesgos, verificador, redactor y revisor de calidad...")
    cierre = cerrar(inst, catalogo, hallazgos, riesgos, acciones, resultado.riesgos(), modelos, config.cierre, gasto)
    resultado.coste += cierre.coste
    ver = cierre.verificacion
    if ver.get("estado") == "hecha":
        print(f"  Verificador: {ver['confirmados']} riesgos confirmados, {len(ver['descartados'])} descartados")
    print(f"  {cierre.estado} · {len(cierre.riesgos_extra)} riesgos propios de la empresa · {cierre.coste:.3f} $"
          f"{' · ' + cierre.error if cierre.error else ''}")
    return cierre


def _titulo_agente(nombre):
    from auditoria.instantanea import AGENTES

    return AGENTES[nombre][0]


def _empresa_de_sesion(ruta) -> str:
    """Nombre provisional de la empresa si no se da: «almaia.tech.sesion.json» → «almaia.tech» (no «almaia.tech.sesion»)."""
    nombre = ruta.name
    for fin in (".sesion.json", ".json"):
        if nombre.endswith(fin):
            return nombre[: -len(fin)]
    return ruta.stem


def _raiz_repositorio(desde=None):
    """Carpeta raíz de AuditorIA si se lanza desde dentro (o una subcarpeta), si no None."""
    from pathlib import Path

    actual = Path(desde or Path.cwd()).resolve()
    for carpeta in (actual, *list(actual.parents)[:4]):
        if (carpeta / "pyproject.toml").exists() and (carpeta / "src" / "auditoria").is_dir():
            return carpeta
    return None


def _carpeta_informes(desde=None):
    """La carpeta «informes» de la raíz del repositorio, aunque se lance desde una subcarpeta (p. ej. recolector\\windows).

    Así todo lo de un cliente acaba siempre en el mismo sitio. Fuera del repositorio, «informes» en la carpeta actual."""
    from pathlib import Path

    raiz = _raiz_repositorio(desde)
    return raiz / "informes" if raiz else Path("informes")


_SIN_REGISTRO = {"catalogo", "registro"}


def _anotar_orden(args, argv) -> None:
    """Deja en el registro de accesos qué orden se lanzó y sobre qué cliente (sin secretos ni contenido)."""
    from pathlib import Path

    from auditoria import registro

    if args.orden in _SIN_REGISTRO:
        return
    dominio = getattr(args, "dominio", None) or getattr(args, "cliente", None) or ""
    carpeta = getattr(args, "carpeta", None)
    if getattr(args, "sesion", None):
        base, de_sesion = _cliente_de_sesion(args.sesion)
        dominio = dominio or de_sesion or ""
        carpeta = carpeta or base
    registro.registrar(Path(carpeta) if carpeta else _carpeta_informes(), f"orden: {args.orden}", str(dominio))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auditoria", description="Diagnóstico de ciberseguridad para pymes")
    sub = parser.add_subparsers(dest="orden", required=True)
    sub.add_parser("catalogo", help="Valida el catálogo de controles y muestra un resumen").set_defaults(func=_cmd_catalogo)
    p = sub.add_parser("escanear", help="Comprobaciones pasivas de correo y DNS de un dominio")
    p.add_argument("dominio")
    p.add_argument("--json", action="store_true", help="Salida en JSON")
    p.add_argument("--sin-web", action="store_true", help="No visitar la web del dominio")
    p.add_argument("--sin-subdominios", action="store_true", help="No consultar subdominios en crt.sh")
    p.add_argument("--sin-exposicion", action="store_true",
                   help="No consultar servicios expuestos en Shodan InternetDB")
    p.add_argument("--salida", help="Guardar el resultado en este fichero JSON en lugar de en la carpeta del cliente")
    p.add_argument("--carpeta", default="informes", help="Carpeta del cliente (se guarda y se actualiza su informe)")
    p.set_defaults(func=_cmd_escanear)
    e = sub.add_parser("entrevistar", help="Entrevista guiada por IA sobre los controles no visibles desde fuera")
    e.add_argument("--sesion", required=True, help="Fichero JSON donde se guarda (y desde el que se retoma) la entrevista")
    e.add_argument("--empresa", help="Nombre de la empresa entrevistada")
    e.add_argument("--areas", help="Limitar a estas áreas, separadas por comas (por ejemplo mfa,copias)")
    e.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    e.add_argument("--sin-ia", action="store_true",
                   help="Sin IA ni créditos: preguntas del catálogo y elección del criterio por número")
    e.add_argument("--todas", action="store_true",
                   help="Preguntar también lo que la herramienta ya ha comprobado (por defecto se salta)")
    e.set_defaults(func=_cmd_entrevistar)
    i = sub.add_parser("informe", help="Rehace el informe del cliente con todo lo recogido (o con los ficheros que se indiquen)")
    i.add_argument("cliente", nargs="?", help="Dominio del cliente: junta todo lo guardado en la carpeta en un informe")
    i.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    i.add_argument("--escaneo", help="JSON guardado con: escanear DOMINIO --salida RUTA")
    i.add_argument("--m365", help="JSON guardado con: m365 --m365-tenant ... --salida RUTA")
    i.add_argument("--google", help="JSON guardado con: google --google-admin ... --salida RUTA")
    i.add_argument("--recolector", help="JSON guardado con: recolector DOMINIO ... (DOMINIO.recolector.json)")
    i.add_argument("--agentes", help="JSON guardado con: auditar DOMINIO (DOMINIO.auditoria.json)")
    i.add_argument("--sesion", help="Fichero de la entrevista")
    i.add_argument("--empresa", help="Nombre de la empresa (por defecto, el de la sesión)")
    i.add_argument("--dominio", help="Dominio (por defecto, el del escaneo)")
    i.add_argument("--salida", default="informes/informe.md", help="Fichero de salida (se crean .md y .html)")
    i.add_argument("--anterior", help="Instantánea .hallazgos.json del diagnóstico anterior, para comparar")
    i.set_defaults(func=_cmd_informe)
    cg = sub.add_parser("cliente", aliases=["empezar"],
                        help="RECOMENDADO: diagnóstico guiado de un cliente paso a paso (se retoma donde se quedó)")
    cg.add_argument("dominio")
    cg.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    cg.add_argument("--ia", action="store_true", help="Usar los agentes y la entrevista con IA (gasta créditos)")
    cg.add_argument("--estado", action="store_true", help="Solo enseñar qué está hecho y qué falta")
    cg.add_argument("--sin-panel", action="store_true", help="No abrir el panel al terminar")
    cg.add_argument("--puerto", type=int, default=8765)
    cg.set_defaults(func=_cmd_cliente)
    g = sub.add_parser("diagnosticar", help="Diagnóstico completo: escaneo, entrevista e informe")
    g.add_argument("dominio")
    g.add_argument("--empresa", help="Nombre de la empresa")
    g.add_argument("--sesion", help="Fichero de la entrevista (por defecto, en la carpeta de informes)")
    g.add_argument("--carpeta", default="informes", help="Carpeta donde se guardan escaneo, sesión e informe")
    g.add_argument("--areas", help="Limitar la entrevista a estas áreas, separadas por comas")
    g.add_argument("--sin-ia", action="store_true", help="Entrevista sin IA ni créditos")
    g.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    g.add_argument("--sin-web", action="store_true", help="No visitar la web del dominio")
    g.add_argument("--sin-subdominios", action="store_true", help="No consultar subdominios en crt.sh")
    g.add_argument("--sin-exposicion", action="store_true",
                   help="No consultar servicios expuestos en Shodan InternetDB")
    g.add_argument("--m365-tenant", help="Dominio o id del tenant de Microsoft 365 del cliente (opcional)")
    g.add_argument("--m365-app", help="Id de la aplicación de AuditorIA en Entra (o AUDITORIA_M365_APP)")
    g.add_argument("--m365-demo", nargs="?", const="premium", choices=["premium", "estandar"],
                   help="Usar la empresa de demostración de Microsoft 365 en lugar de un tenant real")
    g.add_argument("--defender", action="store_true",
                   help="Leer también equipos y vulnerabilidades de Microsoft Defender (permisos aparte)")
    g.add_argument("--anterior", help="Instantánea .hallazgos.json del diagnóstico anterior, para comparar")
    g.add_argument("--google-admin", help="Cuenta de administrador de Google Workspace del cliente (opcional)")
    g.add_argument("--google-demo", action="store_true",
                   help="Usar la empresa de demostración de Google Workspace en lugar de un dominio real")
    g.set_defaults(func=_cmd_diagnosticar)
    a = sub.add_parser("alta", help="Perfil del cliente y registro de la autorización firmada")
    a.add_argument("--sesion", required=True, help="Fichero de la sesión del cliente")
    a.add_argument("--empresa", help="Nombre de la empresa")
    a.add_argument("--dominio", help="Dominio del cliente")
    a.set_defaults(func=_cmd_alta)
    m = sub.add_parser("m365", help="Lee Microsoft 365 del cliente (solo lectura) y verifica controles")
    m.add_argument("--m365-tenant", help="Dominio (empresa.onmicrosoft.com) o id del tenant")
    m.add_argument("--demo", dest="m365_demo", nargs="?", const="premium", choices=["premium", "estandar"],
                   help="Empresa ficticia con respuestas reales de Graph (premium: Business Premium; "
                        "estandar: sin Entra ID P1 ni Intune)")
    m.add_argument("--m365-app", help="Id de la aplicación de AuditorIA en Entra (o AUDITORIA_M365_APP)")
    m.add_argument("--defender", action="store_true",
                   help="Leer también equipos y vulnerabilidades de Microsoft Defender (permisos aparte)")
    m.add_argument("--consentimiento", action="store_true", help="Solo muestra el enlace de consentimiento")
    m.add_argument("--salida", help="Guardar el resultado en este fichero JSON (para el informe)")
    m.add_argument("--dominio", help="Dominio del cliente: guarda en su carpeta y actualiza su informe")
    m.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    m.set_defaults(func=_cmd_m365)
    az = sub.add_parser("azure", help="Lee Azure del cliente (rol Lector) y verifica controles de la nube")
    az.add_argument("--tenant", help="Dominio (empresa.onmicrosoft.com) o id del tenant")
    az.add_argument("--demo", action="store_true", help="Suscripción ficticia con respuestas reales de Azure")
    az.add_argument("--app", help="Id de la aplicación de AuditorIA en Entra (o AUDITORIA_M365_APP)")
    az.add_argument("--salida", help="Guardar el resultado en este fichero JSON")
    az.add_argument("--dominio", help="Dominio del cliente: guarda en su carpeta y actualiza su informe")
    az.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    az.set_defaults(func=_cmd_azure)
    fl = sub.add_parser("filtraciones", help="Cuentas del dominio en filtraciones de datos (Have I Been Pwned)")
    fl.add_argument("dominio")
    fl.add_argument("--demo", action="store_true", help="Filtraciones ficticias para enseñar el resultado")
    fl.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    fl.set_defaults(func=_cmd_filtraciones)
    w = sub.add_parser("google", help="Lee Google Workspace del cliente (solo lectura) y verifica controles")
    w.add_argument("--google-admin", help="Cuenta de administrador del cliente (admin@empresa.es)")
    w.add_argument("--demo", dest="google_demo", action="store_true",
                   help="Empresa ficticia con respuestas reales de las API de Google")
    w.add_argument("--delegacion", action="store_true",
                   help="Solo muestra lo que el administrador del cliente debe autorizar")
    w.add_argument("--salida", help="Guardar el resultado en este fichero JSON (para el informe)")
    w.add_argument("--dominio", help="Dominio del cliente: guarda en su carpeta y actualiza su informe")
    w.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    w.set_defaults(func=_cmd_google)
    rv = sub.add_parser("revisar", help="Revisión del consultor: lista lo pendiente o fija el estado de un control")
    rv.add_argument("dominio")
    rv.add_argument("--carpeta", default="informes", help="Carpeta del diagnóstico")
    rv.add_argument("--control", help="Control a fijar")
    rv.add_argument("--estado", choices=[e.value for e in Estado], help="Estado que decide el consultor")
    rv.add_argument("--nota", help="Motivo, para el informe")
    rv.add_argument("--consultor", help="Nombre del consultor")
    rv.set_defaults(func=_cmd_revisar)
    fi = sub.add_parser("firmar", help="Firma el diagnóstico revisado y regenera el informe como definitivo")
    fi.add_argument("dominio")
    fi.add_argument("--consultor", required=True, help="Nombre del consultor que firma")
    fi.add_argument("--carpeta", default="informes", help="Carpeta del diagnóstico")
    fi.add_argument("--anterior", help="Instantánea .hallazgos.json del diagnóstico anterior, para comparar")
    fi.set_defaults(func=_cmd_firmar)
    wb = sub.add_parser("web", help="Panel del consultor y portal del cliente en el navegador (solo este equipo)")
    wb.add_argument("--carpeta", default="informes", help="Carpeta de los diagnósticos")
    wb.add_argument("--puerto", type=int, default=8765)
    wb.add_argument("--ia", action="store_true", help="Revisar con IA las pruebas que sube el cliente")
    wb.set_defaults(func=_cmd_web)
    pr = sub.add_parser("prueba", help="Revisa una prueba del cliente (captura, PDF, documento) para un control")
    pr.add_argument("--sesion", required=True, help="Fichero de la sesión del cliente")
    pr.add_argument("--control", required=True, help="Control al que corresponde (por ejemplo COP-03)")
    pr.add_argument("--fichero", required=True, help="PNG, JPG, PDF, DOCX o texto")
    pr.add_argument("--sin-ia", action="store_true", help="La revisa el consultor, sin IA ni créditos")
    pr.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    pr.set_defaults(func=_cmd_prueba)
    po = sub.add_parser("politica", help="Revisa un documento del cliente contra los puntos mínimos (INCIBE, RGPD)")
    po.add_argument("--tipo", help="Tipo de documento; sin él, muestra la lista")
    po.add_argument("--sesion", help="Fichero de la sesión del cliente")
    po.add_argument("--fichero", help="PDF, DOCX o texto")
    po.add_argument("--sin-ia", action="store_true", help="Lo revisa el consultor, sin IA ni créditos")
    po.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    po.set_defaults(func=_cmd_politica)
    ins = sub.add_parser("instantanea", help="Reúne las evidencias recogidas del cliente para los agentes")
    ins.add_argument("dominio")
    ins.add_argument("--carpeta", default="informes", help="Carpeta del diagnóstico")
    ins.add_argument("--empresa", help="Nombre de la empresa")
    ins.add_argument("--escaneo", help="JSON del escaneo (por defecto, DOMINIO.escaneo.json de la carpeta)")
    ins.add_argument("--m365", help="JSON de Microsoft 365 (por defecto, DOMINIO.m365.json de la carpeta)")
    ins.add_argument("--google", help="JSON de Google Workspace (por defecto, DOMINIO.google.json de la carpeta)")
    ins.add_argument("--ver", action="store_true", help="Solo muestra el resumen de la instantánea guardada")
    ins.set_defaults(func=_cmd_instantanea)
    rc = sub.add_parser("recolector", help="Incorpora los ficheros del recolector de equipos y red (Windows y Mac)")
    rc.add_argument("dominio")
    rc.add_argument("ficheros", nargs="*", help="Ficheros JSON del recolector o carpetas que los contienen")
    rc.add_argument("--carpeta", default="informes", help="Carpeta del diagnóstico")
    rc.add_argument("--empresa", help="Nombre de la empresa")
    rc.add_argument("--demo", action="store_true", help="Usar la gestoría de demostración en lugar de equipos reales")
    rc.add_argument("--sin-vulnerabilidades", action="store_true",
                    help="No consultar NVD/CISA las vulnerabilidades de los dispositivos de la red")
    rc.set_defaults(func=_cmd_recolector)
    fc = sub.add_parser("fichas", help="Hojas de identificación: marcar con el cliente usuarios, equipos y carpetas")
    fc.add_argument("dominio")
    fc.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    fc.add_argument("--consultor", help="Quién lo marca")
    fc.add_argument("--ver", action="store_true", help="Solo enseñar lo marcado")
    fc.set_defaults(func=_cmd_fichas)
    do = sub.add_parser("documento", help="Plan de auditoría (al empezar), acta de cierre (al entregar), carta de "
                                          "diagnóstico para que el cliente la enseñe a terceros o plantilla de "
                                          "normas de uso de la IA para el cliente")
    do.add_argument("tipo", choices=["plan", "acta", "carta", "normas-ia"])
    do.add_argument("dominio")
    do.add_argument("--carpeta", default="informes")
    do.set_defaults(func=_cmd_documento)
    bo = sub.add_parser("borrar", help="Borra todos los datos de un cliente (fin del plazo de conservación)")
    bo.add_argument("dominio")
    bo.add_argument("--carpeta", default="informes")
    bo.add_argument("--confirmar", action="store_true", help="Sin esto solo enseña lo que se borraría")
    bo.set_defaults(func=_cmd_borrar)
    ci = sub.add_parser("cifrar", help="Cifra los datos de clientes ya guardados (necesita AUDITORIA_CLAVE_DATOS)")
    ci.add_argument("--carpeta", default="informes")
    ci.set_defaults(func=_cmd_cifrar)
    cl = sub.add_parser("claves", help="Crea las claves para que la sonda entregue su resultado cifrado")
    cl.add_argument("--carpeta", default="informes")
    cl.add_argument("--reemplazar", action="store_true", help="Cambiar las claves (los .cifrado antiguos no se abrirán)")
    cl.set_defaults(func=_cmd_claves)
    cd = sub.add_parser("clave-datos", help="Guarda la contraseña de datos protegida por Windows (no hace falta la "
                                            "variable ni recordarla)")
    cd.add_argument("accion", choices=["crear", "guardar", "ver", "mostrar", "quitar"],
                    help="crear: genera una y la guarda; guardar: guarda la de la variable o una que escribas; "
                         "ver: de dónde sale; mostrar: enseñarla para apuntarla; quitar: borrarla de Windows")
    cd.set_defaults(func=_cmd_clave_datos)
    rg = sub.add_parser("registro", help="Registro de accesos a datos de clientes (y comprobar que no se ha tocado)")
    rg.add_argument("--carpeta", default="informes")
    rg.add_argument("--dominio", help="Solo este cliente")
    rg.add_argument("--ultimas", type=int, default=40, help="Cuántas entradas enseñar")
    rg.add_argument("--verificar", action="store_true", help="Solo comprobar la cadena de sellos")
    rg.set_defaults(func=_cmd_registro)
    cs = sub.add_parser("conservacion", help="Borra los datos en bruto de los clientes ya entregados (pasado el plazo)")
    cs.add_argument("--carpeta", default="informes")
    cs.add_argument("--dias", type=int, help="Días desde la entrega (por defecto 30 o AUDITORIA_DIAS_CONSERVACION)")
    cs.add_argument("--confirmar", action="store_true", help="Sin esto solo enseña lo que se borraría")
    cs.set_defaults(func=_cmd_conservacion)
    de = sub.add_parser("descifrar", help="Saca una copia legible de un fichero cifrado (p. ej. el informe)")
    de.add_argument("fichero")
    de.add_argument("--salida", help="Dónde guardar la copia (por defecto, NOMBRE-legible junto al original)")
    de.set_defaults(func=_cmd_descifrar)
    dm = sub.add_parser("demo", help="Empresa de demostración completa (todo ficticio) y panel abierto con el informe")
    dm.add_argument("--dominio", default="gestoria-demo.es")
    dm.add_argument("--empresa", default="Gestoría Demo, S.L.")
    dm.add_argument("--empleados", type=int, default=14, help="Desde 50 se evalúa como empresa mediana")
    dm.add_argument("--carpeta", default="informes")
    dm.add_argument("--puerto", type=int, default=8765)
    dm.add_argument("--sin-web", action="store_true", help="Solo prepara los datos y el informe, sin abrir el panel")
    dm.set_defaults(func=_cmd_demo)
    lt = sub.add_parser("lite", help="Diagnóstico lite gratuito: escaneo pasivo reducido y 10 preguntas")
    lt.add_argument("dominio")
    lt.add_argument("--respuestas", help="Respuestas sin preguntar: doble_factor=si,copias=no,... (si, no, nose)")
    lt.add_argument("--demo", action="store_true", help="Con la empresa ficticia, sin red")
    lt.add_argument("--con-exposicion", action="store_true",
                    help="Incluir servicios expuestos (Shodan InternetDB; la versión gratuita no permite uso comercial)")
    lt.add_argument("--abierto", action="store_true",
                    help="Enseñar todos los fallos con su arreglo (por defecto, como gancho, de lo comprobado solo el "
                         "más grave y del resto cuántos hay)")
    lt.add_argument("--json", action="store_true")
    lt.set_defaults(func=_cmd_lite)
    ls = sub.add_parser("lite-servidor", help="API pública del diagnóstico lite para el chatbot de la web")
    ls.add_argument("--host", default="127.0.0.1", help="Por defecto solo local; publicarla detrás de un proxy HTTPS")
    ls.add_argument("--puerto", type=int, default=8100)
    ls.add_argument("--carpeta", default="informes", help="Dónde se guardan los contactos que aceptan")
    ls.add_argument("--prueba", action="store_true", help="Sin correo: el código vuelve en la respuesta (solo local)")
    ls.set_defaults(func=_cmd_lite_servidor)
    sw = sub.add_parser("seguridad-web", help="Seguridad web: revisión sin atacar, verificador, revisión humana e "
                        "informe (acciones: verificar, analizar, estado, revisar, importar, informe, parar, motores)")
    sw.add_argument("accion", choices=["verificar", "analizar", "estado", "revisar", "importar", "informe", "parar",
                                       "motores"])
    sw.add_argument("dominio", nargs="?")
    sw.add_argument("fichero", nargs="?", help="Con importar: informe SARIF o JSON de otro motor")
    sw.add_argument("--demo", action="store_true", help="Web ficticia con fallos típicos (sin conexión)")
    sw.add_argument("--carpeta", default="informes", help="Carpeta del cliente")
    sw.add_argument("--hosts", help="Subdominios extra (tienen que figurar en la autorización), separados por comas")
    sw.add_argument("--ritmo", type=float, default=2.0, help="Peticiones por segundo como mucho (0,1 a 5)")
    sw.add_argument("--max-peticiones", type=int, default=400, help="Tope de peticiones de la revisión")
    sw.add_argument("--sin-superficie", action="store_true",
                    help="Con analizar: sin correo, DNS, subdominios ni partes legales (solo la web)")
    sw.add_argument("--con-exposicion", action="store_true",
                    help="Con analizar: servicios abiertos según Shodan (para uso comercial, API de pago)")
    sw.add_argument("--motor", default="externo", help="Con importar: daybreak, codex-security u otro nombre")
    sw.add_argument("--revisor", help="Con revisar: tu nombre")
    sw.add_argument("--aprobar", help="Con revisar: ids a aprobar, separados por comas")
    sw.add_argument("--descartar", help="Con revisar: ids a descartar, separados por comas")
    sw.add_argument("--nota", help="Con revisar: nota para los ids indicados")
    sw.add_argument("--respuestas", help="Con revisar: comprobaciones con el cliente, p. ej. doble-factor=no,copias=si")
    sw.add_argument("--borrador", action="store_true", help="Con informe: sacar borrador aunque falte revisión")
    sw.add_argument("--empresa", help="Con informe: nombre de la empresa")
    sw.set_defaults(func=_cmd_seguridad_web)
    au = sub.add_parser("auditar", help="Auditoría con un agente de IA por área sobre la instantánea de evidencias")
    au.add_argument("dominio")
    au.add_argument("--carpeta", default="informes", help="Carpeta del diagnóstico")
    au.add_argument("--empresa", help="Nombre de la empresa")
    au.add_argument("--agentes", help="Solo estos agentes, separados por comas (por ejemplo equipos,red)")
    au.add_argument("--sin-ia", action="store_true", help="Sin IA ni gasto: solo comprobaciones automáticas")
    au.add_argument("--presupuesto", type=float, help="Gasto máximo en dólares (por defecto, el de agentes.yaml)")
    au.add_argument("--config", help="Fichero de configuración de agentes (copia de agentes.yaml)")
    au.add_argument("--rehacer", action="store_true", help="Rehacer la instantánea antes de auditar")
    au.add_argument("--sin-cierre", action="store_true",
                    help="Sin analista de riesgos, redactor ni revisor (solo los agentes de área)")
    au.set_defaults(func=_cmd_auditar)
    args = parser.parse_args(argv)
    if getattr(args, "carpeta", None) == "informes":
        args.carpeta = str(_carpeta_informes())
    from auditoria.perfil import AltaCancelada

    _anotar_orden(args, argv)
    try:
        return args.func(args)
    except AltaCancelada:
        print("Alta cancelada; no se ha guardado nada.")
        return 1
    except cifrado.ErrorCifrado as exc:
        print(exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrumpido. Lo ya respondido en la entrevista está guardado y se retoma al relanzar.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
