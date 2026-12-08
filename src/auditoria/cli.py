"""Línea de comandos: catalogo, escanear, entrevistar, informe y diagnosticar."""

from __future__ import annotations

import argparse
import json
import sys

from auditoria.catalogo import cargar_catalogo
from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.fuentes import ClienteWebReal, FuenteCrtSh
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
        ruta.write_text(datos, encoding="utf-8")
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
    return 0


def _cmd_entrevistar(args) -> int:
    from pathlib import Path

    from auditoria.entrevista.entrevistador import Entrevistador, Sesion
    from auditoria.entrevista.modelo import ModeloClaude

    catalogo = cargar_catalogo()
    ruta = Path(args.sesion)
    sesion = Sesion.abrir(ruta, args.empresa or ruta.stem)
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
    Entrevistador(catalogo, modelo, preguntar=input, mostrar=print, **extra).entrevistar(sesion, areas)

    print(f"\nResultado guardado en {ruta}")
    for h in sesion.hallazgos():
        print(f"{_ICONO[h.estado]}{h.control_id}  {catalogo[h.control_id].titulo}: {h.resumen}")
    return 0


def _leer_json(ruta) -> object:
    """Lee JSON en UTF-8 o UTF-16 (PowerShell guarda en UTF-16 al redirigir con >)."""
    crudo = ruta.read_bytes()
    if crudo[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return json.loads(crudo.decode("utf-16"))
    return json.loads(crudo.decode("utf-8-sig"))


def _generar_informe(catalogo, fuentes, empresa, dominio, salida) -> list:
    """Combina hallazgos, calcula riesgos y plan, y escribe el informe en Markdown y HTML."""
    from pathlib import Path

    from auditoria.html import markdown_a_html
    from auditoria.informe import DatosInforme, combinar_hallazgos, generar_informe
    from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion

    hallazgos = combinar_hallazgos(catalogo, *fuentes)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos)
    nombre = empresa or dominio or "Empresa"
    texto = generar_informe(DatosInforme(nombre, dominio, catalogo, hallazgos, riesgos, acciones))
    salida = Path(salida).with_suffix(".md")
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text(texto, encoding="utf-8")
    pagina = salida.with_suffix(".html")
    pagina.write_text(markdown_a_html(texto, f"Diagnóstico de ciberseguridad: {nombre}"), encoding="utf-8")
    print(f"Informe guardado en {pagina} (ábrelo con doble clic) y en {salida}")
    for r in riesgos[:3]:
        print(f"  Riesgo {r.nivel_texto:<8} {r.nivel:>2}/25  {r.escenario.nombre}")
    print(f"  Acciones: {sum(a.plazo_dias == 30 for a in acciones)} a 30 días, "
          f"{sum(a.plazo_dias == 90 for a in acciones)} a 90, {sum(a.plazo_dias == 180 for a in acciones)} a 180")
    return riesgos


def _cmd_informe(args) -> int:
    from pathlib import Path

    from auditoria.modelos import Hallazgo

    if not args.escaneo and not args.sesion:
        print("Indica al menos --escaneo o --sesion.", file=sys.stderr)
        return 2
    catalogo = cargar_catalogo()
    fuentes, empresa, dominio = [], args.empresa, args.dominio
    try:
        if args.escaneo:
            datos = _leer_json(Path(args.escaneo))
            escaneo = [Hallazgo.model_validate(h) for h in datos]
            fuentes.append(escaneo)
            dominio = dominio or next((h.evidencia.get("dominio") for h in escaneo if h.evidencia.get("dominio")), None)
        if args.sesion:
            sesion = _leer_json(Path(args.sesion))
            fuentes.append([Hallazgo.model_validate(c["hallazgo"]) for c in sesion["controles"].values()])
            empresa = empresa or sesion.get("empresa")
    except (OSError, ValueError, KeyError) as exc:
        print(f"No se pudo leer la entrada: {exc}", file=sys.stderr)
        return 2
    _generar_informe(catalogo, fuentes, empresa, dominio, args.salida)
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
    print(f"1/3 Escaneo pasivo de {dominio}...")
    ctx = Contexto(resolutor=ResolutorDNS(), web=None if args.sin_web else ClienteWebReal(),
                   ct=None if args.sin_subdominios else FuenteCrtSh())
    escaneo = escanear_dominio(dominio, ctx, catalogo)
    ruta_escaneo = base / f"{dominio}.escaneo.json"
    ruta_escaneo.parent.mkdir(parents=True, exist_ok=True)
    ruta_escaneo.write_text(json.dumps([h.model_dump(mode="json") for h in escaneo], ensure_ascii=False, indent=2),
                            encoding="utf-8")
    n = {e: sum(1 for h in escaneo if h.estado == e) for e in Estado}
    print(f"    {n[Estado.CUMPLE]} cumplen, {n[Estado.PARCIAL]} parciales, {n[Estado.NO_CUMPLE]} no cumplen, "
          f"{n[Estado.NO_EVALUADO]} sin evaluar. Guardado en {ruta_escaneo}")

    print("\n2/3 Entrevista")
    sesion = Sesion.abrir(Path(args.sesion) if args.sesion else base / f"{dominio}.sesion.json", args.empresa or dominio)
    extra = {}
    if args.sin_ia:
        from auditoria.entrevista.sin_ia import AVISO_SIN_IA, ModeloSinIA

        modelo, extra["aviso"] = ModeloSinIA(), AVISO_SIN_IA
    else:
        from auditoria.entrevista.modelo import ModeloClaude

        modelo = ModeloClaude(modelo=args.modelo)
    areas = args.areas.split(",") if args.areas else None
    Entrevistador(catalogo, modelo, preguntar=input, mostrar=print, **extra).entrevistar(sesion, areas)

    print("\n3/3 Informe")
    _generar_informe(catalogo, [escaneo, sesion.hallazgos()], sesion.empresa, dominio, base / f"{dominio}.md")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auditoria", description="Diagnóstico de ciberseguridad para pymes")
    sub = parser.add_subparsers(dest="orden", required=True)
    sub.add_parser("catalogo", help="Valida el catálogo de controles y muestra un resumen").set_defaults(func=_cmd_catalogo)
    p = sub.add_parser("escanear", help="Comprobaciones pasivas de correo y DNS de un dominio")
    p.add_argument("dominio")
    p.add_argument("--json", action="store_true", help="Salida en JSON")
    p.add_argument("--sin-web", action="store_true", help="No visitar la web del dominio")
    p.add_argument("--sin-subdominios", action="store_true", help="No consultar subdominios en crt.sh")
    p.add_argument("--salida", help="Guardar también el resultado en este fichero JSON (para el informe)")
    p.set_defaults(func=_cmd_escanear)
    e = sub.add_parser("entrevistar", help="Entrevista guiada por IA sobre los controles no visibles desde fuera")
    e.add_argument("--sesion", required=True, help="Fichero JSON donde se guarda (y desde el que se retoma) la entrevista")
    e.add_argument("--empresa", help="Nombre de la empresa entrevistada")
    e.add_argument("--areas", help="Limitar a estas áreas, separadas por comas (por ejemplo mfa,copias)")
    e.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    e.add_argument("--sin-ia", action="store_true",
                   help="Sin IA ni créditos: preguntas del catálogo y elección del criterio por número")
    e.set_defaults(func=_cmd_entrevistar)
    i = sub.add_parser("informe", help="Riesgos, plan de acción e informe a partir del escaneo y la entrevista")
    i.add_argument("--escaneo", help="JSON guardado con: escanear DOMINIO --salida RUTA")
    i.add_argument("--sesion", help="Fichero de la entrevista")
    i.add_argument("--empresa", help="Nombre de la empresa (por defecto, el de la sesión)")
    i.add_argument("--dominio", help="Dominio (por defecto, el del escaneo)")
    i.add_argument("--salida", default="informes/informe.md", help="Fichero de salida (se crean .md y .html)")
    i.set_defaults(func=_cmd_informe)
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
    g.set_defaults(func=_cmd_diagnosticar)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
