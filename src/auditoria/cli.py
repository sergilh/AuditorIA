"""Línea de comandos: `auditoria catalogo` y `auditoria escanear <dominio>`."""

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
    if args.json:
        print(json.dumps([h.model_dump(mode="json") for h in hallazgos], ensure_ascii=False, indent=2))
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auditoria", description="Diagnóstico de ciberseguridad para pymes")
    sub = parser.add_subparsers(dest="orden", required=True)
    sub.add_parser("catalogo", help="Valida el catálogo de controles y muestra un resumen").set_defaults(func=_cmd_catalogo)
    p = sub.add_parser("escanear", help="Comprobaciones pasivas de correo y DNS de un dominio")
    p.add_argument("dominio")
    p.add_argument("--json", action="store_true", help="Salida en JSON")
    p.add_argument("--sin-web", action="store_true", help="No visitar la web del dominio")
    p.add_argument("--sin-subdominios", action="store_true", help="No consultar subdominios en crt.sh")
    p.set_defaults(func=_cmd_escanear)
    e = sub.add_parser("entrevistar", help="Entrevista guiada por IA sobre los controles no visibles desde fuera")
    e.add_argument("--sesion", required=True, help="Fichero JSON donde se guarda (y desde el que se retoma) la entrevista")
    e.add_argument("--empresa", help="Nombre de la empresa entrevistada")
    e.add_argument("--areas", help="Limitar a estas áreas, separadas por comas (por ejemplo mfa,copias)")
    e.add_argument("--modelo", default="claude-opus-5-5", help="Modelo de Claude")
    e.add_argument("--sin-ia", action="store_true",
                   help="Sin IA ni créditos: preguntas del catálogo y elección del criterio por número")
    e.set_defaults(func=_cmd_entrevistar)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
