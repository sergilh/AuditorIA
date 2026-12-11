"""Punto de entrada del contenedor de la revisión web.

Lee /entrada/orden.json (dominio y alcance ya autorizados), ejecuta la revisión y escribe /salida/resultado.json.
No recibe claves, no escribe fuera de /salida y no conoce a otros clientes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ENTRADA = Path("/entrada")
SALIDA = Path("/salida")


def main() -> int:
    try:
        orden = json.loads((ENTRADA / "orden.json").read_text(encoding="utf-8"))
        dominio = str(orden["dominio"]).lower().strip(".")
        hosts = [str(h).lower() for h in orden.get("hosts", [])]
    except (OSError, KeyError, ValueError) as exc:
        print(f"Orden no válida: {exc}", file=sys.stderr)
        return 2
    from auditoria.escaneo.fuentes import ClienteWebReal
    from auditoria.seguridad_web import alcance as alc
    from auditoria.seguridad_web.servicio import analizar

    try:
        a = alc.Alcance(dominio, [h for h in hosts if h not in (dominio, f"www.{dominio}")])
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    res = analizar(dominio, ClienteWebReal(tiempo_limite=15, solo_publicas=True, agente=alc.AGENTE), a,
                   resolutor=None, parada=ENTRADA / "PARAR")
    (SALIDA / "resultado.json").write_text(res.model_dump_json(indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
