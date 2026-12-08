"""Valida ficheros generados por el recolector en un equipo real (se usa en CI con Windows y macOS)."""

import sys
from dataclasses import asdict
from pathlib import Path

from auditoria.instantanea import Instantanea
from auditoria.recolector.importar import leer, normalizar

OBLIGATORIAS = ("equipo", "sistema", "parches", "antivirus", "cortafuegos", "administradores", "bloqueo",
                "servicios", "copias", "software", "errores")

rutas = [p for a in sys.argv[1:] for p in (sorted(Path(a).glob("*.json")) if Path(a).is_dir() else [Path(a)])]
if not rutas:
    sys.exit("No se ha generado ningún fichero.")
for ruta in rutas:
    datos = leer(ruta)
    faltan = [k for k in OBLIGATORIAS if k not in datos]
    if faltan:
        sys.exit(f"{ruta.name}: faltan secciones {faltan}")
    equipo = normalizar(datos, Instantanea(dominio="ci.local"))
    print(f"{ruta.name}: {len(datos.get('software') or [])} programas")
    for clave, valor in asdict(equipo).items():
        print(f"  {clave}: {valor}")
    if not equipo.nombre or equipo.nombre == "?" or not equipo.version:
        sys.exit(f"{ruta.name}: no se leyó el nombre o la versión del sistema")
    if equipo.cortafuegos_ok is None:
        sys.exit(f"{ruta.name}: no se leyó el cortafuegos")
print("Ficheros válidos.")
