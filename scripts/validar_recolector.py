"""Valida ficheros generados por el recolector en un equipo real (se usa en CI con Windows y macOS)."""

import sys
from dataclasses import asdict
from pathlib import Path

from auditoria.instantanea import Instantanea
import tempfile

from auditoria.recolector.importar import FORMATO_RESTAURACION, FORMATO_SONDA, extraer_zip, leer, normalizar

OBLIGATORIAS = ("equipo", "sistema", "parches", "antivirus", "cortafuegos", "administradores", "bloqueo",
                "servicios", "copias", "software", "errores")

argumentos = [a for a in sys.argv[1:] if not a.startswith("--")]
rutas = [p for a in argumentos for p in (sorted(Path(a).glob("*.json")) + sorted(Path(a).glob("*.zip"))
                                           if Path(a).is_dir() else [Path(a)])]
temporal = Path(tempfile.mkdtemp())
rutas = [x for r in rutas for x in (extraer_zip(r, temporal / r.stem) if r.suffix == ".zip" else [r])]
if not rutas:
    sys.exit("No se ha generado ningún fichero.")
sondas = 0
for ruta in rutas:
    datos = leer(ruta)
    if datos.get("formato") == FORMATO_SONDA:
        sondas += 1
        print(f"{ruta.name}: sonda en {datos.get('equipo_sonda')}")
        for o in datos["objetivos"]:
            print(f"  {o.get('equipo')}: {o.get('estado')} {o.get('motivo') or ''}")
        if "--sonda-leida" in sys.argv and not any(o.get("estado") == "leido" for o in datos["objetivos"]):
            sys.exit("La sonda no pudo leer ningún equipo a distancia.")
        continue
    if datos.get("formato") == FORMATO_RESTAURACION:
        print(f"{ruta.name}: restauración {datos}")
        if "--restauracion" in sys.argv and (datos["comparados"] != 13 or datos["coinciden"] != 13):
            sys.exit("La prueba de restauración no ha comparado bien los 13 ficheros de ejemplo.")
        continue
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
    if "--red" in sys.argv:
        red = datos.get("red")
        if not isinstance(red, dict) or not red.get("segmento"):
            sys.exit(f"{ruta.name}: no se revisó la red local (red = {red!r}, errores = {datos.get('errores')})")
        print(f"  red: {red['segmento']} por {red.get('tarjeta')}, {len(red.get('dispositivos') or [])} dispositivos")
if "--sonda-leida" in sys.argv and not sondas:
    sys.exit("Falta el resumen de la sonda (sonda.json).")
print("Ficheros válidos.")
