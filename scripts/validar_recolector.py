"""Valida ficheros generados por el recolector en un equipo real (se usa en CI con Windows y macOS)."""

import sys
from dataclasses import asdict
from pathlib import Path

from auditoria.instantanea import Instantanea
import tempfile

from auditoria.recolector.importar import (FORMATO_RESTAURACION, FORMATO_SONDA, es_resultado_sonda, extraer_zip, leer,
                                           normalizar)

OBLIGATORIAS = ("equipo", "sistema", "parches", "antivirus", "cortafuegos", "administradores", "bloqueo",
                "servicios", "copias", "software", "errores")

claves = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--claves=")), None)
argumentos = [a for a in sys.argv[1:] if not a.startswith("--")]
rutas = [p for a in argumentos for p in (sorted(Path(a).glob("*.json")) + sorted(Path(a).glob("*.zip"))
                                           + sorted(Path(a).glob("*.zip.cifrado"))
                                           if Path(a).is_dir() else [Path(a)])]
if "--cifrado" in sys.argv and not any(r.name.endswith(".zip.cifrado") for r in rutas):
    sys.exit("La sonda no ha dejado el resultado cifrado.")
if "--cifrado" in sys.argv and any(r.suffix == ".json" or r.name.endswith(".zip") for r in rutas):
    sys.exit("La sonda ha dejado ficheros sin cifrar junto al cifrado.")
temporal = Path(tempfile.mkdtemp())
rutas = [x for r in rutas for x in (extraer_zip(r, temporal / r.name, Path(claves) if claves else None)
                                    if es_resultado_sonda(r) else [r])]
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
        minimo = next((int(a.split("=", 1)[1]) for a in sys.argv if a.startswith("--sonda-minimo=")), 0)
        if sum(o.get("estado") == "leido" for o in datos["objetivos"]) < minimo:
            sys.exit(f"La sonda leyó menos de {minimo} equipos a la vez.")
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
    if datos.get("sistema_operativo") == "windows":
        fallidas = [k for k in ("compartidos", "cuentas_locales", "inicios_fallidos") if k in (datos.get("errores") or {})]
        if fallidas or datos.get("laps") is None or datos.get("navegadores") is None:
            sys.exit(f"{ruta.name}: fallaron las secciones {fallidas}: {datos.get('errores')}")
        print(f"  compartidos: {[c.get('nombre') for c in datos.get('compartidos') or []]}")
        print(f"  cuentas locales: {len(datos.get('cuentas_locales') or [])}, laps: {datos.get('laps')}")
        print(f"  inicios fallidos: {(datos.get('inicios_fallidos') or {}).get('total')}")
        registros = datos.get("registros")
        if not isinstance(registros, dict) or not registros.get("diarios"):
            sys.exit(f"{ruta.name}: no se leyeron los registros: {(datos.get('errores') or {}).get('registros')}")
        print(f"  registros: seguridad {registros.get('dias_seguridad')} días, auditoría "
              f"{len(registros.get('auditoria') or {})} subcategorías, hora {registros.get('hora_origen')}, "
              f"servicios {[x.get('nombre') for x in (registros.get('servicios_vigilancia') or [])]}")
    if datos.get("sistema_operativo") == "linux" and not isinstance(datos.get("registros"), dict):
        sys.exit(f"{ruta.name}: faltan los registros de Linux")
    if "--internet" in sys.argv:
        internet = datos.get("internet")
        if not isinstance(internet, dict) or internet.get("control_dns") != "resuelve" or not internet.get("dns"):
            sys.exit(f"{ruta.name}: no se hicieron las pruebas de salida (internet = {internet!r}, "
                     f"errores = {datos.get('errores')})")
        print(f"  internet: dns {[(x['dominio'], x['local']['estado']) for x in internet['dns']]}, "
              f"puertos {internet.get('puertos')}")
    if "--red" in sys.argv:
        red = datos.get("red")
        if not isinstance(red, dict) or not red.get("segmento"):
            sys.exit(f"{ruta.name}: no se revisó la red local (red = {red!r}, errores = {datos.get('errores')})")
        print(f"  red: {red['segmento']} por {red.get('tarjeta')}, {len(red.get('dispositivos') or [])} dispositivos")
if "--sonda-leida" in sys.argv and not sondas:
    sys.exit("Falta el resumen de la sonda (sonda.json).")
print("Ficheros válidos.")
