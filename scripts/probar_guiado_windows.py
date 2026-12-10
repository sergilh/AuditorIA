"""Prueba en Windows real (CI): clave de datos con DPAPI y recolector lanzado como administrador por la orden guiada.

Solo se ejecuta en el runner de GitHub Actions. Sin -Red: no se escanea la red de GitHub.
"""

import shutil
import sys
from pathlib import Path

from auditoria import cifrado
from auditoria.guiado import lanzar_recolector_windows

# 1. Clave de datos protegida por Windows: se guarda, se usa, no queda en claro y se quita.
cifrado.guardar_en_windows("contrasena-de-prueba-ci")
assert cifrado.origen() == "windows", cifrado.origen()
assert cifrado._contrasena() == "contrasena-de-prueba-ci"
assert b"contrasena" not in cifrado.almacen_windows().read_bytes()
ruta = Path("ci-dpapi.json")
cifrado.escribir_texto(ruta, "dato")
assert cifrado.esta_cifrado(ruta.read_bytes()) and cifrado.leer_texto(ruta) == "dato"
assert cifrado.quitar_de_windows() and cifrado.origen() is None
print("DPAPI: bien")

# 2. El recolector lanzado como administrador, con espacios y comilla en la ruta de salida.
salida = Path("salida guiada de o'neil").resolve()
shutil.rmtree(salida, ignore_errors=True)
salida.mkdir()
codigo = lanzar_recolector_windows(Path("recolector/windows/recolector.ps1").resolve(), salida, False, confirmar=False)
resultados = list(salida.glob("auditoria-*.json"))
print("Recolector guiado:", codigo, [r.name for r in resultados])
sys.exit(0 if codigo == 0 and resultados else 1)
