"""Diagnóstico guiado de un cliente con una sola orden: `auditoria cliente DOMINIO`.

Enseña en qué punto está cada paso y hace, en orden, lo que falta:
alta y autorización → escaneo externo → equipos y red (recolector) → comprobaciones automáticas →
entrevista corta (solo lo que no se ha podido comprobar) → informe → panel.

Se puede cortar en cualquier momento y volver a lanzar: retoma donde se quedó.
La seguridad no cambia por ir más rápido:
- sin autorización firmada solo se hace lo público (escaneo pasivo) y la entrevista;
- el recolector se lanza como administrador con la ventana de Windows de siempre (el usuario la acepta o no),
  deja su resultado en una carpeta temporal propia, se importa (cifrado si hay clave) y la copia temporal se borra;
- nada usa la IA ni gasta créditos salvo que se pida con --ia.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

DIAS_ESCANEO_VIGENTE = 7
SCRIPT_WINDOWS = Path("recolector") / "windows" / "recolector.ps1"


@dataclass
class Paso:
    nombre: str
    hecho: bool
    detalle: str


def _dias(ruta: Path) -> float | None:
    return (time.time() - ruta.stat().st_mtime) / 86400 if ruta.exists() else None


def _hace(dias: float | None) -> str:
    if dias is None:
        return ""
    if dias < 1:
        return "hoy"
    return "ayer" if dias < 2 else f"hace {int(dias)} días"


def _comillas_ps(texto: str) -> str:
    """Cadena literal de PowerShell (entre comillas simples; una comilla simple se dobla)."""
    return "'" + texto.replace("'", "''") + "'"


def lanzar_recolector_windows(script: Path, salida: Path, red: bool, confirmar: bool = True) -> int:
    """Abre el recolector como administrador (Windows pide permiso) y espera a que termine.

    confirmar: al final enseña qué contiene el fichero y pide aceptarlo (o verlo, o borrarlo) antes de entregarlo."""
    argumentos = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", f'"{script}"', "-Salida", f'"{salida}"']
    if red:
        argumentos += ["-Red", "-Dominio"]
    if not confirmar:
        argumentos.append("-SinConfirmar")
    orden = ("Start-Process -FilePath powershell -Verb RunAs -Wait -ArgumentList "
             + ",".join(_comillas_ps(a) for a in argumentos))
    return subprocess.run(["powershell", "-NoProfile", "-Command", orden], check=False).returncode


class Guia:
    def __init__(self, dominio: str, base: Path, ejecutar: Callable[[list[str]], int],
                 preguntar: Callable[[str], str] | None = None, mostrar: Callable[[str], None] | None = None,
                 usar_ia: bool = False, es_windows: bool | None = None,
                 lanzar_recolector: Callable[[Path, Path, bool], int] = lanzar_recolector_windows,
                 raiz: Path | None = None):
        self.dominio = dominio
        self.base = Path(base)
        self._ejecutar = ejecutar
        self.preguntar = preguntar or (lambda texto: input(texto))
        self.mostrar = mostrar or (lambda texto: print(texto))
        self.usar_ia = usar_ia
        self.es_windows = sys.platform == "win32" if es_windows is None else es_windows
        self.lanzar_recolector = lanzar_recolector
        self.raiz = raiz or self.base.parent

    def ejecutar(self, orden: list[str]) -> int:
        codigo = self._ejecutar(orden)
        if codigo == 130:  # Ctrl+C dentro del paso: se para la guía entera, no solo ese paso
            raise KeyboardInterrupt
        return codigo

    # ------------------------------------------------------------ estado

    def ruta(self, sufijo: str) -> Path:
        return self.base / f"{self.dominio}.{sufijo}"

    def sesion(self):
        from auditoria.entrevista.entrevistador import Sesion

        ruta = self.ruta("sesion.json")
        return Sesion.abrir(ruta, self.dominio) if ruta.exists() else None

    def autorizada(self) -> bool:
        s = self.sesion()
        return bool(s and s.perfil and s.perfil.get("autorizacion", {}).get("firmada"))

    def ficheros_equipos(self) -> list[Path]:
        carpeta = self.base / "recolector" / self.dominio
        return sorted(p for p in carpeta.glob("*.json") if p.name.startswith("auditoria-")) if carpeta.exists() else []

    def temas_pendientes(self) -> int:
        from auditoria.catalogo import cargar_catalogo
        from auditoria.cli import _temas_resueltos
        from auditoria.entrevista.entrevistador import controles_de_entrevista

        sesion = self.sesion()
        omitir, incluir = _temas_resueltos(self.base, self.dominio, sesion)
        hechos = {cid for cid, e in (sesion.controles if sesion else {}).items() if "hallazgo" in e}
        return sum(1 for c in controles_de_entrevista(cargar_catalogo(), None, incluir)
                   if c.id not in omitir and c.id not in hechos)

    def pasos(self) -> list[Paso]:
        sesion = self.sesion()
        alta = bool(sesion and sesion.perfil)
        escaneo = _dias(self.ruta("escaneo.json"))
        equipos = self.ficheros_equipos()
        pendientes = self.temas_pendientes()
        auditoria = _dias(self.ruta("auditoria.json"))
        informe = _dias(self.ruta("html"))
        return [
            Paso("Alta y autorización", alta,
                 ("autorización firmada" if self.autorizada() else "SIN autorización: solo lo público")
                 if alta else "falta"),
            Paso("Escaneo externo (correo, dominio, web)", escaneo is not None and escaneo <= DIAS_ESCANEO_VIGENTE,
                 _hace(escaneo) or "falta"),
            Paso("Equipos y red (recolector)", bool(equipos),
                 f"{len(equipos)} equipo{'s' if len(equipos) != 1 else ''}, "
                 f"{_hace(_dias(equipos[-1]))}" if equipos else "falta"),
            Paso("Comprobaciones por áreas", auditoria is not None, _hace(auditoria) or "falta"),
            Paso("Entrevista corta", pendientes == 0,
                 "completa" if pendientes == 0 else f"quedan {pendientes} temas"),
            Paso("Informe", informe is not None, _hace(informe) or "falta"),
        ]

    def enseñar(self) -> None:
        self.mostrar(f"\nDiagnóstico de {self.dominio} (carpeta {self.base})")
        for i, p in enumerate(self.pasos(), 1):
            self.mostrar(f"  [{'x' if p.hecho else ' '}] {i}. {p.nombre:<40} {p.detalle}")
        self.mostrar("")

    # ------------------------------------------------------------ preguntas

    def si_no(self, texto: str, defecto: bool) -> bool:
        opciones = "[S/n]" if defecto else "[s/N]"
        while True:
            r = self.preguntar(f"{texto} {opciones} ").strip().lower()
            if r == "":
                return defecto
            if r in ("s", "si", "sí", "y", "yes"):
                return True
            if r in ("n", "no"):
                return False
            if r in ("salir", "exit", "q"):
                raise KeyboardInterrupt
            self.mostrar("Responde s o n (o «salir»).")

    # ------------------------------------------------------------ pasos

    def alta(self) -> bool:
        if self.sesion() and self.sesion().perfil:
            return True
        self.mostrar("1. Alta del cliente: perfil de la empresa y autorización firmada.")
        return self.ejecutar(["alta", "--sesion", str(self.ruta("sesion.json")), "--dominio", self.dominio]) == 0

    def escaneo(self) -> None:
        dias = _dias(self.ruta("escaneo.json"))
        if dias is not None and dias <= DIAS_ESCANEO_VIGENTE:
            return
        if dias is not None and not self.si_no(f"El escaneo externo es de {_hace(dias)}. ¿Repetirlo?", True):
            return
        self.mostrar("\n2. Escaneo externo pasivo (solo información pública del dominio)...")
        self.ejecutar(["escanear", self.dominio, "--carpeta", str(self.base)])

    def equipos(self) -> None:
        if not self.autorizada():
            self.mostrar("\n3. Equipos y red: se salta porque no consta autorización firmada (hace falta para "
                         "revisar equipos y red del cliente). Regístrala con el alta y vuelve a lanzar.")
            return
        ficheros = self.ficheros_equipos()
        if ficheros and not self.si_no(f"\n3. Ya hay datos de {len(ficheros)} equipo(s) "
                                       f"({_hace(_dias(ficheros[-1]))}). ¿Volver a pasar el recolector?", False):
            return
        self.mostrar("\n3. Equipos y red")
        opciones = ["  1) Revisar ahora este equipo y la red de la oficina (Windows pedirá permiso de administrador)"
                    if self.es_windows else "  1) (solo en Windows) Revisar ahora este equipo",
                    "  2) Ya tengo los ficheros del recolector o de la sonda (de otros equipos)",
                    "  3) Saltar por ahora"]
        self.mostrar("\n".join(opciones))
        while True:
            r = self.preguntar("Elige 1, 2 o 3: ").strip().lower()
            if r in ("1", "2", "3"):
                break
            if r in ("salir", "exit", "q"):
                raise KeyboardInterrupt
        if r == "1" and self.es_windows:
            self._recolector_aqui()
        elif r == "1":
            self.mostrar("En Mac o Linux, lanza en el equipo: sudo bash recolector/macos/recolector.sh (o "
                         "recolector/linux/recolector.sh) y vuelve aquí con la opción 2.")
        elif r == "2":
            carpeta = self.preguntar("Carpeta o fichero con los resultados (Intro para saltar): ").strip().strip('"')
            if carpeta:
                self.ejecutar(["recolector", self.dominio, carpeta, "--carpeta", str(self.base)])

    def _recolector_aqui(self) -> None:
        script = (self.raiz / SCRIPT_WINDOWS).resolve()
        if not script.exists():
            self.mostrar(f"No encuentro el recolector en {script}. Lanza esta orden desde la carpeta de AuditorIA.")
            return
        temporal = Path(tempfile.mkdtemp(prefix="auditoria-recolector-"))
        try:
            self.mostrar("Se abrirá una ventana azul de administrador: acepta el aviso de Windows. Solo lee, no cambia "
                         "nada. Tarda unos minutos (la red, más); al final enseña qué contiene el fichero y pregunta si "
                         "se entrega (S), se ve antes (V) o se borra (N).")
            if self.lanzar_recolector(script, temporal, True) != 0:
                self.mostrar("No se pudo abrir como administrador (¿se canceló el aviso de Windows?). "
                             "Vuelve a lanzar la orden cuando quieras.")
                return
            resultados = sorted(temporal.glob("auditoria-*.json"))
            if not resultados:
                self.mostrar("El recolector no dejó resultado: o se eligió no entregarlo (se borra) o se cerró con un "
                             "error. Vuelve a lanzar la orden cuando quieras.")
                return
            self.ejecutar(["recolector", self.dominio, str(temporal), "--carpeta", str(self.base)])
        finally:
            # El resultado en bruto no se deja suelto: ya está importado (y cifrado si hay clave).
            shutil.rmtree(temporal, ignore_errors=True)
            if temporal.exists():
                self.mostrar(f"AVISO: no se pudo borrar la copia temporal {temporal}; bórrala a mano.")

    def comprobaciones(self) -> None:
        self.mostrar("\n4. Comprobaciones por áreas" + (" con los agentes de IA" if self.usar_ia else
                                                         " (automáticas, sin IA ni gasto)") + "...")
        orden = ["auditar", self.dominio, "--carpeta", str(self.base), "--rehacer"]
        self.ejecutar(orden if self.usar_ia else orden + ["--sin-ia"])

    def entrevista(self) -> None:
        pendientes = self.temas_pendientes()
        if pendientes == 0:
            return
        from auditoria.entrevista.entrevistador import SEGUNDOS_POR_TEMA

        minutos = max(1, round(pendientes * SEGUNDOS_POR_TEMA / 60))
        if not self.si_no(f"\n5. Entrevista corta: {pendientes} temas que la herramienta no puede comprobar sola "
                          f"(unos {minutos} min, se guarda tras cada respuesta). ¿Hacerla ahora?", True):
            self.mostrar("   Sin entrevista el informe lo indicará («Falta la entrevista»).")
            return
        orden = ["entrevistar", "--sesion", str(self.ruta("sesion.json"))]
        self.ejecutar(orden if self.usar_ia else orden + ["--sin-ia"])

    def recorrer(self) -> int:
        self.enseñar()
        try:
            if not self.alta():
                return 2
            self.escaneo()
            self.equipos()
            self.comprobaciones()
            self.entrevista()
            self.mostrar("\n6. Informe")
            self.ejecutar(["informe", self.dominio, "--carpeta", str(self.base)])
        except (KeyboardInterrupt, EOFError):
            self.mostrar("\nParado. Lo hecho está guardado; vuelve a lanzar la misma orden para seguir.")
            return 1
        self.enseñar()
        return 0


def hay_clave_ia() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))
