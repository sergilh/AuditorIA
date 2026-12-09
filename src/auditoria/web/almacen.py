"""Dónde se guardan los diagnósticos de la web. Ahora en una carpeta local, con los mismos ficheros que la
línea de órdenes; la interfaz está pensada para cambiarla por Supabase sin tocar la web."""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from auditoria import cifrado
from auditoria.entrevista.entrevistador import Sesion
from auditoria.modelos import Hallazgo

_DOMINIO = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


class AlmacenLocal:
    def __init__(self, carpeta: Path):
        self.carpeta = Path(carpeta)
        self.carpeta.mkdir(parents=True, exist_ok=True)
        self._indice = self.carpeta / "portal.json"

    # ---------- clientes

    def ruta(self, dominio: str, sufijo: str) -> Path:
        if not _DOMINIO.match(dominio):
            raise ValueError(f"Dominio no válido: {dominio}")
        return self.carpeta / f"{dominio}.{sufijo}"

    def dominios(self) -> list[str]:
        return sorted(p.name.removesuffix(".sesion.json") for p in self.carpeta.glob("*.sesion.json"))

    def sesion(self, dominio: str, empresa: str = "") -> Sesion:
        return Sesion.abrir(self.ruta(dominio, "sesion.json"), empresa or dominio)

    def existe(self, dominio: str) -> bool:
        return self.ruta(dominio, "sesion.json").exists()

    def hallazgos(self, dominio: str, sufijo: str) -> list[Hallazgo]:
        ruta = self.ruta(dominio, f"{sufijo}.json")
        if not ruta.exists():
            return []
        return [Hallazgo.model_validate(h) for h in json.loads(cifrado.leer_texto(ruta))]

    def guardar_hallazgos(self, dominio: str, sufijo: str, hallazgos: list[Hallazgo]) -> None:
        cifrado.escribir_texto(self.ruta(dominio, f"{sufijo}.json"),
                               json.dumps([h.model_dump(mode="json") for h in hallazgos], ensure_ascii=False, indent=2))

    def ficheros_de(self, dominio: str) -> list[Path]:
        """Todo lo guardado de un cliente: diagnóstico, evidencias, equipos, pruebas e informes."""
        self.ruta(dominio, "x")  # valida el dominio
        otros = [d for d in self.dominios() if d != dominio and d.startswith(dominio + ".")]
        propios = [p for p in self.carpeta.iterdir() if p.is_file() and p.name.startswith(dominio + ".")
                   and not any(p.name.startswith(o + ".") for o in otros)]
        carpetas = [self.carpeta / "recolector" / dominio, self.carpeta / "pruebas" / dominio]
        return sorted(propios) + [c for c in carpetas if c.exists()]

    def borrar(self, dominio: str) -> list[Path]:
        """Borra todos los datos del cliente y su enlace del portal (fin del plazo de conservación)."""
        import shutil

        rutas = self.ficheros_de(dominio)
        for r in rutas:
            shutil.rmtree(r) if r.is_dir() else r.unlink()
        indice = {t: d for t, d in self._leer_indice().items() if d != dominio}
        if self._indice.exists():
            cifrado.escribir_texto(self._indice, json.dumps(indice, indent=2))
        return rutas

    # ---------- acceso del cliente al portal

    def _leer_indice(self) -> dict[str, str]:
        return json.loads(cifrado.leer_texto(self._indice)) if self._indice.exists() else {}

    def token(self, dominio: str) -> str:
        indice = self._leer_indice()
        for token, d in indice.items():
            if d == dominio:
                return token
        token = secrets.token_urlsafe(24)
        indice[token] = dominio
        cifrado.escribir_texto(self._indice, json.dumps(indice, indent=2))
        return token

    def dominio_de(self, token: str) -> str | None:
        return self._leer_indice().get(token)

    # ---------- ficheros de prueba (la web sí los guarda: el consultor tiene que poder abrirlos)

    def guardar_fichero(self, dominio: str, nombre: str, datos: bytes) -> Path:
        carpeta = self.carpeta / "pruebas" / dominio
        carpeta.mkdir(parents=True, exist_ok=True)
        limpio = re.sub(r"[^\w.-]", "_", Path(nombre).name)[-80:] or "fichero"
        ruta = carpeta / f"{secrets.token_hex(4)}-{limpio}"
        return cifrado.escribir_bytes(ruta, datos)

    def fichero(self, dominio: str, nombre: str) -> Path | None:
        ruta = (self.carpeta / "pruebas" / dominio / Path(nombre).name)
        return ruta if ruta.is_file() else None
