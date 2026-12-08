"""Carga y validación del catálogo de controles (ficheros YAML)."""

from __future__ import annotations

from pathlib import Path

import yaml

from auditoria.modelos import Control

RAIZ_CATALOGO = Path(__file__).resolve().parents[2] / "catalogo"


class ErrorCatalogo(ValueError):
    pass


def cargar_catalogo(directorio: Path = RAIZ_CATALOGO) -> dict[str, Control]:
    """Lee todos los YAML del directorio y devuelve los controles por id."""
    controles: dict[str, Control] = {}
    ficheros = sorted(directorio.glob("*.yaml"))
    if not ficheros:
        raise ErrorCatalogo(f"No hay ficheros YAML en {directorio}")
    for fichero in ficheros:
        datos = yaml.safe_load(fichero.read_text(encoding="utf-8")) or []
        if not isinstance(datos, list):
            raise ErrorCatalogo(f"{fichero.name}: se esperaba una lista de controles")
        for entrada in datos:
            try:
                control = Control.model_validate(entrada)
            except Exception as exc:  # pydantic.ValidationError
                ident = entrada.get("id", "?") if isinstance(entrada, dict) else "?"
                raise ErrorCatalogo(f"{fichero.name}, control {ident}: {exc}") from exc
            if control.id in controles:
                raise ErrorCatalogo(f"Id duplicado: {control.id}")
            controles[control.id] = control
    return controles
