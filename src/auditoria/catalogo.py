"""Carga y validación del catálogo de controles (ficheros YAML)."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from auditoria.modelos import Control

RAIZ_CATALOGO = Path(__file__).resolve().parents[2] / "catalogo"
# AUDITORIA_CATALOGO permite probar otro catálogo (p. ej. catalogo-plan) sin tocar el por defecto.

# Orden de la entrevista y del informe: de lo general y fácil de contestar a lo más técnico.
AREAS = {
    "gobierno": "Gobierno de la seguridad",
    "inventario": "Inventario de equipos y datos",
    "mfa": "Autenticación multifactor",
    "contrasenas": "Contraseñas y cuentas",
    "accesos": "Altas, bajas y permisos",
    "copias": "Copias de seguridad",
    "proteccion": "Protección de los equipos",
    "parches": "Actualizaciones",
    "red": "Red y wifi",
    "correo": "Correo electrónico",
    "dns": "Dominio y DNS",
    "web": "Web",
    "exposicion": "Exposición en internet",
    "formacion": "Formación del personal",
    "incidentes": "Gestión de incidentes",
    "proveedores": "Proveedores",
    "datos": "Protección de datos personales",
    "legal": "Obligaciones legales",
    "ia": "Uso de inteligencia artificial",
}
ORDEN_AREAS = list(AREAS)


class ErrorCatalogo(ValueError):
    pass


def cargar_catalogo(directorio: Path | None = None) -> dict[str, Control]:
    """Lee todos los YAML del directorio y devuelve los controles por id."""
    if directorio is None:
        directorio = Path(os.environ["AUDITORIA_CATALOGO"]) if os.environ.get("AUDITORIA_CATALOGO") else RAIZ_CATALOGO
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
