"""Instantánea de evidencias: todo lo recogido de un cliente, en un formato único.

Los agentes no tocan la red ni las cuentas del cliente: leen esta instantánea. Cada evidencia tiene un
identificador estable que los agentes deben citar; un hallazgo «verificado» sin una cita válida se rechaza.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from auditoria.modelos import Control, Hallazgo

VERSION = 1

# Un agente por área. Cada uno revisa estas áreas del catálogo.
AGENTES: dict[str, tuple[str, list[str]]] = {
    "identidad": ("Identidad y accesos", ["mfa", "contrasenas", "accesos"]),
    "equipos": ("Equipos", ["proteccion", "inventario"]),
    "parches": ("Parches y software", ["parches"]),
    "red": ("Red interna", ["red"]),
    "correo": ("Correo y dominio", ["correo", "dns"]),
    "exposicion": ("Exposición externa y web", ["web", "exposicion"]),
    "copias": ("Copias de seguridad", ["copias"]),
    "datos": ("Datos y nube", ["datos"]),
    "gobierno": ("Gobierno, personas y obligaciones legales", ["gobierno", "formacion", "incidentes", "proveedores",
                                                                 "legal"]),
    "ia": ("Uso de IA", ["ia"]),
}

Fuente = Literal["escaneo", "m365", "google", "intune", "defender", "recolector", "documento", "declaracion"]


class ErrorInstantanea(ValueError):
    pass


def agente_de_area(area_catalogo: str) -> str:
    for nombre, (_, areas) in AGENTES.items():
        if area_catalogo in areas:
            return nombre
    raise ErrorInstantanea(f"El área del catálogo {area_catalogo!r} no tiene agente asignado.")


def _ahora() -> datetime:
    return datetime.now(timezone.utc)


class Evidencia(BaseModel):
    """Un dato observado. `datos` guarda lo leído tal cual, sin interpretar."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._:/-]{2,159}$")
    fuente: Fuente
    agente: str
    sujeto: str  # dominio, equipo, usuario (seudónimo), red...
    tipo: str  # qué se observó: cifrado_disco, mfa_usuarios, resultado_control...
    datos: dict = Field(default_factory=dict)
    recogida: datetime = Field(default_factory=_ahora)
    control_id: str | None = None  # si la evidencia ya corresponde a un control del catálogo

    @field_validator("agente")
    @classmethod
    def _agente_conocido(cls, v: str) -> str:
        if v not in AGENTES:
            raise ValueError(f"agente desconocido: {v}")
        return v


class Recogida(BaseModel):
    """Una pasada de una fuente: cuándo, qué abarcó y qué no se pudo leer."""

    model_config = ConfigDict(extra="forbid")

    fuente: Fuente
    fecha: datetime = Field(default_factory=_ahora)
    alcance: str = ""
    demostracion: bool = False
    faltan: dict[str, str] = Field(default_factory=dict)


class Instantanea(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = VERSION
    dominio: str
    empresa: str = ""
    creada: datetime = Field(default_factory=_ahora)
    sal: str = Field(default_factory=lambda: secrets.token_hex(16))
    # seudónimo → nombre real. Solo para el consultor: no se envía a los agentes ni entra en la huella.
    seudonimos: dict[str, str] = Field(default_factory=dict)
    recogidas: list[Recogida] = Field(default_factory=list)
    evidencias: list[Evidencia] = Field(default_factory=list)

    # --- añadir -------------------------------------------------------------------------------------

    def agregar(self, evidencia: Evidencia) -> Evidencia:
        if any(e.id == evidencia.id for e in self.evidencias):
            raise ErrorInstantanea(f"Evidencia duplicada: {evidencia.id}")
        self.evidencias.append(evidencia)
        return evidencia

    def registrar(self, recogida: Recogida) -> None:
        self.recogidas.append(recogida)

    def seudonimo(self, valor: str, prefijo: str = "usuario") -> str:
        """Nombre estable y no reversible para un usuario o equipo, propio de esta instantánea."""
        firma = hmac.new(bytes.fromhex(self.sal), valor.strip().lower().encode(), hashlib.sha256).hexdigest()
        alias = f"{prefijo}-{firma[:8]}"
        self.seudonimos.setdefault(alias, valor.strip())
        return alias

    def revelar(self, texto: str) -> str:
        """Cambia los seudónimos por los nombres reales, para lo que lee el consultor o el cliente."""
        for alias, real in self.seudonimos.items():
            texto = texto.replace(alias, real)
        return texto

    def ocultar(self, texto: str) -> str:
        """Lo contrario de revelar: cambia nombres reales conocidos y correos por seudónimos."""
        import re

        for alias, real in sorted(self.seudonimos.items(), key=lambda x: -len(x[1])):
            texto = re.sub(rf"(?<![\w.@-]){re.escape(real)}(?![\w@-])", alias, texto, flags=re.IGNORECASE)
        return re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", lambda m: self.seudonimo(m.group(0)), texto)

    def para_agentes(self) -> dict:
        """Lo que pueden ver los agentes: todo menos la sal y la tabla de seudónimos."""
        return self.model_dump(mode="json", exclude={"sal", "seudonimos"})

    # --- consultar ----------------------------------------------------------------------------------

    def obtener(self, ident: str) -> Evidencia | None:
        return next((e for e in self.evidencias if e.id == ident), None)

    def buscar(self, agente: str | None = None, tipo: str | None = None, sujeto: str | None = None,
               fuente: str | None = None, control_id: str | None = None) -> list[Evidencia]:
        return [e for e in self.evidencias
                if (agente is None or e.agente == agente) and (tipo is None or e.tipo == tipo)
                and (sujeto is None or e.sujeto == sujeto) and (fuente is None or e.fuente == fuente)
                and (control_id is None or e.control_id == control_id)]

    def para_agente(self, agente: str) -> list[Evidencia]:
        if agente not in AGENTES:
            raise ErrorInstantanea(f"Agente desconocido: {agente}")
        return self.buscar(agente=agente)

    def citas_invalidas(self, ids: Iterable[str], agente: str | None = None) -> list[str]:
        """Ids que no existen (o, con `agente`, que no son de ese agente). Vacío = todas válidas."""
        malos = []
        for i in ids:
            e = self.obtener(i)
            if e is None or (agente is not None and e.agente != agente):
                malos.append(i)
        return malos

    def resumen(self) -> dict[str, dict[str, int]]:
        """Número de evidencias por agente y fuente."""
        tabla: dict[str, dict[str, int]] = {a: {} for a in AGENTES}
        for e in self.evidencias:
            tabla[e.agente][e.fuente] = tabla[e.agente].get(e.fuente, 0) + 1
        return tabla

    def huella(self) -> str:
        """SHA-256 del contenido, para dejar constancia en el informe de qué datos se analizaron."""
        datos = self.para_agentes()
        return hashlib.sha256(json.dumps(datos, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

    # --- fichero ------------------------------------------------------------------------------------

    def guardar(self, ruta: Path) -> Path:
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        from auditoria import cifrado

        return cifrado.escribir_texto(ruta, self.model_dump_json(indent=2))

    @classmethod
    def cargar(cls, ruta: Path) -> Instantanea:
        from auditoria import cifrado

        datos = json.loads(cifrado.leer_texto(Path(ruta)))
        if datos.get("version") != VERSION:
            raise ErrorInstantanea(f"Versión de instantánea no soportada: {datos.get('version')}")
        return cls.model_validate(datos)


_FUENTE_DE_HALLAZGO = {"Microsoft 365": "m365", "Google Workspace": "google"}


def desde_hallazgos(inst: Instantanea, hallazgos: Iterable[Hallazgo], catalogo: dict[str, Control],
                    fuente: Fuente | None = None) -> list[Evidencia]:
    """Incorpora resultados ya calculados (escaneo, M365, Google) como evidencias de su control.

    Se guarda el resultado de la comprobación y los datos que la apoyan; un control sin evaluar
    no se incorpora, porque no aporta nada que observar.
    """
    nuevas = []
    for h in hallazgos:
        if h.estado.value == "no_evaluado":
            continue
        origen = fuente or _FUENTE_DE_HALLAZGO.get(str(h.evidencia.get("fuente")), "escaneo")
        control = catalogo[h.control_id]
        nuevas.append(inst.agregar(Evidencia(
            id=f"{origen}/{h.control_id.lower()}",
            fuente=origen,
            agente=agente_de_area(control.area),
            sujeto=str(h.evidencia.get("dominio") or inst.dominio),
            tipo="resultado_comprobacion",
            control_id=h.control_id,
            # Los detalles de M365 y Google llevan correos de usuarios: a los agentes les llegan con seudónimos.
            datos=json.loads(inst.ocultar(json.dumps(
                {"estado": h.estado.value, "resumen": h.resumen, "detalles": h.detalles,
                 "datos": {k: v for k, v in h.evidencia.items() if k != "fuente"}}, ensure_ascii=False))),
        )))
    return nuevas
