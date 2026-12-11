"""Datos del servicio de seguridad web: hallazgos, revisión humana y resultado guardado."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from auditoria.modelos import Severidad

FORMATO = "auditoria-seguridad-web"
ORDEN_SEVERIDAD = {Severidad.CRITICA: 0, Severidad.ALTA: 1, Severidad.MEDIA: 2, Severidad.BAJA: 3}


class EstadoRevision(str, Enum):
    PENDIENTE = "pendiente"
    APROBADO = "aprobado"
    DESCARTADO = "descartado"


class Revision(BaseModel):
    estado: EstadoRevision = EstadoRevision.PENDIENTE
    revisor: str = ""
    fecha: str = ""
    nota: str = ""


class Prueba(BaseModel):
    """Cómo repetir el hallazgo con una petición GET independiente (la usa el verificador)."""

    url: str
    patron: str = ""  # expresión regular que debe aparecer en el cuerpo (o en la cabecera indicada)
    cabecera: str = ""  # si se busca en una cabecera en vez de en el cuerpo
    estados: list[int] = Field(default_factory=lambda: [200])
    binario: bool = False  # fichero no textual: basta con el estado y un tipo de contenido que no sea HTML


class HallazgoWeb(BaseModel):
    id: str
    tipo: str
    titulo: str
    severidad: Severidad
    descripcion: str
    url: str = ""
    evidencia: dict = Field(default_factory=dict)  # nunca secretos: solo nombres, versiones y estados
    arreglo: str = ""  # texto o bloque listo para copiar
    referencias: list[str] = Field(default_factory=list)  # CWE, CVE...
    kev: bool = False  # alguna CVE está en el catálogo KEV de CISA (se está explotando)
    motor: str = "auditoria"
    prueba: Prueba | None = None
    confirmado: bool | None = None  # None: no se puede repetir automáticamente (lo confirma el consultor)
    confirmacion: str = ""
    revision: Revision = Field(default_factory=Revision)

    @staticmethod
    def nuevo_id(tipo: str, clave: str) -> str:
        return f"{tipo}-{hashlib.sha256(clave.encode()).hexdigest()[:8]}"


class Manual(BaseModel):
    """Comprobación que hace el consultor con el cliente o con un acceso de solo lectura al panel."""

    id: str
    pregunta: str
    si_falla: str  # título del hallazgo si la respuesta es «no»
    severidad: Severidad
    arreglo: str = ""
    respuesta: str = ""  # si / no / ns / no_aplica
    nota: str = ""


class ResultadoWeb(BaseModel):
    formato: str = FORMATO
    version: int = 1
    dominio: str
    fecha: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    hosts: list[str] = Field(default_factory=list)
    verificacion: str = ""  # cómo se comprobó que el dominio es del cliente
    demo: bool = False
    peticiones: int = 0
    parado: bool = False
    motivo_parada: str = ""
    paginas: list[str] = Field(default_factory=list)
    tecnologias: dict = Field(default_factory=dict)
    motores: list[dict] = Field(default_factory=list)
    registro_peticiones: list[dict] = Field(default_factory=list)  # método, URL, estado y hora (sin contenido)
    hallazgos: list[HallazgoWeb] = Field(default_factory=list)
    manuales: list[Manual] = Field(default_factory=list)

    def ordenados(self, solo_aprobados: bool = False) -> list[HallazgoWeb]:
        hs = [h for h in self.hallazgos if not solo_aprobados or h.revision.estado == EstadoRevision.APROBADO]
        return sorted(hs, key=lambda h: (ORDEN_SEVERIDAD[h.severidad], not h.kev, h.titulo))

    def pendientes(self) -> list[HallazgoWeb]:
        return [h for h in self.hallazgos if h.revision.estado == EstadoRevision.PENDIENTE]

    def manuales_pendientes(self) -> list[Manual]:
        return [m for m in self.manuales if not m.respuesta]


def nota(hallazgos: list[HallazgoWeb]) -> str:
    """Nota de la A a la F: la F en cuanto hay algo crítico; la A sin nada por encima de baja."""
    cuenta = {s: sum(1 for h in hallazgos if h.severidad == s) for s in Severidad}
    if cuenta[Severidad.CRITICA] or any(h.kev for h in hallazgos):
        return "F"
    if cuenta[Severidad.ALTA] >= 2:
        return "E"
    if cuenta[Severidad.ALTA] == 1:
        return "D"
    if cuenta[Severidad.MEDIA] >= 3:
        return "C"
    if cuenta[Severidad.MEDIA]:
        return "B"
    return "A"


def severidad_cvss(cvss: float | None) -> Severidad:
    if cvss is None:
        return Severidad.MEDIA
    if cvss >= 9:
        return Severidad.CRITICA
    if cvss >= 7:
        return Severidad.ALTA
    if cvss >= 4:
        return Severidad.MEDIA
    return Severidad.BAJA
