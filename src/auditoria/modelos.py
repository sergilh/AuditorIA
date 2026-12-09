"""Modelos de datos comunes: controles del catálogo y hallazgos."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Estado(str, Enum):
    CUMPLE = "cumple"
    PARCIAL = "parcial"
    NO_CUMPLE = "no_cumple"
    NO_APLICA = "no_aplica"
    NO_EVALUADO = "no_evaluado"


class Respaldo(str, Enum):
    """Qué respalda el estado de un hallazgo."""

    VERIFICADO = "verificado"  # comprobado por código o con prueba aportada
    DECLARADO = "declarado"  # solo lo dice el cliente


class Severidad(str, Enum):
    BAJA = "baja"
    MEDIA = "media"
    ALTA = "alta"
    CRITICA = "critica"


class Metodo(str, Enum):
    ESCANEO = "escaneo"  # consultas pasivas a fuentes públicas
    CONECTOR = "conector"  # lectura autorizada de M365 / Google Workspace
    PRUEBA = "prueba"  # captura o documento aportado
    ENTREVISTA = "entrevista"  # declaración del cliente
    RECOLECTOR = "recolector"  # datos leídos en los equipos con el recolector (solo lectura)


class Criterios(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cumple: str
    parcial: str
    no_cumple: str


class Referencias(BaseModel):
    """Correspondencias normativas. Los códigos deben validarse por un consultor."""

    model_config = ConfigDict(extra="forbid")

    cis: list[str] = Field(default_factory=list)
    nist_csf: list[str] = Field(default_factory=list)
    nis2: list[str] = Field(default_factory=list)
    rgpd: list[str] = Field(default_factory=list)
    ens: list[str] = Field(default_factory=list)
    iso27001: list[str] = Field(default_factory=list)
    ai_act: list[str] = Field(default_factory=list)  # Reglamento (UE) 2024/1689 de IA, artículos
    iso42001: list[str] = Field(default_factory=list)  # ISO/IEC 42001:2023, anexo A
    leyes: list[str] = Field(default_factory=list)  # obligaciones legales de legal.LEYES (lssi, ley2_2023...)


class Control(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z]{2,4}-\d{2}$")
    area: str
    titulo: str
    descripcion: str
    critico: bool = False
    severidad_si_falla: Severidad
    metodos: list[Metodo]
    comprobacion: str | None = None  # id de la comprobación automática, si existe
    preguntas: list[str] = Field(default_factory=list)
    pruebas_aceptadas: list[str] = Field(default_factory=list)
    criterios: Criterios
    recomendacion: str
    esfuerzo: Literal["bajo", "medio", "alto"] = "medio"
    coste_orientativo: str = "A valorar"
    referencias: Referencias
    # básico: lo mínimo para cualquier pyme (CIS IG1 y lo esencial de INCIBE); avanzado: lo que se espera de una
    # empresa mediana (CIS IG2). En las pequeñas, los avanzados se informan como mejoras y no cuentan en la situación.
    nivel: Literal["basico", "avanzado"] = "basico"
    # Solo se exige si el perfil cumple alguna de estas condiciones (legal.CONDICIONES); vacío = siempre.
    aplica_si: list[Literal["mediana", "venta_online", "proveedor_nis2", "datos_sensibles"]] = Field(
        default_factory=list)


class Hallazgo(BaseModel):
    control_id: str
    estado: Estado
    respaldo: Respaldo
    severidad: Severidad
    resumen: str
    detalles: list[str] = Field(default_factory=list)
    evidencia: dict = Field(default_factory=dict)
