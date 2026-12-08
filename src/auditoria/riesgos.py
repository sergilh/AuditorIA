"""Análisis de riesgos (MAGERIT simplificado) y plan de acción a partir de los hallazgos.

Todo es determinista: el mismo conjunto de hallazgos da siempre los mismos riesgos y acciones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from auditoria.modelos import Control, Estado, Hallazgo, Respaldo, Severidad

RUTA_ESCENARIOS = Path(__file__).resolve().parents[2] / "riesgos" / "escenarios.yaml"

# Cuánto mitiga cada control según su estado. No evaluado cuenta como no mitigado (criterio prudente).
_MITIGACION = {Estado.CUMPLE: 1.0, Estado.PARCIAL: 0.5, Estado.NO_CUMPLE: 0.0, Estado.NO_EVALUADO: 0.0}
_MITIGACION_DECLARADA = 0.75  # un "cumple" solo declarado no vale lo mismo que uno verificado


class Escenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^R\d{2}$")
    nombre: str
    descripcion: str
    probabilidad_base: int = Field(ge=1, le=5)
    impacto: int = Field(ge=1, le=5)
    dimensiones: list[str]
    controles: list[str]


def cargar_escenarios(catalogo: dict[str, Control], ruta: Path = RUTA_ESCENARIOS) -> list[Escenario]:
    escenarios = [Escenario.model_validate(e) for e in yaml.safe_load(ruta.read_text(encoding="utf-8"))]
    for e in escenarios:
        desconocidos = [c for c in e.controles if c not in catalogo]
        if desconocidos:
            raise ValueError(f"{e.id}: controles que no están en el catálogo: {desconocidos}")
    return escenarios


def nivel_texto(nivel: int) -> str:
    if nivel >= 16:
        return "crítico"
    if nivel >= 10:
        return "alto"
    if nivel >= 5:
        return "medio"
    return "bajo"


@dataclass
class Riesgo:
    escenario: Escenario
    probabilidad: int
    impacto: int
    cobertura: float  # 0 a 1: cuánto mitigan las salvaguardas
    justificacion: str
    controles_debiles: list[str] = field(default_factory=list)
    sin_evaluar: list[str] = field(default_factory=list)

    @property
    def nivel(self) -> int:
        return self.probabilidad * self.impacto

    @property
    def nivel_texto(self) -> str:
        return nivel_texto(self.nivel)


def _mitigacion(h: Hallazgo) -> float:
    if h.estado == Estado.CUMPLE and h.respaldo == Respaldo.DECLARADO:
        return _MITIGACION_DECLARADA
    return _MITIGACION[h.estado]


def evaluar_riesgos(escenarios: list[Escenario], catalogo: dict[str, Control],
                    hallazgos: dict[str, Hallazgo]) -> list[Riesgo]:
    riesgos = []
    for e in escenarios:
        peso_total = cubierto = 0.0
        debiles, sin_evaluar = [], []
        for cid in e.controles:
            h = hallazgos.get(cid)
            estado = h.estado if h else Estado.NO_EVALUADO
            if estado == Estado.NO_APLICA:
                continue
            peso = 2.0 if catalogo[cid].critico else 1.0
            peso_total += peso
            cubierto += peso * (_mitigacion(h) if h else 0.0)
            if estado in (Estado.NO_CUMPLE, Estado.PARCIAL):
                debiles.append(cid)
            elif estado == Estado.NO_EVALUADO:
                sin_evaluar.append(cid)
        cobertura = cubierto / peso_total if peso_total else 1.0
        # Con cobertura total la probabilidad baja a 1; sin cobertura se queda en la base.
        probabilidad = max(1, round(e.probabilidad_base - (e.probabilidad_base - 1) * cobertura))
        partes = [f"Salvaguardas eficaces al {cobertura:.0%}."]
        if debiles:
            partes.append("Débiles: " + ", ".join(debiles) + ".")
        if sin_evaluar:
            partes.append("Sin evaluar (se consideran no mitigadas): " + ", ".join(sin_evaluar) + ".")
        riesgos.append(Riesgo(e, probabilidad, e.impacto, cobertura, " ".join(partes), debiles, sin_evaluar))
    return sorted(riesgos, key=lambda r: (-r.nivel, r.escenario.id))


@dataclass
class Accion:
    control_id: str
    descripcion: str
    plazo_dias: int
    responsable: str  # empresa | proveedor_it | consultor
    motivo: str
    riesgos: list[str] = field(default_factory=list)


_ORDEN_SEVERIDAD = {Severidad.CRITICA: 0, Severidad.ALTA: 1, Severidad.MEDIA: 2, Severidad.BAJA: 3}
_AREAS_TECNICAS = {"correo", "dns", "web", "exposicion", "parches"}


def _plazo(control: Control, h: Hallazgo, en_riesgo_alto: bool) -> int:
    if h.severidad == Severidad.CRITICA or control.critico:
        return 30
    if h.severidad == Severidad.ALTA:
        return 30 if en_riesgo_alto and h.estado == Estado.NO_CUMPLE else 90
    if h.severidad == Severidad.MEDIA:
        return 90
    return 180


def plan_de_accion(catalogo: dict[str, Control], hallazgos: dict[str, Hallazgo], riesgos: list[Riesgo]) -> list[Accion]:
    riesgos_por_control: dict[str, list[Riesgo]] = {}
    for r in riesgos:
        for cid in r.escenario.controles:
            riesgos_por_control.setdefault(cid, []).append(r)
    acciones = []
    for cid, h in hallazgos.items():
        control = catalogo[cid]
        relacionados = riesgos_por_control.get(cid, [])
        en_riesgo_alto = any(r.nivel >= 10 for r in relacionados)
        ids_riesgo = [r.escenario.id for r in relacionados]
        if h.estado in (Estado.NO_CUMPLE, Estado.PARCIAL):
            acciones.append(Accion(
                control_id=cid,
                descripcion=control.recomendacion,
                plazo_dias=_plazo(control, h, en_riesgo_alto),
                responsable="proveedor_it" if control.area in _AREAS_TECNICAS else "empresa",
                motivo=h.resumen,
                riesgos=ids_riesgo,
            ))
        elif h.estado == Estado.CUMPLE and h.respaldo == Respaldo.DECLARADO and control.pruebas_aceptadas:
            if control.critico:
                acciones.append(Accion(cid, "Aportar prueba: " + "; ".join(control.pruebas_aceptadas), 30,
                                       "consultor", "Declarado por el cliente, pendiente de verificar.", ids_riesgo))
        elif h.estado == Estado.NO_EVALUADO and (control.critico or en_riesgo_alto):
            acciones.append(Accion(cid, f"Evaluar «{control.titulo}» con el cliente o con una prueba.",
                                   30 if control.critico else 90, "consultor",
                                   "No se pudo evaluar en este diagnóstico.", ids_riesgo))
    return sorted(acciones, key=lambda a: (a.plazo_dias, _ORDEN_SEVERIDAD[hallazgos[a.control_id].severidad],
                                           a.control_id))
