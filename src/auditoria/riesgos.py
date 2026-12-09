"""Análisis de riesgos (MAGERIT simplificado) y plan de acción a partir de los hallazgos.

Todo es determinista: el mismo conjunto de hallazgos da siempre los mismos riesgos y acciones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from auditoria.modelos import Control, Estado, Hallazgo, Respaldo, Severidad
from auditoria.perfil import Perfil

RUTA_ESCENARIOS = Path(__file__).resolve().parents[2] / "riesgos" / "escenarios.yaml"

# Cuánto mitiga cada control según su estado. No evaluado cuenta como no mitigado (criterio prudente).
# "No aplica" cuenta como protegido: el riesgo que cubre ese control no existe en la empresa.
_MITIGACION = {Estado.CUMPLE: 1.0, Estado.PARCIAL: 0.5, Estado.NO_CUMPLE: 0.0, Estado.NO_EVALUADO: 0.0,
               Estado.NO_APLICA: 1.0}
_MITIGACION_DECLARADA = 0.75  # un "cumple" solo declarado no vale lo mismo que uno verificado

# Peso de cada salvaguarda dentro de un escenario según lo grave que es que falle: así unas copias que no
# funcionan pesan más en el ransomware que, por ejemplo, el bloqueo automático de la pantalla.
_PESO_SEVERIDAD = {Severidad.CRITICA: 3.0, Severidad.ALTA: 2.0, Severidad.MEDIA: 1.0, Severidad.BAJA: 0.5}


def peso_control(control: Control) -> float:
    return max(_PESO_SEVERIDAD[control.severidad_si_falla], 3.0 if control.critico else 0.0)


def _redondear(x: float) -> int:
    """Redondeo comercial (2,5 → 3); round() de Python redondea al par y bajaba algunos riesgos."""
    return int(x + 0.5)


class Escenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^R\d{2}$")
    nombre: str
    descripcion: str
    probabilidad_base: int = Field(ge=1, le=5)
    impacto: int = Field(ge=1, le=5)
    dimensiones: list[str]
    controles: list[str]
    ajustes: dict[str, dict[str, int]] = Field(default_factory=dict)  # factor de perfil -> {impacto, probabilidad}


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
    base: int = 0  # probabilidad sin salvaguardas, ya ajustada por el perfil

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


def _limitar(valor: int) -> int:
    return max(1, min(5, valor))


def evaluar_riesgos(escenarios: list[Escenario], catalogo: dict[str, Control],
                    hallazgos: dict[str, Hallazgo], perfil: Perfil | None = None) -> list[Riesgo]:
    riesgos = []
    for e in escenarios:
        base, impacto, motivos = e.probabilidad_base, e.impacto, []
        for factor, cambio in e.ajustes.items():
            if perfil and perfil.tiene(factor):
                base = _limitar(base + cambio.get("probabilidad", 0))
                impacto = _limitar(impacto + cambio.get("impacto", 0))
                motivos.append(factor.replace("_", " "))
        peso_total = cubierto = 0.0
        debiles, sin_evaluar = [], []
        for cid in e.controles:
            h = hallazgos.get(cid)
            estado = h.estado if h else Estado.NO_EVALUADO
            if estado == Estado.NO_APLICA:
                continue
            peso = peso_control(catalogo[cid])
            peso_total += peso
            cubierto += peso * (_mitigacion(h) if h else 0.0)
            if estado in (Estado.NO_CUMPLE, Estado.PARCIAL):
                debiles.append(cid)
            elif estado == Estado.NO_EVALUADO:
                sin_evaluar.append(cid)
        cobertura = cubierto / peso_total if peso_total else 1.0
        # Con cobertura total la probabilidad baja a 1; sin cobertura se queda en la base.
        probabilidad = max(1, _redondear(base - (base - 1) * cobertura))
        partes = [f"Salvaguardas eficaces al {cobertura:.0%}."]
        if motivos:
            partes.append("Ajustado por el perfil: " + ", ".join(motivos) + ".")
        if debiles:
            partes.append("Débiles: " + ", ".join(debiles) + ".")
        if sin_evaluar:
            partes.append("Sin evaluar (se consideran no mitigadas): " + ", ".join(sin_evaluar) + ".")
        riesgos.append(Riesgo(e, probabilidad, impacto, cobertura, " ".join(partes), debiles, sin_evaluar, base))
    return sorted(riesgos, key=lambda r: (-r.nivel, r.escenario.id))


@dataclass
class Accion:
    control_id: str
    descripcion: str
    plazo_dias: int
    responsable: str  # empresa | proveedor_it | consultor
    motivo: str
    riesgos: list[str] = field(default_factory=list)
    esfuerzo: str = "medio"
    coste: str = ""
    reduccion: float = 0.0  # puntos de riesgo (P×I) que se eliminarían al cerrar el control


_AREAS_TECNICAS = {"correo", "dns", "web", "exposicion", "parches", "red", "proteccion", "copias", "mfa"}
_AREAS_DE_LA_EMPRESA = {"gobierno", "formacion", "incidentes", "proveedores", "datos", "legal", "ia"}


def responsable(control: Control) -> str:
    """Quién suele ejecutar la medida: lo técnico, el proveedor informático; lo organizativo, la empresa."""
    if control.area in _AREAS_TECNICAS:
        return "proveedor_it"
    if control.area in _AREAS_DE_LA_EMPRESA:
        return "empresa"
    # Inventario, contraseñas y accesos: técnico si se comprueba en los sistemas, de la empresa si no.
    tecnico = {m.value for m in control.metodos} & {"recolector", "conector", "escaneo"}
    return "proveedor_it" if tecnico else "empresa"


_ORDEN_ESFUERZO = {"bajo": 0, "medio": 1, "alto": 2}


def _reduccion(cid: str, catalogo: dict[str, Control], relacionados: list[Riesgo], hallazgo: Hallazgo | None,
               hallazgos: dict[str, Hallazgo] | None = None) -> float:
    """Cuánto bajaría el riesgo total (suma de P×I) si este control pasara a cumplir."""
    hallazgos = hallazgos or {}
    total = 0.0
    for r in relacionados:
        # Mismos pesos que evaluar_riesgos, sin los controles que no aplican (allí tampoco cuentan).
        pesos = {c: peso_control(catalogo[c]) for c in r.escenario.controles
                 if c == cid or (hallazgos.get(c) is None or hallazgos[c].estado != Estado.NO_APLICA)}
        cuota = pesos[cid] / sum(pesos.values())
        mitigado = _mitigacion(hallazgo) if hallazgo else 0.0
        # La probabilidad baja en proporción a la cuota del control en el escenario (misma fórmula que evaluar_riesgos).
        total += r.impacto * (r.base - 1) * cuota * (1 - mitigado)
    return round(total, 2)


def _plazo(control: Control, h: Hallazgo, en_riesgo_alto: bool) -> int:
    if h.severidad == Severidad.CRITICA or control.critico:
        return 30
    if h.severidad == Severidad.ALTA:
        rapido = control.esfuerzo == "bajo"
        return 30 if (en_riesgo_alto and h.estado == Estado.NO_CUMPLE) or rapido else 90
    if h.severidad == Severidad.MEDIA:
        return 30 if control.esfuerzo == "bajo" and en_riesgo_alto else 90
    return 180


def plan_de_accion(catalogo: dict[str, Control], hallazgos: dict[str, Hallazgo], riesgos: list[Riesgo],
                   basico_primero: bool = False) -> list[Accion]:
    """Medidas en tres plazos; dentro de cada plazo, primero las que más riesgo quitan con menos esfuerzo.

    Con `basico_primero` (empresas pequeñas), las medidas avanzadas (CIS IG2) que no son críticas van a 180 días.
    """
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
        comun = {"riesgos": ids_riesgo, "reduccion": _reduccion(cid, catalogo, relacionados, h, hallazgos)}
        if h.estado in (Estado.NO_CUMPLE, Estado.PARCIAL):
            plazo = _plazo(control, h, en_riesgo_alto)
            if basico_primero and control.nivel == "avanzado" and not control.critico:
                plazo = 180
            acciones.append(Accion(
                control_id=cid, descripcion=control.recomendacion, plazo_dias=plazo,
                responsable=responsable(control), motivo=h.resumen,
                esfuerzo=control.esfuerzo, coste=control.coste_orientativo, **comun))
        elif h.estado == Estado.CUMPLE and h.respaldo == Respaldo.DECLARADO and control.pruebas_aceptadas:
            if control.critico:
                acciones.append(Accion(cid, "Aportar prueba: " + "; ".join(control.pruebas_aceptadas), 30,
                                       "consultor", "Declarado por el cliente, pendiente de verificar.",
                                       esfuerzo="bajo", coste="0 €", **comun))
        elif h.estado == Estado.NO_EVALUADO and (control.critico or en_riesgo_alto):
            acciones.append(Accion(cid, f"Evaluar «{control.titulo}» con el cliente o con una prueba.",
                                   30 if control.critico else 90, "consultor",
                                   "No se pudo evaluar en este diagnóstico.", esfuerzo="bajo", coste="0 €", **comun))
    return sorted(acciones, key=lambda a: (a.plazo_dias, -a.reduccion / (1 + _ORDEN_ESFUERZO[a.esfuerzo]),
                                           a.control_id))
