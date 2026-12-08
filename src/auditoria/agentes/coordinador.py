"""Coordinador: lanza los agentes por área en paralelo y reúne sus informes. Es código, no IA."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from auditoria.agentes.motor import Agente, Config, Gasto, InformeAgente, ModeloAgente
from auditoria.instantanea import AGENTES, Instantanea
from auditoria.modelos import Control, Hallazgo


@dataclass
class Auditoria:
    dominio: str
    huella: str
    informes: list[InformeAgente] = field(default_factory=list)
    coste: float = 0.0
    presupuesto: float = 0.0
    cierre: object | None = None  # agentes.cierre.Cierre
    fecha: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def hallazgos(self) -> list[Hallazgo]:
        return [h for i in self.informes for h in i.hallazgos]

    def peticiones(self) -> list[dict]:
        return [{"agente": i.agente, **p} for i in self.informes for p in i.peticiones]

    def riesgos(self) -> list[dict]:
        return [{"agente": i.agente, **r} for i in self.informes for r in i.riesgos]

    def guardar(self, ruta: Path) -> Path:
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(json.dumps({
            "dominio": self.dominio, "fecha": self.fecha, "huella_instantanea": self.huella,
            "coste_dolares": round(self.coste, 4), "presupuesto_dolares": self.presupuesto,
            "agentes": [i.a_dict() for i in self.informes],
            "cierre": self.cierre.a_dict() if self.cierre is not None else None}, ensure_ascii=False, indent=2), encoding="utf-8")
        return ruta


def auditar(inst: Instantanea, catalogo: dict[str, Control], config: Config,
            modelo: ModeloAgente | None, previos: list[Hallazgo] | None = None,
            agentes: list[str] | None = None, avisar: Callable[[str], None] = lambda _: None) -> Auditoria:
    """Ejecuta los agentes pedidos (todos por defecto). Con `modelo=None`, sin IA: cada área se queda con
    las comprobaciones automáticas. Un error fatal de la API (clave, red) se propaga."""
    nombres = agentes or list(AGENTES)
    desconocidos = [a for a in nombres if a not in AGENTES]
    if desconocidos:
        raise ValueError(f"Agentes desconocidos: {', '.join(desconocidos)}. Disponibles: {', '.join(AGENTES)}")
    gasto = Gasto(config.presupuesto, config.precios)
    previos = previos or []
    cerrojo = threading.Lock()

    def uno(nombre: str) -> InformeAgente:
        informe = Agente(nombre, inst, catalogo, previos, config.agentes[nombre], modelo, gasto).ejecutar()
        with cerrojo:
            avisar(f"  {AGENTES[nombre][0]:<26} {informe.estado:<14} {len(informe.hallazgos):>2} hallazgos  "
                   f"{informe.pasos:>2} pasos  {informe.coste:.3f} $")
        return informe

    with ThreadPoolExecutor(max_workers=max(1, config.paralelo)) as grupo:
        informes = list(grupo.map(uno, nombres))
    return Auditoria(inst.dominio, inst.huella(), informes, gasto.total, config.presupuesto)
