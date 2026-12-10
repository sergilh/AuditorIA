"""Resumen para dirección: dos páginas sin tecnicismos, con gráficos, para quien decide y no lee el anexo.

Sale de los mismos datos que el informe completo (hallazgos, riesgos y plan) y se rehace con él.
"""

from __future__ import annotations

import json
from datetime import date

from auditoria.catalogo import AREAS, ORDEN_AREAS
from auditoria.informe import COBERTURA_PARA_BIEN, DatosInforme, _situacion, puntuacion
from auditoria.legal import LEYES, aplica_ley, controles_de_ley
from auditoria.modelos import Estado

_CLASE_NIVEL = {"crítico": "mal", "alto": "alto", "medio": "medio", "bajo": "ok"}
_ESFUERZO = {"bajo": "Poco", "medio": "Medio", "alto": "Alto"}


def _clase(p: int | None) -> str:
    if p is None:
        return "sin"
    return "ok" if p >= 80 else ("medio" if p >= 50 else "mal")


def _primera_frase(texto: str) -> str:
    """Para dirección basta la primera frase de la recomendación; el detalle está en el informe completo."""
    corte = texto.find(". ")
    return texto if corte < 0 else texto[:corte + 1]


def _grafico(filas: list[list], maximo: int = 100) -> str:
    return "<!-- grafico " + json.dumps({"filas": filas, "max": maximo}, ensure_ascii=False) + " -->"


def generar_resumen(d: DatosInforme) -> str:
    fecha = (d.fecha or date.today()).strftime("%d/%m/%Y")
    mediana = bool(d.perfil and d.perfil.es_mediana())
    controles = [c for c in d.catalogo.values() if mediana or c.nivel != "avanzado"]
    estado = {c.id: (d.hallazgos[c.id].estado if c.id in d.hallazgos else Estado.NO_EVALUADO) for c in controles}
    cuenta = {e: sum(1 for c in controles if estado[c.id] == e) for e in Estado}
    total, evaluados, aplicables = puntuacion(controles, d.hallazgos)
    graves = [r for r in d.riesgos if r.nivel >= 10]
    urgentes = [a for a in d.acciones if a.plazo_dias == 30]

    s: list[str] = []
    w = s.append
    w(f"# Resumen para dirección: {d.empresa}")
    w("")
    w(f"**Fecha:** {fecha}")
    if d.dominio:
        w(f"**Dominio:** {d.dominio}")
    w(f"**Controles revisados:** {evaluados} de {aplicables}")
    w("**Estado:** " + ("revisado y firmado" if d.firma else "borrador pendiente de revisión"))
    w("")

    w("## 1. La situación en pocas palabras")
    w("")
    ag = d.agentes or {}
    if ag.get("resumen"):
        w(ag["resumen"])
    else:
        nivel = ("buena" if total is not None and total >= 80 else
                 "mejorable" if total is not None and total >= 50 else "débil")
        w(f"La protección de {d.empresa} es hoy **{nivel}**: de {evaluados} medidas revisadas, "
          f"{cuenta[Estado.CUMPLE]} están bien, {cuenta[Estado.PARCIAL]} a medias y {cuenta[Estado.NO_CUMPLE]} "
          f"no están. " + (f"Hay {len(graves)} {'riesgo' if len(graves) == 1 else 'riesgos'} de nivel alto o "
                           "crítico para el negocio. " if graves else "No hay riesgos de nivel alto. ")
          + (f"La buena noticia: {len(urgentes)} acciones concretas en los próximos 30 días, la mayoría de "
             "poco coste, reducen la mayor parte de ese riesgo." if urgentes else ""))
    w("")
    w(f'<!-- cifras evaluados="{evaluados}" cumple="{cuenta[Estado.CUMPLE]}" parcial="{cuenta[Estado.PARCIAL]}" '
      f'no_cumple="{cuenta[Estado.NO_CUMPLE]}" -->')
    w("")

    w("## 2. Nivel de protección por área")
    w("")
    w("Porcentaje de lo esperable para una empresa de este tamaño, de peor a mejor. Verde a partir del 80 %.")
    w("")
    filas = []
    for area in ORDEN_AREAS:
        de_area = [c for c in controles if c.area == area]
        p, ev, ap = puntuacion(de_area, d.hallazgos)
        if de_area and ev:
            # Con menos de la mitad revisada, un verde no dice nada: se pinta en gris y se indica cuánto se vio.
            poco = ev < ap * COBERTURA_PARA_BIEN
            clase = "sin" if poco and p >= 80 else _clase(p)
            filas.append([AREAS[area], p, clase, f"{p} %" + (f" ({ev} de {ap} revisados)" if poco else "")])
    filas.sort(key=lambda f: f[1])
    if filas:
        w(_grafico(filas))
    w("")

    w("## 3. Los riesgos que más pueden afectar al negocio")
    w("")
    principales = d.riesgos[:5]
    if principales:
        w(_grafico([[r.escenario.nombre, r.nivel, _CLASE_NIVEL[r.nivel_texto], f"{r.nivel_texto} ({r.nivel}/25)"]
                    for r in principales], 25))
        w("")
        for r in principales[:2]:
            w(f"- **{r.escenario.nombre}.** {r.escenario.descripcion.strip()}")
        w("")

    w("## 4. Qué hacer primero")
    w("")
    if urgentes:
        w("Las acciones que más riesgo quitan en los próximos 30 días:")
        w("")
        w("| Acción | Esfuerzo | Coste orientativo |")
        w("|---|---|---|")
        for a in urgentes[:3]:
            w(f"| {_primera_frase(a.descripcion).replace('|', '/')} | {_ESFUERZO.get(a.esfuerzo, a.esfuerzo)} | "
              f"{a.coste or 'Sin coste de licencias'} |")
        w("")
    if d.acciones:
        w(f"El plan completo tiene {len(d.acciones)} acciones: "
          f"{sum(a.plazo_dias == 30 for a in d.acciones)} para los próximos 30 días, "
          f"{sum(a.plazo_dias == 90 for a in d.acciones)} a 90 días y "
          f"{sum(a.plazo_dias == 180 for a in d.acciones)} a 180 días. El detalle técnico de cada punto, con sus "
          "evidencias, está en el informe completo.")
        w("")
    w("## 5. ¿Cumple con la ley?")
    w("")
    w("| Norma | ¿Le aplica? | Situación |")
    w("|---|---|---|")
    estado_todos = {c.id: (d.hallazgos[c.id].estado if c.id in d.hallazgos else Estado.NO_EVALUADO)
                    for c in d.catalogo.values()}
    for ley in LEYES:
        aplica = aplica_ley(ley, d.perfil)
        if aplica == "No":
            continue
        situacion = _situacion(controles_de_ley(ley, list(d.catalogo.values())), estado_todos, d.catalogo)
        w(f"| {ley.nombre} | {'Sí' if aplica.startswith('Sí') else 'Depende'} | {situacion} |")
    w("")
    w("")
    return "\n".join(s)
