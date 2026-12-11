"""Informe del diagnóstico en Markdown: resumen ejecutivo, riesgos, plan 30/90/180, cumplimiento y anexo técnico.

Es un borrador para que lo revise y firme un consultor; no se entrega sin esa revisión.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from auditoria import arreglos
from auditoria import __version__
from auditoria.catalogo import AREAS as NOMBRE_AREA
from auditoria.catalogo import ORDEN_AREAS
from auditoria.legal import LEYES, aplica_ley, controles_de_ley
from auditoria.modelos import Control, Estado, Hallazgo, Metodo, Respaldo
from auditoria.perfil import EMPLEADOS_MEDIANA, Perfil
from auditoria.riesgos import Accion, Riesgo, nivel_texto


NIS2_LETRAS = {
    "a": "Políticas de análisis de riesgos y de seguridad de los sistemas",
    "b": "Gestión de incidentes",
    "c": "Continuidad, copias de seguridad y recuperación",
    "d": "Seguridad de la cadena de suministro",
    "e": "Seguridad en adquisición, desarrollo y mantenimiento; vulnerabilidades",
    "f": "Evaluación de la eficacia de las medidas",
    "g": "Ciberhigiene y formación",
    "h": "Criptografía y cifrado",
    "i": "Seguridad de RR. HH., control de acceso y gestión de activos",
    "j": "Autenticación multifactor y comunicaciones seguras",
}
FUNCIONES_CSF = {"GV": "Gobernar", "ID": "Identificar", "PR": "Proteger", "DE": "Detectar", "RS": "Responder",
                 "RC": "Recuperar"}

PESO_CRITICO = 3
_PUNTOS = {Estado.CUMPLE: 2, Estado.PARCIAL: 1, Estado.NO_CUMPLE: 0}
_TEXTO_ESTADO = {Estado.CUMPLE: "Cumple", Estado.PARCIAL: "Parcial", Estado.NO_CUMPLE: "No cumple",
                 Estado.NO_APLICA: "No aplica", Estado.NO_EVALUADO: "Sin evaluar"}
_ICONO = {Estado.CUMPLE: "🟢", Estado.PARCIAL: "🟡", Estado.NO_CUMPLE: "🔴", Estado.NO_APLICA: "⚪",
          Estado.NO_EVALUADO: "❔"}
_ICONO_NIVEL = {"crítico": "🔴", "alto": "🟠", "medio": "🟡", "bajo": "🟢"}
_RESPONSABLE = {"empresa": "Empresa", "proveedor_it": "Proveedor informático", "consultor": "Consultor"}


def combinar_hallazgos(catalogo: dict[str, Control], *fuentes: list[Hallazgo]) -> dict[str, Hallazgo]:
    """Une escaneo y entrevista. Si un control aparece dos veces gana el verificado; si no, el último."""
    combinados: dict[str, Hallazgo] = {}
    for fuente in fuentes:
        for h in fuente:
            if h.control_id not in catalogo:
                raise ValueError(f"Hallazgo de un control que no está en el catálogo: {h.control_id}")
            previo = combinados.get(h.control_id)
            if (previo and previo.estado != Estado.NO_EVALUADO and previo.respaldo == Respaldo.VERIFICADO
                    and h.respaldo != Respaldo.VERIFICADO):
                continue
            if previo and previo.estado != Estado.NO_EVALUADO and h.estado == Estado.NO_EVALUADO:
                continue
            combinados[h.control_id] = h
    return combinados


def puntuacion(controles: list[Control], hallazgos: dict[str, Hallazgo]) -> tuple[int | None, int, int]:
    """Porcentaje de 0 a 100, controles evaluados y controles aplicables.

    Como en el diseño: cada control vale 0 (no cumple), 1 (parcial) o 2 (cumple) y los críticos pesan el triple.
    Los no evaluados y los que no aplican no cuentan.
    """
    total = logrado = 0
    evaluados = aplicables = 0
    for c in controles:
        h = hallazgos.get(c.id)
        estado = h.estado if h else Estado.NO_EVALUADO
        if estado == Estado.NO_APLICA:
            continue
        aplicables += 1
        if estado == Estado.NO_EVALUADO:
            continue
        evaluados += 1
        peso = PESO_CRITICO if c.critico else 1
        total += 2 * peso
        logrado += _PUNTOS[estado] * peso
    return (round(100 * logrado / total) if total else None), evaluados, aplicables


COBERTURA_PARA_BIEN = 0.5  # para decir «bien» hay que haber revisado al menos la mitad de lo aplicable


def semaforo(p: int | None, evaluados: int | None = None, aplicables: int | None = None) -> str:
    """Semáforo de un área o función. Un verde con casi todo sin revisar engaña: con menos de la mitad
    evaluada y sin fallos se dice «pocos datos» (los fallos sí se muestran, porque son reales)."""
    if p is None:
        return "⚪ sin datos"
    if p >= 80:
        if aplicables and evaluados is not None and evaluados < aplicables * COBERTURA_PARA_BIEN:
            return "⚪ pocos datos"
        return "🟢 bien"
    if p >= 50:
        return "🟡 mejorable"
    return "🔴 deficiente"


def cobertura(controles: list[Control], estado: dict[str, Estado]) -> dict:
    """Cuántos controles aplicables se han evaluado. Lo que no se evaluó se dice con su identificador,
    para que el informe no oculte huecos (un 100 % real es «evaluado o explicado», no «sin fallos»)."""
    aplicables = [c for c in controles if estado.get(c.id) != Estado.NO_APLICA]
    sin_evaluar = [c.id for c in aplicables if estado.get(c.id, Estado.NO_EVALUADO) == Estado.NO_EVALUADO]
    evaluados = len(aplicables) - len(sin_evaluar)
    porcentaje = round(100 * evaluados / len(aplicables)) if aplicables else 100
    return {"aplicables": len(aplicables), "evaluados": evaluados, "porcentaje": porcentaje,
            "sin_evaluar": sin_evaluar}


def _celda(texto: str) -> str:
    return texto.replace("|", "\\|").replace("\n", " ")


@dataclass
class DatosInforme:
    empresa: str
    dominio: str | None
    catalogo: dict[str, Control]
    hallazgos: dict[str, Hallazgo]
    riesgos: list[Riesgo]
    acciones: list[Accion]
    fecha: date | None = None
    perfil: Perfil | None = None
    firma: dict | None = None  # firma vigente del consultor (revision.firma_vigente)
    evolucion: list[str] | None = None  # sección de comparación con el diagnóstico anterior
    agentes: dict | None = None  # resumen, riesgos y peticiones de la auditoría con agentes (cierre.cargar_para_informe)


def generar_informe(d: DatosInforme) -> str:
    fecha = (d.fecha or date.today()).strftime("%d/%m/%Y")
    controles = sorted(d.catalogo.values(), key=lambda c: (ORDEN_AREAS.index(c.area) if c.area in ORDEN_AREAS
                                                           else len(ORDEN_AREAS), c.id))
    estado = {c.id: (d.hallazgos[c.id].estado if c.id in d.hallazgos else Estado.NO_EVALUADO) for c in controles}
    mediana = bool(d.perfil and d.perfil.es_mediana())
    # En las pequeñas, los controles avanzados (CIS IG2) se informan aparte como mejoras y no cuentan en la situación.
    todos = controles
    avanzados = [] if mediana else [c for c in controles if c.nivel == "avanzado"]
    controles = [c for c in controles if c not in avanzados]
    _, evaluados, aplicables = puntuacion(controles, d.hallazgos)
    s: list[str] = []
    w = s.append

    w(f"# Diagnóstico inicial de ciberseguridad: {d.empresa}")
    w("")
    w(f"**Fecha:** {fecha}  ")
    if d.dominio:
        w(f"**Dominio analizado:** {d.dominio}  ")
    if d.perfil:
        p = d.perfil
        if p.sector or p.empleados:
            w(f"**Perfil:** {p.sector or 'sector sin indicar'}"
              f"{f', {p.empleados} personas' if p.empleados else ''}"
              f"{f'; herramientas: {p.herramientas}' if p.herramientas else ''}  ")
        w(f"**Nivel exigido:** {_texto_nivel(mediana, bool(p.empleados))}  ")
        a = p.autorizacion
        if a.firmada:
            w(f"**Autorización:** firmada por {a.firmante}{f' ({a.cargo})' if a.cargo else ''} el {a.fecha}. "
              f"Alcance: {a.alcance}  ")
        else:
            w("**Autorización:** no consta autorización firmada; solo consultas públicas y entrevista.  ")
    w(f"**Versión de AuditorIA:** {__version__}  ")
    if d.firma:
        w(f"**Estado:** revisado y firmado por {d.firma['consultor']} el {d.firma['fecha'][:10]}. "
          f"Huella del contenido: {d.firma['huella'][:16]}")
    else:
        w("**Estado:** BORRADOR pendiente de revisión y firma por un consultor.")
    w("")

    # 1. Resumen ejecutivo
    w("## 1. Resumen ejecutivo")
    w("")
    w(f"Este documento recoge, de forma clara y priorizada, cómo está protegida {d.empresa} hoy y qué "
      "conviene hacer a continuación. No es una lista de fallos: es un punto de partida para decidir con datos, "
      "empezando por lo que más riesgo quita con menos esfuerzo.")
    w("")
    ag = d.agentes or {}
    if ag.get("resumen"):
        w(ag["resumen"])
        w("")
        for p in ag.get("puntos_clave", []):
            w(f"- {p}")
        w("")
        w("*Resumen redactado con IA a partir de los hallazgos y comprobado por un revisor automático; "
          "pendiente de revisión del consultor.*")
        w("")
    cuenta = {e: sum(1 for c in controles if estado[c.id] == e) for e in Estado}
    w(f'<!-- cifras evaluados="{evaluados}" aplicables="{aplicables}" cumple="{cuenta[Estado.CUMPLE]}" '
      f'parcial="{cuenta[Estado.PARCIAL]}" no_cumple="{cuenta[Estado.NO_CUMPLE]}" -->')
    w("")
    w(f"Se han evaluado {evaluados} de {aplicables} controles aplicables: {cuenta[Estado.CUMPLE]} cumplen, "
      f"{cuenta[Estado.PARCIAL]} parcialmente y {cuenta[Estado.NO_CUMPLE]} no cumplen. No se da una nota única, "
      "porque una media esconde los fallos graves; la situación se muestra por función de NIST CSF 2.0.")
    w("")
    w("| Función | Situación | Controles evaluados |")
    w("|---|---|---|")
    for clave, nombre in FUNCIONES_CSF.items():
        de_funcion = [c for c in controles if any(x.startswith(clave + ".") for x in c.referencias.nist_csf)]
        pf, ev, ap = puntuacion(de_funcion, d.hallazgos)
        w(f"| {nombre} ({clave}) | {semaforo(pf, ev, ap)} | {ev} de {ap} |")
    w("")
    criticos = [c for c in controles if c.critico and estado[c.id] in (Estado.NO_CUMPLE, Estado.PARCIAL,
                                                                        Estado.NO_EVALUADO)]
    if criticos:
        todos_sin_dato = all(estado[c.id] == Estado.NO_EVALUADO for c in criticos)
        w(f"**Controles críticos {'aún sin comprobar' if todos_sin_dato else 'sin cumplir del todo o sin comprobar'} "
          f"({len(criticos)}):** "
          + "; ".join(f"{c.titulo} ({_TEXTO_ESTADO[estado[c.id]].lower()})" for c in criticos) + ".")
        w("")
    if aplicables and evaluados < aplicables:
        w(f"> Quedan {aplicables - evaluados} controles sin evaluar. En el análisis de riesgos cuentan como "
          "no protegidos hasta que se comprueben.")
        solo_entrevista = [c for c in controles if c.metodos and set(c.metodos) <= {Metodo.ENTREVISTA, Metodo.PRUEBA}
                           and estado[c.id] != Estado.NO_APLICA]
        if solo_entrevista and all(estado[c.id] == Estado.NO_EVALUADO for c in solo_entrevista):
            w(f"> **Falta la entrevista:** {len(solo_entrevista)} controles solo se pueden valorar preguntando a la "
              "empresa (gobierno, formación, proveedores, protección de datos...). Complétala con `auditoria "
              "entrevistar` o desde el portal del cliente y vuelve a generar el informe.")
        w("")
    principales = [r for r in d.riesgos if r.nivel >= 10][:3] or d.riesgos[:3]
    if principales:
        w("**Riesgos principales:**")
        w("")
        for r in principales:
            w(f"- {_ICONO_NIVEL[r.nivel_texto]} **{r.escenario.nombre}**: riesgo {r.nivel_texto} ({r.nivel}/25).")
        w("")
    urgentes = [a for a in d.acciones if a.plazo_dias == 30][:5]
    if urgentes:
        w("**Lo más urgente (próximos 30 días):**")
        w("")
        for a in urgentes:
            w(f"- {a.descripcion} ({a.control_id})")
        w("")

    if d.evolucion:
        w("### Evolución")
        w("")
        s.extend(d.evolucion)
        w("")

    # 2. Estado por área
    w("## 2. Estado por área")
    w("")
    cob = cobertura(controles, estado)
    w(f"**Cobertura:** {cob['evaluados']} de {cob['aplicables']} controles aplicables evaluados ({cob['porcentaje']} %). "
      + (f"Sin evaluar: {', '.join(cob['sin_evaluar'])}. Cada uno sale con su motivo y la pregunta para el cliente."
         if cob["sin_evaluar"] else "No queda ninguno sin evaluar."))
    w("")
    w("| Área | Situación | Cumple | Parcial | No cumple | Sin evaluar | Verificados |")
    w("|---|---|---|---|---|---|---|")
    for area in [a for a in ORDEN_AREAS if any(c.area == a for c in controles)] + \
            sorted({c.area for c in controles} - set(ORDEN_AREAS)):
        del_area = [c for c in controles if c.area == area]
        pa, ev_a, ap_a = puntuacion(del_area, d.hallazgos)
        n = {e: sum(1 for c in del_area if estado[c.id] == e) for e in Estado}
        verif = sum(1 for c in del_area if c.id in d.hallazgos and d.hallazgos[c.id].respaldo == Respaldo.VERIFICADO
                    and estado[c.id] != Estado.NO_EVALUADO)
        w(f"| {NOMBRE_AREA.get(area, area)} | {semaforo(pa, ev_a, ap_a)}{f' ({pa} %)' if pa is not None else ''} | {n[Estado.CUMPLE]} | "
          f"{n[Estado.PARCIAL]} | {n[Estado.NO_CUMPLE]} | {n[Estado.NO_EVALUADO]} | {verif} |")
    w("")
    w("*Verificados*: comprobados técnicamente o con una prueba. El resto se basa en lo que declaró la empresa.")
    w("")
    if avanzados:
        w("### Medidas avanzadas para cuando la empresa crezca")
        w("")
        w("Se esperan en empresas medianas (CIS Controls IG2). Para el tamaño de esta empresa no cuentan en la "
          "situación, pero conviene conocerlas, sobre todo las que no se cumplen.")
        w("")
        w("| Control | Situación | Resultado |")
        w("|---|---|---|")
        for c in avanzados:
            h = d.hallazgos.get(c.id)
            w(f"| {c.id} · {_celda(c.titulo)} | {_ICONO[estado[c.id]]} {_TEXTO_ESTADO[estado[c.id]]} | "
              f"{_celda(h.resumen) if h else '—'} |")
        w("")

    # 3. Riesgos
    w("## 3. Análisis de riesgos")
    w("")
    w("Método MAGERIT simplificado: probabilidad (1-5) × impacto (1-5). La probabilidad parte de la habitual "
      "en pymes y baja según la eficacia de las salvaguardas evaluadas.")
    w("")
    w("| Riesgo | Probabilidad | Impacto | Nivel | Justificación |")
    w("|---|---|---|---|---|")
    for r in d.riesgos:
        w(f"| **{r.escenario.nombre}**<br>{_celda(r.escenario.descripcion)} | {r.probabilidad} | {r.impacto} | "
          f"{_ICONO_NIVEL[r.nivel_texto]} {r.nivel} ({r.nivel_texto}) | {_celda(r.justificacion)} |")
    w("")
    explicaciones = {r.escenario.id: r for r in d.riesgos if r.escenario.id in ag.get("explicaciones", {})}
    if explicaciones:
        w("**Por qué en esta empresa:**")
        w("")
        for eid, r in explicaciones.items():
            w(f"- **{r.escenario.nombre}**: {ag['explicaciones'][eid]}")
        w("")
    if ag.get("riesgos_extra"):
        w("### Riesgos propios de esta empresa")
        w("")
        w("Escenarios que combinan varios hallazgos de esta empresa, propuestos por el analista de riesgos (IA).")
        w("")
        w("| Riesgo | Probabilidad | Impacto | Nivel | Controles |")
        w("|---|---|---|---|---|")
        for x in ag["riesgos_extra"]:
            texto = nivel_texto(x["nivel"])
            w(f"| **{_celda(x['nombre'])}**<br>{_celda(x['descripcion'])} | {x['probabilidad']} | {x['impacto']} | "
              f"{_ICONO_NIVEL[texto]} {x['nivel']} ({texto}) | {', '.join(x['controles'])} |")
        w("")
    if ag.get("riesgos_agentes"):
        orden = ["critica", "alta", "media", "baja"]
        w("### Riesgos concretos detectados en la revisión técnica")
        w("")
        for x in sorted(ag["riesgos_agentes"], key=lambda x: orden.index(x.get("gravedad", "baja"))):
            w(f"- **[{x.get('gravedad')}] {x.get('titulo')}**: {x.get('descripcion')}")
        w("")
    ver = ag.get("verificacion") or {}
    if ver.get("estado") == "hecha" and (ag.get("riesgos_agentes") or ag.get("riesgos_extra") or ver.get("descartados")):
        n = len(ver.get("descartados", []))
        w(f"*Cada riesgo de esta sección lo ha vuelto a comprobar un verificador independiente (IA) solo con las "
          f"evidencias que cita; {'no se ha descartado ninguno' if not n else f'se han descartado {n} que no se sostenían'}.*")
        w("")

    # 4. Plan de acción
    w("## 4. Plan de acción")
    w("")
    personas = d.perfil.empleados if d.perfil and d.perfil.empleados else 10
    w("Dentro de cada plazo, primero las medidas que más riesgo quitan con menos esfuerzo. Los costes son "
      f"orientativos para una empresa de unas {personas} personas y no incluyen el tiempo del proveedor informático.")
    if avanzados:
        w("")
        w("Las medidas avanzadas (CIS IG2) que salen en el plan son recomendables, pero para el tamaño de esta "
          "empresa pueden esperar a que estén resueltas las básicas.")
    w("")
    if not d.acciones:
        w("No hay acciones pendientes con los datos disponibles.")
        w("")
    for plazo in (30, 90, 180):
        del_plazo = [a for a in d.acciones if a.plazo_dias == plazo]
        if not del_plazo:
            continue
        w(f"### En {plazo} días")
        w("")
        w("| Control | Acción | Responsable | Esfuerzo | Coste orientativo | Motivo | Reduce |")
        w("|---|---|---|---|---|---|---|")
        for a in del_plazo:
            w(f"| {a.control_id} | {_celda(a.descripcion)} | {_RESPONSABLE[a.responsable]} | {a.esfuerzo} | "
              f"{_celda(a.coste or '—')} | {_celda(a.motivo)} | {', '.join(a.riesgos) or '—'} |")
        w("")

    if ag.get("peticiones"):
        w("### Información pendiente de aportar")
        w("")
        w("Para completar la evaluación hace falta:")
        w("")
        for x in ag["peticiones"]:
            w(f"- {x['control_id']}: {x['que_falta']}")
        w("")

    # 5. Cumplimiento
    w("## 5. Mapa de cumplimiento")
    w("")
    w("Correspondencia orientativa entre los controles evaluados y las normas. No sustituye una auditoría de "
      "certificación ni un análisis jurídico.")
    w("")
    w("### Obligaciones legales de la empresa")
    w("")
    w("Lo que la ley pide a una empresa como esta en materia de seguridad y datos, y cómo está hoy.")
    w("")
    w("| Norma | Qué exige | ¿Le aplica? | Controles | Situación |")
    w("|---|---|---|---|---|")
    for ley in LEYES:
        aplica = aplica_ley(ley, d.perfil)
        ids = controles_de_ley(ley, todos)
        situacion = "—" if aplica == "No" else _situacion(ids, estado, d.catalogo)
        exige = ley.exige + "." + (f" {ley.nota}" if ley.nota else "")
        lista = ", ".join(ids) if len(ids) <= 8 else f"{len(ids)} controles (ver el anexo)"
        w(f"| {ley.nombre} | {_celda(exige)} | {aplica} | {lista or '—'} | "
          f"{situacion} |")
    w("")
    w("### NIS2, artículo 21.2")
    w("")
    if d.perfil and d.perfil.tiene("proveedor_nis2"):
        w("> La empresa da servicio a organizaciones que pueden exigirle estas medidas por contrato como proveedor "
          "(art. 21.2.d de NIS2) o el ENS si trabaja con la Administración.")
        w("")
    w("| Letra | Medida | Controles | Situación |")
    w("|---|---|---|---|")
    for letra, texto in NIS2_LETRAS.items():
        ids = [c.id for c in controles if f"21.2.{letra}" in c.referencias.nis2]
        w(f"| {letra}) | {texto} | {', '.join(ids) or '—'} | {_situacion(ids, estado, d.catalogo)} |")
    w("")
    w("### NIST CSF 2.0 por función")
    w("")
    w("| Función | Controles | Situación |")
    w("|---|---|---|")
    for clave, nombre in FUNCIONES_CSF.items():
        ids = [c.id for c in controles if any(x.startswith(clave + ".") for x in c.referencias.nist_csf)]
        w(f"| {nombre} ({clave}) | {', '.join(ids) or '—'} | {_situacion(ids, estado, d.catalogo)} |")
    w("")
    w("### CIS Controls v8.1 por nivel")
    w("")
    w("| Nivel | Controles | Situación |")
    w("|---|---|---|")
    for nombre, nivel in (("Básico (IG1): cualquier pyme", "basico"), ("Avanzado (IG2): empresa mediana", "avanzado")):
        ids = [c.id for c in todos if c.nivel == nivel]
        w(f"| {nombre} | {len(ids)} | {_situacion(ids, estado, d.catalogo)} |")
    w("")
    w("### Otras normas")
    w("")
    for etiqueta, attr in (("RGPD art. 32", "rgpd"), ("ENS (RD 311/2022)", "ens"),
                           ("ISO/IEC 27001:2022 anexo A", "iso27001"), ("CIS Controls v8.1", "cis"),
                           ("Reglamento europeo de IA", "ai_act"), ("ISO/IEC 42001:2023 (gestión de la IA)", "iso42001")):
        ids = [c.id for c in controles if getattr(c.referencias, attr)]
        w(f"- **{etiqueta}:** {len(ids)} controles relacionados; {_situacion(ids, estado, d.catalogo).lower()}.")
    w("")

    # 6. Anexo técnico
    arreglos_listos = arreglos.arreglos(d.dominio, d.hallazgos) if d.dominio else {}
    w("## 6. Anexo técnico")
    w("")
    for c in todos:
        h = d.hallazgos.get(c.id)
        e = estado[c.id]
        w(f"### {_ICONO[e]} {c.id} · {c.titulo}{' (avanzado, CIS IG2)' if c.nivel == 'avanzado' else ''}")
        w("")
        respaldo = ("verificado" if h and h.respaldo == Respaldo.VERIFICADO else "declarado") if h else "—"
        fuente = (h.evidencia or {}).get("fuente") if h and isinstance(h.evidencia, dict) else None
        if fuente and respaldo == "verificado":
            respaldo += f" ({fuente})"
        linea = f"**Estado:** {_TEXTO_ESTADO[e]}"
        if h and e in (Estado.NO_CUMPLE, Estado.PARCIAL):
            linea += f" · **Severidad:** {h.severidad.value}"
        w(linea + f" · **Respaldo:** {respaldo}{' · Control crítico' if c.critico else ''}  ")
        w(f"**Resultado:** {h.resumen if h else 'No evaluado en este diagnóstico.'}")
        for det in (h.detalles if h else [])[:10]:
            w(f"- {det}")
        if e in (Estado.NO_CUMPLE, Estado.PARCIAL, Estado.NO_EVALUADO):
            w(f"\n**Recomendación:** {c.recomendacion}")
        if listo := arreglos_listos.get(c.id):
            w("")
            for linea in arreglos.markdown(listo):
                w(linea)
        refs = c.referencias
        partes = [f"{n} {', '.join(v)}" for n, v in (("CIS", refs.cis), ("NIST CSF", refs.nist_csf),
                                                     ("NIS2", refs.nis2), ("RGPD", refs.rgpd), ("ENS", refs.ens),
                                                     ("ISO 27001", refs.iso27001), ("Reglamento de IA, art.", refs.ai_act),
                                                     ("ISO 42001", refs.iso42001)) if v]
        w(f"\n*Referencias: {' · '.join(partes)}*")
        w("")

    # 7. Metodología
    w("## 7. Metodología y limitaciones")
    w("")
    w("- Catálogo basado en CIS Controls v8.1, estructurado según NIST CSF 2.0, con correspondencias a NIS2, "
      f"RGPD, ENS e ISO/IEC 27001:2022. Nivel aplicado: {_texto_nivel(mediana, bool(d.perfil and d.perfil.empleados))}.")
    w("- El análisis externo es pasivo: solo consulta información pública (DNS, web, registros de "
      "certificados). No se han hecho pruebas de intrusión.")
    w("- Lo *declarado* se basa en la entrevista y no se ha comprobado. Un control crítico solo declarado no "
      "se da por cumplido.")
    w("- Forma de trabajo *AI-Native, Human-Led*: agentes de inteligencia artificial analizan las evidencias "
      "área por área y preparan este informe; un consultor humano lo revisa, lo corrige y lo firma antes de "
      "entregarlo.")
    w("- El resultado refleja la situación en la fecha indicada.")
    w("")
    return "\n".join(s)


def _texto_nivel(mediana: bool, tamano_conocido: bool = True) -> str:
    if mediana:
        return "empresa mediana, controles básicos y avanzados (CIS IG1 e IG2)"
    quien = "pequeña empresa" if tamano_conocido else "tamaño sin indicar"
    return (f"{quien}, controles básicos (CIS IG1); los avanzados (IG2) se muestran como mejoras "
            f"(se exigen desde {EMPLEADOS_MEDIANA} personas)")


def _situacion(ids: list[str], estado: dict[str, Estado], catalogo: dict[str, Control]) -> str:
    if not ids:
        return "No cubierto por este diagnóstico"
    aplicables = [i for i in ids if estado[i] != Estado.NO_APLICA]
    evaluados = [i for i in aplicables if estado[i] != Estado.NO_EVALUADO]
    if not evaluados:
        return "Sin evaluar"
    malos = [i for i in evaluados if estado[i] == Estado.NO_CUMPLE]
    parciales = [i for i in evaluados if estado[i] == Estado.PARCIAL]
    if not malos and not parciales:
        # «Cubierto» solo si se ha revisado al menos la mitad; si no, lo honesto es decir qué se sabe.
        texto = "Cubierto" if len(evaluados) >= len(aplicables) * COBERTURA_PARA_BIEN else "Sin fallos en lo revisado"
    else:
        texto = "Con carencias" if malos else "Parcial"
    if len(evaluados) < len(aplicables):
        texto += f" ({len(aplicables) - len(evaluados)} sin evaluar)"
    return texto
