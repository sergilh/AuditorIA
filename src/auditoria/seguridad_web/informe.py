"""Informe de la revisión web con la imagen de Almaia. Solo entra lo aprobado por el consultor."""

from __future__ import annotations

import json
from datetime import datetime

from auditoria.html import markdown_a_html
from auditoria.modelos import Severidad
from auditoria.seguridad_web.modelos import EstadoRevision, ResultadoWeb, nota
from auditoria.seguridad_web.motores import MOTORES
from auditoria.seguridad_web.verificador import REVISOR

PUNTO = {Severidad.CRITICA: "🔴", Severidad.ALTA: "🟠", Severidad.MEDIA: "🟡", Severidad.BAJA: "🟢"}
NOMBRE = {Severidad.CRITICA: "Crítico", Severidad.ALTA: "Alto", Severidad.MEDIA: "Medio", Severidad.BAJA: "Bajo"}
QUE_SIGNIFICA = {
    "A": "La web está bien protegida. Solo quedan detalles menores.",
    "B": "Buena base, con algunos puntos de mejora sin urgencia.",
    "C": "Varios fallos medios: conviene arreglarlos en las próximas semanas.",
    "D": "Hay un fallo importante que conviene arreglar ya.",
    "E": "Varios fallos importantes: la web es un objetivo fácil.",
    "F": "Hay al menos un fallo crítico o que se está explotando: hay que actuar hoy.",
}


def _fecha(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%d/%m/%Y")
    except ValueError:
        return iso[:10]


def _valor(v) -> str:
    if isinstance(v, list):
        if v and all(isinstance(x, dict) and x.get("cve") for x in v):
            return "; ".join(f"{x['cve']} (CVSS {x.get('cvss') or '—'}): {x.get('titulo', '')}" for x in v)
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return ", ".join(f"{k} {x}" for k, x in v.items())
    return str(v)


def _evidencia(e: dict) -> str:
    partes = []
    for k, v in e.items():
        if k in ("repetir", "estado") and not isinstance(v, int):
            continue
        partes.append(f"{k.replace('_', ' ')}: {_valor(v)}")
    return " · ".join(partes)[:700]


def markdown(res: ResultadoWeb, empresa: str = "", borrador: bool = False) -> str:
    aprobados = res.ordenados(solo_aprobados=True) if not borrador else \
        [h for h in res.ordenados() if h.revision.estado != EstadoRevision.DESCARTADO]
    revisores = sorted({h.revision.revisor for h in res.hallazgos
                        if h.revision.revisor and h.revision.revisor != REVISOR})
    letra = nota(aprobados)
    md = [f"# Revisión de seguridad web: {empresa or res.dominio}",
          f"**Web:** {res.dominio}", f"**Fecha:** {_fecha(res.fecha)}", f"**Nota:** {letra}",
          f"**Revisado por:** {', '.join(revisores) or '—'}"]
    if borrador:
        md.append("**Estado:** BORRADOR (falta la revisión humana; no entregar)")
    if res.demo:
        md.append("**Datos:** demostración, todo ficticio")
    md += ["", "## 1. Resumen", "",
           f"**Nota {letra}.** {QUE_SIGNIFICA[letra]}", ""]
    cuenta = {s: sum(1 for h in aprobados if h.severidad == s) for s in Severidad}
    filas = [[NOMBRE[s], cuenta[s], c, str(cuenta[s])] for s, c in
             ((Severidad.CRITICA, "mal"), (Severidad.ALTA, "alto"), (Severidad.MEDIA, "medio"), (Severidad.BAJA, "ok"))]
    md.append("<!-- grafico " + json.dumps({"filas": filas, "max": max(1, max(cuenta.values()))},
                                            ensure_ascii=False) + " -->")
    t = res.tecnologias
    detalles = []
    if t.get("wordpress"):
        detalles.append(f"WordPress {t.get('wordpress_version') or '(versión oculta)'} con "
                        f"{len(t.get('plugins') or {})} plugin(s) a la vista")
    elif t.get("gestor"):
        detalles.append(t["gestor"])
    detalles.append(f"cortafuegos web: {t.get('cortafuegos') or 'no se ve ninguno'}")
    md += ["", f"Hemos revisado {len(res.paginas)} páginas de {', '.join(res.hosts)} ({'; '.join(detalles)}). "
               "Cada fallo se ha comprobado dos veces de forma independiente y un consultor lo ha validado.", ""]
    md += ["## 2. Qué hay que arreglar, por orden", ""]
    if not aprobados:
        md += ["No hemos encontrado fallos que arreglar. ¡Enhorabuena!", ""]
    for n, h in enumerate(aprobados, 1):
        md += [f"### {PUNTO[h.severidad]} {n}. {h.titulo}", "",
               f"**Gravedad:** {NOMBRE[h.severidad]}{' · se está explotando ya (catálogo KEV)' if h.kev else ''}",
               f"**Qué pasa:** {h.descripcion}"]
        if h.url:
            md.append(f"**Dónde:** {h.url}")
        if h.evidencia:
            md.append(f"**Prueba:** {_evidencia(h.evidencia)}")
        if h.confirmacion:
            md.append(f"**Comprobado:** {h.confirmacion}")
        if h.referencias:
            md.append(f"**Referencias:** {', '.join(h.referencias)}")
        if h.revision.nota:
            md.append(f"**Nota del consultor:** {h.revision.nota}")
        md.append("")
        if h.arreglo:
            md += ["**Cómo arreglarlo:**", "", h.arreglo, ""]
    md += ["## 3. Lo que hemos comprobado con vosotros", "",
           "| Comprobación | Respuesta |", "|---|---|"]
    textos = {"si": "🟢 Sí", "no": "🔴 No", "ns": "❔ No se sabe", "no_aplica": "⚪ No aplica", "": "Pendiente"}
    for m in res.manuales:
        md.append(f"| {m.pregunta} | {textos.get(m.respuesta, m.respuesta)} |")
    descartados = sum(1 for h in res.hallazgos if h.confirmado is False)
    md += ["", "## 4. Alcance y método", "",
           f"- Dominios autorizados: {', '.join(res.hosts)}.",
           f"- Propiedad del dominio: {res.verificacion or 'sin verificar'}.",
           f"- {res.peticiones} peticiones a un ritmo prudente; registro completo de cada una a vuestra disposición.",
           "- Sin atacar: no se han enviado formularios, probado contraseñas ni explotado ningún fallo. Los "
           "ficheros sensibles se han comprobado sin copiar su contenido.",
           f"- Verificador independiente: {descartados} posible(s) fallo(s) descartado(s) por no repetirse.",
           "- Motores: " + "; ".join(f"{m['descripcion']}{' (usado)' if m.get('usado') else ''}"
                                      for m in res.motores) + "."]
    if any(h.motor not in ("auditoria", "revision") for h in aprobados):
        externos = sorted({h.motor for h in aprobados if h.motor not in ("auditoria", "revision")})
        md.append(f"- Resultados importados y revisados de: {', '.join(MOTORES[e].descripcion if e in MOTORES else e for e in externos)}.")
    if res.parado:
        md.append(f"- La revisión se paró antes de terminar: {res.motivo_parada}")
    md += ["", "## 5. Siguientes pasos", "",
           "- Arreglar los puntos en el orden de la sección 2 (los arreglos vienen listos para copiar).",
           "- Avisarnos al terminar: repetimos la revisión gratis y os damos la nota nueva.",
           "- Para que no vuelva a pasar: con la Seguridad web gestionada de Almaia configuramos Cloudflare y "
           "Wordfence, revisamos la web cada mes y os avisamos al momento si aparece un fallo que se esté explotando.",
           ""]
    return "\n".join(md)


def html(res: ResultadoWeb, empresa: str = "", borrador: bool = False) -> str:
    return markdown_a_html(markdown(res, empresa, borrador), f"Revisión de seguridad web: {empresa or res.dominio}",
                           documento_corto=True)
