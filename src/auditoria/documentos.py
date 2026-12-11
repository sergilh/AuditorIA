"""Documentos formales de la auditoría: plan al inicio y acta de cierre.

Se generan en Markdown (y HTML imprimible con html.markdown_a_html) a partir de los datos del cliente. Son
borradores que el consultor revisa y firma con el cliente; no sustituyen al contrato ni a la autorización.
"""

from __future__ import annotations

from collections import Counter
from datetime import date

from auditoria.catalogo import AREAS, ORDEN_AREAS
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.perfil import FACTORES, Perfil

MARCOS = [
    ("CIS Controls v8.1 (grupo IG1)", "Catálogo de salvaguardas básicas para pymes."),
    ("NIST Cybersecurity Framework 2.0", "Estructura por funciones: gobernar, identificar, proteger, detectar, "
                                         "responder y recuperar."),
    ("NIS2, art. 21.2", "Medidas mínimas de gestión de riesgos de ciberseguridad."),
    ("RGPD, art. 32", "Seguridad del tratamiento de datos personales."),
    ("Esquema Nacional de Seguridad (ENS)", "Medidas de referencia para proveedores del sector público."),
    ("ISO/IEC 27001:2022, Anexo A", "Controles de seguridad de la información."),
    ("MAGERIT / ISO 27005", "Método de análisis de riesgos (simplificado)."),
    ("Guías de INCIBE y CCN-CERT", "Buenas prácticas para empresas y amenazas actuales."),
]

FUENTES = [
    ("Escaneo externo pasivo", "Correo (SPF, DKIM, DMARC), DNS, web, certificados, subdominios y servicios "
     "visibles desde internet.", "Consultas a fuentes públicas, sin tocar los sistemas del cliente.", "Ninguna."),
    ("Microsoft 365 o Google Workspace", "MFA, administradores, autenticación heredada, reenvíos, compartición "
     "externa, Defender e Intune si existen.", "Lectura con permisos de solo lectura concedidos por el cliente.",
     "Un administrador acepta el consentimiento (un clic). Se puede revocar al terminar."),
    ("Sonda y recolector de equipos", "Antivirus, cortafuegos, cifrado, parches, programas, cuentas, Active "
     "Directory, wifi, red local y versiones de router, NAS, cámaras e impresoras.",
     "Por asistencia remota en un equipo: lee los demás equipos Windows con una cuenta de administrador; "
     "en los Mac se ejecuta el recolector. Solo lectura.",
     "Aceptar la sesión remota y facilitar una cuenta de administrador temporal."),
    ("Vulnerabilidades conocidas", "Versiones de los dispositivos de red cruzadas con NVD (NIST) y el catálogo "
     "de vulnerabilidades explotadas de CISA.", "Consulta de bases públicas con las versiones ya recogidas.",
     "Ninguna."),
    ("Documentos y pruebas", "Políticas, contratos, registro de actividades, copias y formación.",
     "Revisión de los documentos o capturas aportados en el portal.", "Subir los documentos que se pidan."),
    ("Declaraciones", "Lo que no se puede comprobar técnicamente.", "Preguntas en el portal del cliente. Se "
     "marcan como «declarado» en el informe.", "Responder las preguntas pendientes."),
]

FASES = [
    ("1. Preparación", "Firma de la autorización, alta del cliente y planificación de la sesión remota.", "Día 0"),
    ("2. Revisión externa", "Escaneo pasivo del dominio y de lo expuesto a internet.", "Día 1"),
    ("3. Recogida interna", "Conexión a Microsoft 365 o Google Workspace y sesión remota con la sonda "
     "(1–2 horas).", "Días 2–5"),
    ("4. Documentos y aclaraciones", "El cliente aporta documentos y responde lo que no se puede comprobar.",
     "Días 3–10"),
    ("5. Análisis y revisión", "Análisis por área (agentes de IA y reglas) y revisión completa del consultor.",
     "Días 8–12"),
    ("6. Entrega", "Informe firmado, acta de cierre y reunión de resultados.", "Día 15 aprox."),
]

FUERA_DE_ALCANCE = [
    "Pruebas de intrusión (pentesting), explotación de vulnerabilidades o pruebas de contraseñas.",
    "Ingeniería social o simulaciones de phishing.",
    "Revisión de código fuente o de aplicaciones a medida.",
    "Certificación ISO 27001 o ENS: requieren una entidad de certificación acreditada.",
    "Sistemas, sedes o dominios no indicados en la autorización.",
]

_ESTADO_SONDA = {
    "sin_respuesta": "no respondía (apagado, fuera de la oficina o cortafuegos)",
    "sin_credencial": "no se dio cuenta de administrador",
    "sin_permiso": "la cuenta no era administradora",
    "wmi_bloqueado": "WMI bloqueado",
    "sin_admin_share": "recurso Admin$ no accesible",
    "error": "error al ejecutar el recolector",
}


def carta_diagnostico(catalogo: dict[str, Control], dominio: str, hallazgos: dict[str, Hallazgo], empresa: str = "",
                      perfil: Perfil | None = None, firma: dict | None = None, inst=None,
                      hoy: date | None = None) -> str:
    """Carta para que la empresa enseñe a SUS clientes, aseguradoras o proveedores (como la «letter of
    attestation» de Aikido). Dice qué se revisó, cuándo y con qué marco, y el estado por área en dos palabras,
    sin ningún detalle que sirva a un atacante (ni controles que fallan, ni equipos, ni versiones).
    """
    hoy = hoy or date.today()
    perfil = perfil or Perfil()
    recogidas = list(inst.recogidas) if inst is not None else []
    fechas = sorted(r.fecha.isoformat() if hasattr(r.fecha, "isoformat") else str(r.fecha) for r in recogidas)
    inicio = perfil.autorizacion.fecha or (fechas[0] if fechas else "")
    fin = (firma or {}).get("fecha") or (fechas[-1] if fechas else hoy.isoformat())
    nombre = empresa or dominio
    s = _portada("Carta de diagnóstico de ciberseguridad", empresa, dominio, hoy,
                 [f"**Periodo revisado:** del {_fecha(inicio)} al {_fecha(fin)}"])
    demo = [r for r in recogidas if getattr(r, "demostracion", False)]
    if demo or any("demostración" in (h.resumen or "").lower() for h in hallazgos.values()):
        s += ["> Contiene datos de DEMOSTRACIÓN. No es una carta válida.", ""]
    if not firma:
        s += ["> BORRADOR: el informe todavía no está firmado por el auditor. No entregar hasta la firma.", ""]

    s += ["## A quien corresponda", "",
          f"Almaia ha realizado un diagnóstico de ciberseguridad de **{nombre}** ({dominio}) en las fechas "
          "indicadas, con revisión técnica de los sistemas y de la organización. Esta carta resume el alcance y el "
          "resultado general; el informe completo es confidencial y está en poder de la empresa.", ""]

    s += ["## Marco de referencia", "",
          "- CIS Controls v8.1 (grupo de implementación 1), estructurado según NIST CSF 2.0.",
          "- Correspondencias con la Directiva NIS2 (art. 21), el RGPD (art. 32), el Esquema Nacional de "
          "Seguridad e ISO/IEC 27001:2022.", ""]

    s += ["## Alcance y estado por área", "",
          "| Área | Revisada | Estado |", "|---|---|---|"]
    for area in ORDEN_AREAS:
        controles = [c for c in catalogo.values() if c.area == area]
        if not controles:
            continue
        estados = [hallazgos[c.id].estado for c in controles if c.id in hallazgos]
        aplican = [e for e in estados if e != Estado.NO_APLICA]
        evaluados = [e for e in aplican if e != Estado.NO_EVALUADO]
        if not aplican and estados:
            s.append(f"| {AREAS[area]} | — | No aplica |")
            continue
        if not evaluados:
            s.append(f"| {AREAS[area]} | No | Fuera del alcance de este diagnóstico |")
            continue
        criticos_mal = any(c.critico and c.id in hallazgos and hallazgos[c.id].estado == Estado.NO_CUMPLE
                           for c in controles)
        cumplen = sum(1 for e in evaluados if e == Estado.CUMPLE) / len(evaluados)
        if cumplen == 1:
            estado = "Correcto"
        elif cumplen >= 0.75 and not criticos_mal:
            estado = "Correcto, con mejoras menores en el plan de acción"
        else:
            estado = "Con mejoras importantes en el plan de acción"
        s.append(f"| {AREAS[area]} | Sí | {estado} |")
    s.append("")

    s += ["## Qué significa", "",
          "- **Correcto**: las medidas revisadas se cumplen.",
          "- **Correcto, con mejoras menores**: se cumplen al menos tres de cada cuatro medidas y ninguna de las "
          "críticas falla; lo que queda está en el plan de acción.",
          "- **Con mejoras importantes**: faltan medidas relevantes, que están identificadas y priorizadas en el plan "
          "de acción entregado a la empresa.",
          "- La carta refleja la situación en las fechas revisadas y se recomienda renovarla cada 12 meses. "
          "No es una certificación ni garantiza que no haya incidentes.", ""]
    if firma:
        s += [f"Informe firmado por {firma['consultor']} el {_fecha(firma['fecha'])} "
              f"(huella SHA-256 `{firma['huella'][:16]}…`), para comprobar que esta carta corresponde a él.", ""]
    s += _firmas(["Por Almaia"])
    return "\n".join(s) + "\n"


def _fecha(valor: str | None) -> str:
    if not valor:
        return "—"
    try:
        return date.fromisoformat(valor[:10]).strftime("%d/%m/%Y")
    except ValueError:
        return valor


def _celda(texto: str) -> str:
    return str(texto).replace("|", "\\|").replace("\n", " ")


def _portada(titulo: str, empresa: str, dominio: str, hoy: date, extra: list[str] | None = None) -> list[str]:
    s = [f"# {titulo}", "", f"**Cliente:** {empresa or dominio}  ", f"**Dominio:** {dominio}  ",
         f"**Fecha:** {hoy.strftime('%d/%m/%Y')}  "]
    s += [f"{x}  " for x in extra or []]
    return s + [""]


def _firmas(partes: list[str]) -> list[str]:
    s = ["| | " + " | ".join(partes) + " |", "|---|" + "---|" * len(partes)]
    for fila in ("Nombre", "Cargo", "Fecha", "Firma"):
        s.append(f"| {fila} | " + " | ".join(" " for _ in partes) + " |")
    return s


def plan_auditoria(catalogo: dict[str, Control], dominio: str, empresa: str = "", perfil: Perfil | None = None,
                   hoy: date | None = None) -> str:
    hoy = hoy or date.today()
    perfil = perfil or Perfil()
    aut = perfil.autorizacion
    s = _portada("Plan de auditoría de ciberseguridad", empresa, dominio, hoy, ["**Versión:** borrador para "
                                                                               "revisar con el cliente"])
    s += ["## 1. Objetivo", "",
          f"Conocer el estado real de la ciberseguridad de {empresa or dominio}, identificar sus riesgos "
          "principales y proponer un plan de mejora priorizado a 30, 90 y 180 días. La auditoría se basa en "
          "evidencias técnicas siempre que es posible y en marcos reconocidos, no en opiniones.", ""]
    s += ["## 2. Alcance", ""]
    datos = [f"Dominio: {dominio}"]
    if perfil.sector:
        datos.append(f"Sector: {perfil.sector}")
    if perfil.empleados:
        datos.append(f"Personas con ordenador o correo de empresa: {perfil.empleados}")
    if perfil.herramientas:
        datos.append(f"Herramientas principales: {perfil.herramientas}")
    factores = [FACTORES[f].split("(")[0].strip(" ¿?") for f, v in perfil.factores.items() if v and f in FACTORES]
    if factores:
        datos.append("Factores que agravan el riesgo: " + "; ".join(factores).lower())
    s += [f"- {d}" for d in datos] + [""]
    por_area = Counter(c.area for c in catalogo.values())
    s += [f"Se revisan **{len(catalogo)} controles en {len(por_area)} áreas**:", "",
          "| Área | Controles |", "|---|---|"]
    s += [f"| {AREAS[a]} | {por_area[a]} |" for a in ORDEN_AREAS if por_area.get(a)]
    s += ["", "**Fuera del alcance:**", ""] + [f"- {x}" for x in FUERA_DE_ALCANCE] + [""]
    s += ["## 3. Marcos de referencia", "", "| Marco | Uso |", "|---|---|"]
    s += [f"| {m} | {u} |" for m, u in MARCOS] + [""]
    s += ["## 4. Método y fuentes de evidencia", "",
          "| Fuente | Qué se revisa | Cómo | Qué tiene que hacer la empresa |", "|---|---|---|---|"]
    s += [f"| {_celda(a)} | {_celda(b)} | {_celda(c)} | {_celda(d)} |" for a, b, c, d in FUENTES]
    s += ["", "Todo el trabajo se hace en remoto. No se instala nada de forma permanente: la sonda copia el "
          "recolector de forma temporal en cada equipo y lo borra al terminar.", ""]
    s += ["## 5. Reglas de actuación", "",
          "- **Solo lectura y no intrusivo:** no se cambia ninguna configuración, no se prueban contraseñas y no se "
          "explota ninguna vulnerabilidad.",
          "- **Comprobaciones de red incluidas:** se pregunta por SNMP a impresoras, routers y NAS con la comunidad de "
          "fábrica «public» (y con la de la empresa, si la da), solo para leer modelo y versión y avisar si la de "
          "fábrica sigue activa; y se prueba la salida a internet resolviendo dominios de prueba de filtrado y "
          "conectando a un servicio público de prueba de puertos. Nada de esto cambia la configuración.",
          "- **Confidencialidad:** las evidencias se guardan cifradas y con acceso restringido al equipo auditor. Solo "
          "salen hacia los servicios necesarios para el análisis: el proveedor de IA (como subencargado, con los "
          "nombres de las personas sustituidos por seudónimos) y, sin datos personales, las bases públicas de "
          "vulnerabilidades. No se comparten con nadie más.",
          "- **Solo redes y sistemas de la empresa:** la sonda solo revisa redes privadas (nunca direcciones de "
          "internet) y los servicios en la nube se leen solo con permisos de lectura que concede la propia empresa.",
          "- **Inteligencia artificial:** parte del análisis lo hacen agentes de IA. Los nombres de usuario se "
          "sustituyen por seudónimos antes de enviarse, y todo lo revisa y firma una persona (Reglamento de IA, "
          "art. 50).",
          "- **Protección de datos:** el auditor actúa como encargado del tratamiento (RGPD, art. 28). Las "
          "evidencias se conservan solo el tiempo pactado y después se borran.",
          "- **Credenciales:** la empresa crea una cuenta de administrador temporal para la sesión y la elimina o "
          "cambia su contraseña al terminar. Las contraseñas nunca se envían por correo ni por chat.", ""]
    s += ["## 6. Fases y calendario orientativo", "", "| Fase | Contenido | Plazo |", "|---|---|---|"]
    s += [f"| {a} | {_celda(b)} | {c} |" for a, b, c in FASES] + [""]
    s += ["## 7. Responsabilidades", "", "**La empresa:**", "",
          "- Designar un interlocutor y, si lo hay, avisar a su proveedor informático.",
          "- Confirmar que puede autorizar la revisión de todo lo que entra en el alcance. Si algún aparato o servicio "
          "es de un tercero (router del operador, impresoras en alquiler, servidores de un proveedor), avisarle o "
          "excluirlo.",
          "- Informar a su personal de que se revisa la seguridad de equipos y cuentas de la empresa (RGPD, art. 13, "
          "y LOPDGDD, art. 87): se leen configuraciones, extensiones del navegador, inicios de sesión fallidos y "
          "direcciones de correo filtradas, nunca el contenido de correos, documentos ni la navegación.",
          "- Firmar la autorización y aceptar el consentimiento de solo lectura en la nube.",
          "- Permitir la sesión remota y tener los equipos encendidos y conectados durante la recogida.",
          "- Aportar los documentos y responder las preguntas pendientes en el portal.", "",
          "**El auditor:**", "",
          "- Actuar solo dentro del alcance autorizado y con las reglas anteriores.",
          "- Avisar de inmediato si encuentra un riesgo grave o indicios de un incidente en curso.",
          "- Entregar el informe revisado y firmado, el plan de acción y el acta de cierre.", ""]
    s += ["## 8. Criterios de evaluación", "",
          "- Cada control queda como **cumple**, **parcial**, **no cumple**, **no aplica** o **sin evaluar**.",
          "- Cada resultado indica su respaldo: **verificado** (comprobado técnicamente o con documento) o "
          "**declarado** (solo lo indica la empresa).",
          "- Lo que no se puede evaluar se considera no protegido al calcular los riesgos.",
          "- Los riesgos se valoran como probabilidad × impacto (1 a 25) sobre 20 escenarios habituales en pymes, "
          "ajustados al perfil de la empresa.", ""]
    s += ["## 9. Entregables", "",
          "- Informe de auditoría: resumen ejecutivo, situación por área, riesgos, plan de acción a 30, 90 y 180 "
          "días, mapa de cumplimiento y anexo técnico con las evidencias.",
          "- Acta de cierre con el trabajo realizado, la cobertura y las limitaciones.",
          "- Reunión de presentación de resultados.", ""]
    s += ["## 10. Autorización", ""]
    if aut.firmada:
        s += [f"Autorización firmada por {aut.firmante or '—'}{f' ({aut.cargo})' if aut.cargo else ''} el "
              f"{_fecha(aut.fecha)}.", "", f"Alcance autorizado: {aut.alcance or '—'}", ""]
    else:
        s += ["> Falta la autorización firmada. Hasta tenerla solo se hace el escaneo externo pasivo. Debe "
              "cubrir la lectura de la nube, la revisión de la red interna (incluida la consulta SNMP con la "
              "comunidad de fábrica «public» y las pruebas de salida a internet) y la ejecución temporal del "
              "recolector en los equipos.", ""]
    s += ["## Conformidad", "", "Ambas partes aceptan este plan.", ""] + _firmas(["Por la empresa", "Auditor"])
    return "\n".join(s) + "\n"


def _cobertura_sonda(inst) -> tuple[list[str], list[str]]:
    """Equipos leídos y no leídos por la sonda (vacío si no se usó)."""
    if inst is None:
        return [], []
    ev = inst.obtener("sonda/cobertura")
    if ev is None:
        return [], []
    leidos, fallidos = [], []
    for o in ev.datos.get("objetivos") or []:
        nombre = o.get("equipo") or o.get("ip") or "?"
        if o.get("estado") == "leido":
            leidos.append(nombre)
        else:
            fallidos.append(f"{nombre}: {_ESTADO_SONDA.get(o.get('estado'), o.get('motivo') or 'no leído')}")
    return leidos, fallidos


def acta_cierre(catalogo: dict[str, Control], dominio: str, hallazgos: dict[str, Hallazgo], empresa: str = "",
                perfil: Perfil | None = None, firma: dict | None = None,
                inst=None, riesgos: list | None = None, documentos: int = 0, hoy: date | None = None) -> str:
    """Acta de cierre. `firma` es la firma vigente del informe (revision.firma_vigente), si la hay."""
    hoy = hoy or date.today()
    perfil = perfil or Perfil()
    recogidas = list(inst.recogidas) if inst is not None else []
    inicio = perfil.autorizacion.fecha or min((r.fecha.isoformat() if hasattr(r.fecha, "isoformat") else str(r.fecha)
                                               for r in recogidas), default="")
    s = _portada("Acta de cierre de la auditoría de ciberseguridad", empresa, dominio, hoy,
                 [f"**Periodo:** del {_fecha(inicio)} al {hoy.strftime('%d/%m/%Y')}"])
    demo = [r for r in recogidas if getattr(r, "demostracion", False)]
    if demo or any("demostración" in (h.resumen or "").lower() for h in hallazgos.values()):
        s += ["> Contiene datos de DEMOSTRACIÓN. No es un acta válida para un cliente.", ""]

    s += ["## 1. Trabajo realizado", ""]
    if recogidas:
        s += ["| Fuente | Fecha | Alcance |", "|---|---|---|"]
        for r in recogidas:
            fecha = r.fecha.isoformat() if hasattr(r.fecha, "isoformat") else str(r.fecha)
            s.append(f"| {_celda(r.fuente)} | {_fecha(fecha)} | {_celda(r.alcance or '—')} |")
        s.append("")
    leidos, fallidos = _cobertura_sonda(inst)
    if leidos or fallidos:
        s.append(f"- Sonda: {len(leidos)} equipos leídos en remoto, {len(fallidos)} no se pudieron leer.")
    if inst is not None:
        red = next(iter(inst.buscar(tipo="descubrimiento_red")), None)
        if red and red.datos.get("dispositivos"):
            s.append(f"- Red local: {len(red.datos['dispositivos'])} dispositivos identificados.")
        s.append(f"- Evidencias técnicas reunidas: {len(inst.evidencias)}.")
    if documentos:
        s.append(f"- Documentos y pruebas aportados por la empresa: {documentos}.")
    s.append("")

    estados = Counter(h.estado for h in hallazgos.values())
    verificados = sum(1 for h in hallazgos.values() if h.respaldo == Respaldo.VERIFICADO
                      and h.estado not in (Estado.NO_EVALUADO, Estado.NO_APLICA))
    evaluados = sum(v for k, v in estados.items() if k not in (Estado.NO_EVALUADO,))
    sin_evaluar = sorted(cid for cid in catalogo if cid not in hallazgos
                         or hallazgos[cid].estado == Estado.NO_EVALUADO)
    declarados = sorted(cid for cid, h in hallazgos.items() if h.respaldo == Respaldo.DECLARADO
                        and h.estado not in (Estado.NO_EVALUADO, Estado.NO_APLICA))
    s += ["## 2. Cobertura", "", "| | Controles |", "|---|---|",
          f"| Revisados | {evaluados} de {len(catalogo)} |",
          f"| Verificados técnicamente o con documento | {verificados} |",
          f"| Solo declarados por la empresa | {len(declarados)} |",
          f"| No aplican | {estados.get(Estado.NO_APLICA, 0)} |",
          f"| Sin evaluar | {len(sin_evaluar)} |", ""]

    s += ["## 3. Limitaciones", ""]
    limites = []
    if fallidos:
        limites.append("Equipos que la sonda no pudo leer: " + "; ".join(fallidos) + ".")
    for r in recogidas:
        if getattr(r, "faltan", None):
            limites.append(f"{r.fuente}: no se pudo leer " + "; ".join(sorted(set(map(str, r.faltan.values()))))
                           + ".")
    if sin_evaluar:
        limites.append("Controles sin evaluar (se consideran no protegidos): " + ", ".join(sin_evaluar) + ".")
    if declarados:
        limites.append("Controles basados solo en lo declarado por la empresa: " + ", ".join(declarados) + ".")
    limites.append("El resultado refleja la situación en las fechas de la recogida. No incluye pruebas de "
                   "intrusión ni garantiza la ausencia de vulnerabilidades no conocidas.")
    s += [f"- {x}" for x in limites] + [""]

    s += ["## 4. Resultado resumido", "",
          f"- Cumplen: {estados.get(Estado.CUMPLE, 0)} · Parcial: {estados.get(Estado.PARCIAL, 0)} · "
          f"No cumplen: {estados.get(Estado.NO_CUMPLE, 0)}"]
    criticos = sorted(cid for cid, h in hallazgos.items() if h.estado == Estado.NO_CUMPLE and cid in catalogo
                      and catalogo[cid].critico)
    if criticos:
        s.append("- Controles críticos que no se cumplen: " + "; ".join(f"{c} {catalogo[c].titulo}"
                                                                        for c in criticos) + ".")
    if riesgos:
        s.append("- Riesgos principales: " + "; ".join(f"{r.escenario.nombre} ({r.nivel_texto}, {r.nivel}/25)"
                                                       for r in riesgos[:5]) + ".")
    s.append("")

    s += ["## 5. Entregables", ""]
    if firma:
        s.append(f"- Informe de auditoría firmado por {firma['consultor']} el {_fecha(firma['fecha'])}. "
                 f"Huella SHA-256: `{firma['huella'][:16]}…`")
    else:
        s.append("- Informe de auditoría: **pendiente de firma del auditor**.")
    s += ["- Plan de acción a 30, 90 y 180 días (incluido en el informe).", "- Esta acta de cierre.", ""]

    s += ["## 6. Cierre de accesos", "", "Marcar al firmar:", "",
          "- ☐ Cuenta de administrador temporal eliminada o con la contraseña cambiada.",
          "- ☐ Sesión de asistencia remota cerrada.",
          "- ☐ Consentimiento de solo lectura en Microsoft 365 o Google Workspace revocado (si la empresa lo "
          "prefiere).",
          "- ☐ Ficheros temporales del recolector borrados de los equipos (la sonda lo hace automáticamente).",
          "- ☐ Plazo de conservación de las evidencias acordado y fecha de borrado anotada.", ""]
    s += ["## Conformidad", "", "La empresa recibe los entregables y da por cerrada la recogida de datos.", ""]
    s += _firmas(["Por la empresa", "Auditor"])
    return "\n".join(s) + "\n"


def herramientas_detectadas(inst, hallazgos: dict[str, Hallazgo] | None = None) -> list[tuple[str, str]]:
    """(herramienta, dónde se vio) de las herramientas de IA encontradas en el diagnóstico, sin nombres de equipos."""
    from auditoria.recolector.ia import TEXTO_TIPO

    vistas: dict[str, str] = {}
    for ev in inst.buscar(tipo="equipo_ia") if inst else []:
        for h in ev.datos.get("herramientas") or []:
            texto = TEXTO_TIPO.get(h["tipo"], h["tipo"])
            vistas.setdefault(h["herramienta"], texto[:1].upper() + texto[1:])
    h7 = (hallazgos or {}).get("IA-07")
    for app in (h7.evidencia.get("apps_ia") or []) if h7 and isinstance(h7.evidencia, dict) else []:
        vistas.setdefault(app["nombre"], f"Conectada a {h7.evidencia.get('fuente', 'la nube')}")
    return sorted(vistas.items())


def normas_ia(dominio: str, empresa: str = "", detectadas: list[tuple[str, str]] | None = None,
              hoy: date | None = None) -> str:
    """Plantilla de normas de uso de la IA para que la empresa la complete, apruebe y haga firmar (IA-03).

    Recoge los puntos del modelo `uso_ia` de politicas/modelos.yaml, así que, rellenada, sirve de prueba para IA-03."""
    hoy = hoy or date.today()
    nombre = empresa or dominio
    s = _portada("Normas de uso de la inteligencia artificial", nombre, dominio, hoy,
                 ["**Versión:** 1 · **Aprobada por:** [nombre y cargo] · **Próxima revisión:** "
                  f"{hoy.replace(year=hoy.year + 1).strftime('%d/%m/%Y')}"])
    s += ["> Plantilla preparada por AuditorIA. Completa lo que está entre corchetes, borra lo que no aplique y "
          "pide a cada persona que la lea y la firme. No es asesoramiento jurídico.", ""]
    s += ["## 1. Para qué sirven estas normas", "",
          f"Para que en {nombre} la inteligencia artificial (IA) se use de forma útil sin poner en riesgo los datos "
          "de la empresa, de sus clientes ni de su personal. Se aplican a toda persona que trabaje para la empresa, "
          "con equipos propios o de la empresa, y a cualquier herramienta que genere textos, imágenes, audio, "
          "código, resúmenes, traducciones o transcripciones.", ""]
    s += ["## 2. Herramientas permitidas", "",
          "Solo se pueden usar para trabajar estas herramientas, con la **cuenta de empresa** y nunca con una cuenta "
          "personal o gratuita. Para añadir una nueva hay que pedirlo al responsable (apartado 9).", "",
          "| Herramienta | Para qué se usa | Cuenta de empresa y sin entrenamiento con los datos | Quién puede usarla |",
          "|---|---|---|---|",
          "| [p. ej. Copilot con Microsoft 365] | [redactar, resumir] | [Sí] | [todo el personal] |",
          "| [ ] | [ ] | [ ] | [ ] |", ""]
    if detectadas:
        s += ["Herramientas de IA encontradas en el diagnóstico. Decide si se aprueban (y se pasan a la tabla anterior) "
              "o se desinstalan y se retiran sus permisos:", "",
              "| Herramienta | Tipo | ¿Se aprueba? |", "|---|---|---|"]
        s += [f"| {_celda(h)} | {_celda(donde)} | [Sí / No] |" for h, donde in detectadas]
        s += [""]
    s += ["Está prohibido conectar por cuenta propia aplicaciones de IA al correo, al calendario, a los archivos o a "
          "las reuniones de la empresa, e instalar extensiones de IA en el navegador sin aprobación.", ""]
    s += ["## 3. Datos que nunca se meten en una IA", "",
          "Salvo que la herramienta esté aprobada expresamente para ese uso:", "",
          "- Datos personales de clientes, pacientes, personal o candidatos (nombres, DNI, teléfonos, direcciones).",
          "- Datos de salud, económicos o de otras categorías especiales.",
          "- Contraseñas, claves, códigos de acceso o datos bancarios.",
          "- Contratos, ofertas, precios, documentación interna o de clientes marcada como confidencial.",
          "", "Si hace falta trabajar con un documento así, se quitan antes los datos que identifican a las personas.", ""]
    s += ["## 4. Una persona revisa siempre el resultado", "",
          "La IA se equivoca y a veces se inventa datos, citas o normas. Todo lo que produce lo revisa una persona "
          "antes de usarlo, enviarlo a un cliente o publicarlo, y esa persona es responsable del resultado.", ""]
    s += ["## 5. Automatizaciones y agentes de IA", "",
          "Ninguna IA puede actuar sola (enviar correos, contestar a clientes, cambiar o borrar datos, pagar o decidir "
          "sobre personas) sin aprobación previa del responsable. Cada automatización tendrá:", "",
          "- una descripción de qué datos usa y qué hace;", "- solo los permisos que necesita;",
          "- aprobación de una persona antes de las acciones importantes;", "- un registro de lo que hace.", "",
          "No se usa IA para seleccionar personal, evaluar empleados o conceder crédito sin consultarlo antes con el "
          "responsable y con asesoría jurídica.", ""]
    s += ["## 6. Transparencia", "",
          "- Si un chatbot o asistente habla con clientes, se les avisa desde el principio de que es una IA.",
          "- Las imágenes, vídeos o audios realistas hechos con IA que se publiquen se identifican como generados.",
          "- No se usa la IA para imitar la voz o la imagen de una persona real sin su permiso.", ""]
    s += ["## 7. Formación", "",
          "Antes de usar una herramienta de IA, cada persona recibe una formación breve sobre su uso seguro "
          "(estas normas, sus errores habituales y qué datos no meter). Se repite cada año y se guarda el registro de "
          "asistencia (Reglamento europeo de IA, art. 4).", ""]
    s += ["## 8. Si algo sale mal", "",
          "Si se ha metido en una IA un dato que no se debía, o una IA ha causado un error (un correo mal enviado, un "
          "dato cambiado), se avisa **ese mismo día** al responsable, sin borrar nada. El responsable valorará si hay "
          "que borrar el historial, avisar al proveedor o comunicarlo a la Agencia Española de Protección de Datos "
          "(72 horas desde que se conoce, si hay riesgo para las personas).", ""]
    s += ["## 9. Responsable y revisión", "",
          "- **Responsable del uso de la IA:** [nombre, cargo, correo].",
          "- Estas normas se revisan al menos una vez al año y cuando se aprueba una herramienta nueva.",
          "- Incumplirlas puede tener las consecuencias previstas en el régimen disciplinario aplicable.", ""]
    s += ["## 10. Aceptación", "",
          "He leído estas normas y me comprometo a cumplirlas.", "",
          "| Nombre | Puesto | Fecha | Firma |", "|---|---|---|---|"]
    s += ["| | | | |" for _ in range(8)]
    return "\n".join(s) + "\n"


TIPOS = {"plan": "plan de auditoría", "acta": "acta de cierre", "normas-ia": "normas de uso de la IA",
         "carta": "carta de diagnóstico para terceros"}


def a_html(md: str, titulo: str) -> str:
    """HTML imprimible, sin salto de página en cada apartado (son documentos cortos)."""
    from auditoria.html import markdown_a_html

    return markdown_a_html(md, titulo, documento_corto=True)


def desde_almacen(almacen, catalogo: dict[str, Control], dominio: str, tipo: str,
                  fuentes: tuple[str, ...] = ("escaneo", "m365", "google", "recolector", "auditoria")) -> str:
    """Markdown del plan o del acta con los datos guardados del cliente (web o línea de órdenes)."""
    from auditoria.informe import combinar_hallazgos
    from auditoria.instantanea import Instantanea
    from auditoria.revision import aplicar_revision, firma_vigente
    from auditoria.riesgos import cargar_escenarios, evaluar_riesgos

    if tipo not in TIPOS:
        raise ValueError(f"Documento desconocido: {tipo}. Usa {', '.join(TIPOS)}.")
    sesion = almacen.sesion(dominio)
    perfil = Perfil.model_validate(sesion.perfil) if sesion.perfil else None
    if tipo == "plan":
        return plan_auditoria(catalogo, dominio, sesion.empresa, perfil)
    if tipo == "normas-ia":
        ruta = almacen.ruta(dominio, "instantanea.json")
        inst = Instantanea.cargar(ruta) if ruta.exists() else None
        nube = combinar_hallazgos(catalogo, *[almacen.hallazgos(dominio, f) for f in ("m365", "google")])
        return normas_ia(dominio, sesion.empresa, herramientas_detectadas(inst, nube))
    hallazgos = aplicar_revision(catalogo, combinar_hallazgos(
        catalogo, *[almacen.hallazgos(dominio, f) for f in fuentes], sesion.hallazgos()), sesion.revision)
    ruta = almacen.ruta(dominio, "instantanea.json")
    inst = Instantanea.cargar(ruta) if ruta.exists() else None
    if tipo == "carta":
        return carta_diagnostico(catalogo, dominio, hallazgos, sesion.empresa, perfil,
                                 firma_vigente(sesion.revision, hallazgos), inst)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos, perfil)
    documentos = sum(len(e.get("pruebas", [])) for e in sesion.controles.values())
    return acta_cierre(catalogo, dominio, hallazgos, sesion.empresa, perfil,
                       firma_vigente(sesion.revision, hallazgos), inst, riesgos, documentos)
