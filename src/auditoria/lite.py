"""Diagnóstico lite: muestra gratuita para el chatbot de la web.

Junta unas pocas comprobaciones pasivas del dominio (correo, web, dominio y obligaciones legales de la
web) con diez preguntas de sí o no sobre lo que más suelen tener mal las pymes, y devuelve un semáforo
con los fallos más graves explicados en lenguaje de negocio.

Reglas que no se tocan:
- Solo se enseñan fallos reales: lo comprobado sale de las consultas y lo declarado se marca como
  «según tus respuestas». Nada se exagera ni se inventa (sería publicidad engañosa).
- Todo es pasivo y con información pública: no hace falta autorización del dominio.
- La exposición a internet (Shodan InternetDB) queda fuera por defecto: la fuente gratuita no permite
  uso comercial.

Modo «gancho» (por defecto, como el pentest de Aikido): se dice siempre cuántos fallos hay y de qué
gravedad, pero de los graves comprobados desde fuera solo se enseña uno entero como muestra; del resto
se dice el tema y la gravedad, y el detalle y el arreglo quedan para el diagnóstico completo. Lo que el
cliente ha contestado y lo leve se enseña siempre entero. Lo bloqueado no viaja en la respuesta (ni en
el JSON), así que no se puede leer desde el navegador. Modo «abierto»: se enseña todo como antes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.correo_dns import normalizar_dominio
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.modelos import Control, Estado, Hallazgo, Severidad

# Comprobaciones automáticas del lite: lo que más falla y más se entiende. Se dejan fuera las de
# severidad baja que solo meten ruido (DNSSEC, CAA, MTA-STS) y el inventario de subdominios.
CONTROLES_AUTOMATICOS = (
    "COR-01", "COR-02", "COR-03", "DNS-04", "DNS-05", "EXT-02",
    "LEG-01", "LEG-02", "LEG-03", "WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-05",
)
CONTROL_EXPOSICION = "EXT-03"


@dataclass(frozen=True)
class TextoLite:
    titulo: str
    riesgo: str  # qué le puede pasar a la empresa, sin siglas
    arreglo: str  # una frase


# Textos para gerentes de los fallos comprobados. El resumen técnico del escaneo va aparte como detalle.
TEXTOS: dict[str, TextoLite] = {
    "COR-01": TextoLite("Cualquiera puede enviar correos haciéndose pasar por vosotros",
                        "Sin una lista de servidores autorizados (SPF), un estafador puede mandar facturas o "
                        "peticiones de pago desde vuestra dirección.",
                        "Publicar un registro SPF con los servicios que envían vuestro correo."),
    "COR-02": TextoLite("Vuestro correo se puede suplantar",
                        "No le decís a Gmail ni a Outlook que rechacen los correos falsos con vuestro nombre "
                        "(DMARC). Es la puerta del fraude del falso proveedor y de las facturas con la cuenta "
                        "bancaria cambiada.",
                        "Activar DMARC en modo cuarentena o rechazo después de revisar quién envía en vuestro nombre."),
    "COR-03": TextoLite("Vuestros correos no van firmados",
                        "Sin firma (DKIM) es más fácil falsificar vuestros correos y más probable que los "
                        "vuestros acaben en spam.",
                        "Activar la firma DKIM en Microsoft 365, Google Workspace o vuestro proveedor."),
    "DNS-04": TextoLite("El dominio puede caducar",
                        "Si el dominio caduca, se paran la web y el correo, y otra persona puede registrarlo "
                        "y recibir vuestros correos.",
                        "Activar la renovación automática y revisar la tarjeta de pago."),
    "DNS-05": TextoLite("El dominio no está bloqueado contra robos",
                        "Sin el bloqueo de transferencia, quien consiga entrar en la cuenta del registrador "
                        "puede llevarse el dominio a otro sitio.",
                        "Pedir al registrador que active el bloqueo de transferencia."),
    "EXT-02": TextoLite("Hay subdominios abandonados que otro puede ocupar",
                        "Algún subdominio apunta a un servicio dado de baja. Un atacante puede darlo de alta a "
                        "su nombre y publicar una web falsa con vuestra dirección.",
                        "Borrar en el DNS los subdominios que ya no se usan."),
    "EXT-03": TextoLite("Hay servicios delicados abiertos a internet",
                        "Accesos como el escritorio remoto o bases de datos abiertas son la entrada más usada "
                        "por el ransomware.",
                        "Cerrarlos en el router o protegerlos con VPN y doble factor."),
    "LEG-01": TextoLite("Al aviso legal de la web le faltan datos obligatorios",
                        "La ley de servicios de internet (LSSI) obliga a mostrar el nombre, el NIF y los datos de "
                        "contacto. No hacerlo es una infracción con multas de hasta 30.000 €.",
                        "Completar el aviso legal con la razón social, el NIF, el domicilio y el registro."),
    "LEG-02": TextoLite("Falta o está incompleta la política de privacidad",
                        "El RGPD obliga a informar de quién trata los datos, para qué y cómo ejercer los "
                        "derechos, y la Agencia de Protección de Datos lo sanciona.",
                        "Publicar una política de privacidad completa y enlazarla desde los formularios."),
    "LEG-03": TextoLite("La web pone cookies de seguimiento sin pedir permiso",
                        "Instalar cookies de analítica o publicidad antes de que el visitante acepte va contra "
                        "la ley y la Agencia de Protección de Datos lo multa a menudo.",
                        "Usar un banner de cookies que bloquee de verdad hasta que el visitante acepte."),
    "WEB-01": TextoLite("La web no va cifrada",
                        "Lo que se escribe en la web (formularios, contraseñas) puede leerse por el camino, y "
                        "los navegadores la marcan como «no segura».",
                        "Activar HTTPS y redirigir todo el tráfico a él."),
    "WEB-02": TextoLite("El certificado de la web falla o está a punto de caducar",
                        "Los navegadores avisan de «conexión no segura» y los clientes se van.",
                        "Renovar el certificado y dejar la renovación automática."),
    "WEB-03": TextoLite("La web no tiene protecciones básicas del navegador",
                        "Faltan cabeceras de seguridad que impiden que se copie la web dentro de otra o que se "
                        "le inyecte código.",
                        "Añadir las cabeceras de seguridad en el servidor o en el plugin de seguridad."),
    "WEB-04": TextoLite("La web usa programas viejos o deja ver sus versiones",
                        "Las versiones sin soporte tienen fallos conocidos que se atacan de forma automática; "
                        "es la causa más habitual de webs hackeadas.",
                        "Actualizar el gestor de contenidos, los plugins y PHP, y ocultar las versiones."),
    "WEB-05": TextoLite("La web acepta cifrados antiguos",
                        "Admite versiones de cifrado retiradas (TLS 1.0 y 1.1) que ya no se consideran seguras.",
                        "Desactivar TLS 1.0 y 1.1 en el servidor o en el alojamiento."),
}

Respuesta = Literal["si", "no", "nose"]


@dataclass(frozen=True)
class PreguntaLite:
    id: str
    texto: str
    tanda: int  # 1 = obligatoria, 2 = opcional
    control_id: str | None  # control del catálogo completo con el que se corresponde
    severidad: Severidad
    fallo: TextoLite  # lo que se enseña si la respuesta es «no» o «no sé»
    dato: str  # por qué se pregunta: cuántas empresas lo cumplen y fuente


# Las diez que menos cumplen las pymes según el Observatorio de la Cámara de Comercio (2025) y la
# Cyber Security Breaches Survey 2025/2026 del Gobierno británico. Se excluyen las que casi todas
# cumplen (antivirus, actualizaciones, cuentas de administrador).
PREGUNTAS: tuple[PreguntaLite, ...] = (
    PreguntaLite("doble_factor", "¿Todo el mundo entra al correo con doble factor (un código en el móvil además de la "
                 "contraseña)?", 1, "MFA-01", Severidad.CRITICA,
                 TextoLite("El correo no tiene doble factor",
                           "Con una sola contraseña robada entran en el correo, piden pagos en vuestro nombre y "
                           "llegan a todo lo demás. Es la forma más habitual de entrar en una pyme.",
                           "Activar el doble factor para todas las cuentas, empezando por dirección y administración."),
                 "solo el 40 % de las empresas españolas lo usa"),
    PreguntaLite("verificar_pagos", "Si un proveedor o el jefe pide un pago urgente o un cambio de cuenta bancaria, "
                 "¿se confirma siempre por teléfono a un número conocido?", 1, "IA-12", Severidad.ALTA,
                 TextoLite("No hay un procedimiento para confirmar pagos",
                           "El fraude del falso proveedor y la suplantación de la voz del jefe con IA vacían "
                           "cuentas en minutos; sin una llamada de comprobación es fácil caer.",
                           "Acordar que todo cambio de cuenta o pago urgente se confirma por teléfono a un número "
                           "conocido."),
                 "solo el 11 % de las empresas españolas tiene medidas contra fraudes hechos con IA"),
    PreguntaLite("formacion", "¿La plantilla ha recibido formación sobre correos engañosos en el último año?",
                 1, "FOR-01", Severidad.ALTA,
                 TextoLite("La plantilla no está formada contra engaños",
                           "La mayoría de ataques empiezan con un correo o un mensaje engañoso; sin formación, "
                           "basta un clic para que entren.",
                           "Una sesión corta al año y algún simulacro de correo engañoso."),
                 "solo el 19 % de las empresas forma a su plantilla (Reino Unido)"),
    PreguntaLite("plan_incidentes", "¿Tenéis escrito qué hacer y a quién llamar si os atacan?",
                 1, "INC-02", Severidad.ALTA,
                 TextoLite("No hay plan para un ataque",
                           "Sin plan se pierden horas clave, se borran pruebas y se pueden incumplir los plazos de "
                           "aviso a la Agencia de Protección de Datos (72 horas).",
                           "Una página con los pasos, los contactos y quién decide."),
                 "solo el 21 % de las microempresas lo tiene (Reino Unido)"),
    PreguntaLite("copias", "¿Tenéis copia de seguridad fuera de la oficina y habéis probado a recuperarla este año?",
                 1, "COP-03", Severidad.CRITICA,
                 TextoLite("Las copias de seguridad no están a salvo o no se han probado",
                           "Un ransomware cifra también las copias que están conectadas a la oficina, y una copia "
                           "que nunca se ha probado puede no servir el día que hace falta.",
                           "Tener una copia fuera de la oficina y desconectada, y probar a recuperar algo cada año."),
                 "casi todas dicen tener copia, pero pocas prueban a recuperarla"),
    PreguntaLite("normas_ia", "¿Hay normas sobre qué datos se pueden meter en ChatGPT u otras IA?",
                 2, "IA-03", Severidad.ALTA,
                 TextoLite("No hay normas para usar la IA",
                           "Se pueden estar metiendo datos de clientes o contratos en herramientas de IA "
                           "personales, y el Reglamento europeo de IA obliga a formar a la plantilla.",
                           "Unas normas de una página y cuentas de empresa para la IA que se use."),
                 "solo el 24 % de las empresas que usan IA tiene normas (Reino Unido)"),
    PreguntaLite("proveedores", "¿Habéis revisado la seguridad de los proveedores que acceden a vuestros datos o "
                 "sistemas?", 2, "PRV-02", Severidad.MEDIA,
                 TextoLite("No se revisa a los proveedores",
                           "Muchos ataques entran por el informático externo o por un programa de un proveedor, "
                           "y el RGPD os hace responsables de a quién dais los datos.",
                           "Una lista de proveedores con acceso y su contrato de encargado del tratamiento."),
                 "solo el 15 % revisa a sus proveedores (Reino Unido)"),
    PreguntaLite("seguro", "¿Tenéis un seguro que cubra ciberataques?", 2, "GOB-06", Severidad.MEDIA,
                 TextoLite("No hay seguro de ciberataques",
                           "Recuperarse de un ransomware cuesta caro entre días de parada, técnicos y avisos, "
                           "y muchas pólizas generales no lo cubren.",
                           "Revisar si vuestra póliza lo cubre o pedir un seguro de ciberriesgos."),
                 "solo el 24 % de las empresas españolas lo tiene"),
    PreguntaLite("responsable", "¿Hay alguien responsable de la ciberseguridad y unas normas por escrito?",
                 2, "GOB-01", Severidad.MEDIA,
                 TextoLite("Nadie se ocupa de la ciberseguridad",
                           "Si no es tarea de nadie, nadie revisa las copias, las bajas de empleados ni los avisos.",
                           "Nombrar a una persona (interna o externa) y escribir unas normas básicas."),
                 "solo el 43 % de las empresas españolas tiene una estrategia formal"),
    PreguntaLite("revision_equipos", "¿Alguien comprueba cada cierto tiempo que los ordenadores siguen bien "
                 "configurados?", 2, None, Severidad.MEDIA,
                 TextoLite("Nadie revisa los ordenadores",
                           "Con el tiempo se desactivan protecciones, quedan programas sin actualizar y cuentas "
                           "de antiguos empleados.",
                           "Una revisión periódica de equipos, que es justo lo que hace el diagnóstico completo."),
                 "solo el 49 % de las empresas españolas lo hace"),
)
_PREGUNTAS = {p.id: p for p in PREGUNTAS}

FUENTES = (
    "Cámara de Comercio de España, Observatorio de competitividad empresarial: ciberseguridad (2025)",
    "Gobierno del Reino Unido, Cyber Security Breaches Survey 2025/2026",
)
AVISO = ("Resultado generado de forma automática por Almaia a partir de "
         "información pública del dominio y de tus respuestas. Es una muestra orientativa, no un diagnóstico "
         "completo.")
CIERRE = ("Esto es solo una muestra: el diagnóstico completo revisa 148 puntos en 19 áreas, incluidos los "
          "ordenadores, la red, el correo por dentro y la nube, y entrega un plan de acción.")
MAXIMO_HALLAZGOS = 5
MUESTRAS = 1  # en modo gancho, fallos comprobados que se enseñan enteros (los más graves)
Modo = Literal["gancho", "abierto"]
MODOS: tuple[str, ...] = ("gancho", "abierto")
# Tema de cada fallo bloqueado: lo único que se dice de él, además de la gravedad.
_TEMAS = {"COR": "el correo", "DNS": "el dominio", "EXT": "el dominio", "LEG": "las obligaciones legales de la web",
          "WEB": "la web"}
_ORDEN = {Severidad.CRITICA: 0, Severidad.ALTA: 1, Severidad.MEDIA: 2, Severidad.BAJA: 3}


class HallazgoLite(BaseModel):
    titulo: str
    riesgo: str
    arreglo: str
    severidad: Severidad
    origen: Literal["comprobado", "segun_respuestas"]
    control_id: str | None = None
    detalle: str = ""  # resumen técnico del escaneo, solo para lo comprobado
    tema: str = ""


class BloqueadoLite(BaseModel):
    """Fallo real comprobado que no se detalla en la versión gratuita: solo tema y gravedad."""
    tema: str
    severidad: Severidad


class ResultadoLite(BaseModel):
    dominio: str
    semaforo: Literal["rojo", "ambar", "verde"]
    titular: str
    comprobaciones: int  # automáticas que se pudieron hacer
    preguntas_respondidas: int
    fallos: int  # total de fallos encontrados, se enseñen o no
    hallazgos: list[HallazgoLite]  # los más graves, como mucho MAXIMO_HALLAZGOS
    bien: list[str]  # lo comprobado que está bien, para que el resultado sea justo
    modo: Modo = "abierto"
    recuento: dict[str, int] = {}  # fallos por gravedad (critica, alta, media, baja), todos
    bloqueados: list[BloqueadoLite] = []  # modo gancho: fallos comprobados sin detalle
    aviso: str = AVISO
    cierre: str = CIERRE
    fuentes: list[str] = list(FUENTES)


def controles_lite(catalogo: dict[str, Control], con_exposicion: bool = False) -> dict[str, Control]:
    ids = CONTROLES_AUTOMATICOS + ((CONTROL_EXPOSICION,) if con_exposicion else ())
    return {k: catalogo[k] for k in ids if k in catalogo}


def normalizar_respuestas(respuestas: dict[str, str]) -> dict[str, Respuesta]:
    """Acepta sí/si/s/yes, no/n y no sé/nose/ns. Ignora vacías; rechaza preguntas o valores desconocidos."""
    salida: dict[str, Respuesta] = {}
    for clave, valor in respuestas.items():
        if clave not in _PREGUNTAS:
            raise ValueError(f"Pregunta desconocida: {clave!r}")
        v = (valor or "").strip().lower().replace("í", "i").replace("é", "e").replace(" ", "").replace("_", "")
        if not v:
            continue
        if v in ("si", "s", "yes", "y", "true", "1"):
            salida[clave] = "si"
        elif v in ("no", "n", "false", "0"):
            salida[clave] = "no"
        elif v in ("nose", "ns", "nolose", "?"):
            salida[clave] = "nose"
        else:
            raise ValueError(f"Respuesta no válida para {clave}: {valor!r} (sí, no o no sé)")
    faltan = [p.id for p in PREGUNTAS if p.tanda == 1 and p.id not in salida]
    if faltan:
        raise ValueError("Faltan respuestas obligatorias: " + ", ".join(faltan))
    return salida


def _de_escaneo(h: Hallazgo) -> HallazgoLite | None:
    if h.estado not in (Estado.NO_CUMPLE, Estado.PARCIAL) or h.control_id not in TEXTOS:
        return None
    t = TEXTOS[h.control_id]
    return HallazgoLite(titulo=t.titulo, riesgo=t.riesgo, arreglo=t.arreglo, severidad=h.severidad,
                        origen="comprobado", control_id=h.control_id, detalle=h.resumen,
                        tema=_TEMAS.get(h.control_id[:3], "la web"))


def _de_respuesta(p: PreguntaLite, r: Respuesta) -> HallazgoLite | None:
    if r == "si":
        return None
    riesgo = p.fallo.riesgo + ("" if r == "no" else " No saberlo ya es una señal de que nadie lo controla.")
    return HallazgoLite(titulo=p.fallo.titulo, riesgo=riesgo, arreglo=p.fallo.arreglo, severidad=p.severidad,
                        origen="segun_respuestas", control_id=p.control_id, detalle=f"Dato: {p.dato}.")


def _grave(f: HallazgoLite) -> bool:
    return f.severidad in (Severidad.CRITICA, Severidad.ALTA)


def _gancho(fallos: list[HallazgoLite]) -> tuple[list[HallazgoLite], list[BloqueadoLite]]:
    """Reparte los fallos (ya ordenados) entre lo que se enseña y lo que se bloquea.

    Se enseña todo lo que el cliente ha contestado (ya lo sabe) y los MUESTRAS fallos comprobados más graves,
    como prueba de que el análisis es real. Del resto de lo comprobado solo se dice el tema y la gravedad.
    """
    visibles: list[HallazgoLite] = []
    bloqueados: list[BloqueadoLite] = []
    for f in fallos:
        if f.origen == "segun_respuestas" or sum(1 for v in visibles if v.origen == "comprobado") < MUESTRAS:
            visibles.append(f)
        else:
            bloqueados.append(BloqueadoLite(tema=f.tema, severidad=f.severidad))
    return visibles, bloqueados


def evaluar(dominio: str, escaneo: list[Hallazgo], respuestas: dict[str, Respuesta],
            catalogo: dict[str, Control], modo: Modo = "gancho") -> ResultadoLite:
    """Junta el escaneo y las respuestas en el resultado del lite. No llama a la red."""
    if modo not in MODOS:
        raise ValueError(f"Modo desconocido: {modo!r}")
    fallos = [x for x in (_de_escaneo(h) for h in escaneo) if x]
    fallos += [x for x in (_de_respuesta(_PREGUNTAS[k], r) for k, r in respuestas.items()) if x]
    # Lo más grave primero; a igual gravedad, lo comprobado antes que lo declarado.
    fallos.sort(key=lambda f: (_ORDEN[f.severidad], f.origen != "comprobado"))
    evaluados = [h for h in escaneo if h.estado not in (Estado.NO_EVALUADO, Estado.NO_APLICA)]
    bien = [catalogo[h.control_id].titulo for h in evaluados if h.estado == Estado.CUMPLE and h.control_id in catalogo]
    graves = sum(1 for f in fallos if _grave(f))
    recuento = {s.value: sum(1 for f in fallos if f.severidad == s) for s in _ORDEN}
    if graves:
        semaforo = "rojo"
        titular = (f"Hemos encontrado {graves} {'punto grave' if graves == 1 else 'puntos graves'} que conviene "
                   "resolver cuanto antes.")
    elif fallos:
        semaforo = "ambar"
        titular = "No hay nada grave a la vista, pero sí cosas que mejorar."
    else:
        semaforo = "verde"
        titular = "Lo que hemos podido ver desde fuera y tus respuestas están bien."
    if modo == "gancho":
        visibles, bloqueados = _gancho(fallos)
    else:
        visibles, bloqueados = fallos[:MAXIMO_HALLAZGOS], []
    return ResultadoLite(
        dominio=dominio, semaforo=semaforo, titular=titular, comprobaciones=len(evaluados),
        preguntas_respondidas=len(respuestas), fallos=len(fallos), hallazgos=visibles, bien=bien,
        modo=modo, recuento=recuento, bloqueados=bloqueados,
    )


def diagnosticar(dominio: str, respuestas: dict[str, str], ctx: Contexto, catalogo: dict[str, Control],
                 con_exposicion: bool = False, modo: Modo = "gancho") -> ResultadoLite:
    dominio = normalizar_dominio(dominio)
    normalizadas = normalizar_respuestas(respuestas)
    escaneo = escanear_dominio(dominio, ctx, controles_lite(catalogo, con_exposicion))
    return evaluar(dominio, escaneo, normalizadas, catalogo, modo)


_ICONO = {"rojo": "🔴", "ambar": "🟠", "verde": "🟢"}
_GRAVEDAD = {Severidad.CRITICA: "crítico", Severidad.ALTA: "grave", Severidad.MEDIA: "a mejorar",
             Severidad.BAJA: "menor"}


def texto(res: ResultadoLite) -> str:
    """Texto en Markdown listo para el chatbot o el correo."""
    lineas = [f"{_ICONO[res.semaforo]} **{res.dominio}: {res.titular}**", "",
              f"Hemos hecho {res.comprobaciones} comprobaciones automáticas con información pública y hemos "
              f"tenido en cuenta {res.preguntas_respondidas} respuestas.", ""]
    if res.modo == "gancho" and res.fallos:
        lineas += ["**En total:** " + _recuento(res.recuento) + ".", ""]
    if res.hallazgos:
        titulo = "Lo más importante" if res.fallos <= len(res.hallazgos) else (
            f"Lo más importante ({len(res.hallazgos)} de {res.fallos} puntos a mejorar)")
        if res.modo == "gancho" and res.fallos > len(res.hallazgos):
            titulo = f"Te enseñamos {len(res.hallazgos)} de {res.fallos}"
        lineas += [f"**{titulo}:**", ""]
        for i, h in enumerate(res.hallazgos, 1):
            origen = "comprobado" if h.origen == "comprobado" else "según tus respuestas"
            lineas += [f"{i}. **{h.titulo}** ({_GRAVEDAD[h.severidad]}, {origen}). {h.riesgo}",
                       f"   Cómo se arregla: {h.arreglo}"]
        lineas.append("")
    if res.bloqueados:
        n = len(res.bloqueados)
        temas = _enumerar(list(dict.fromkeys(b.tema for b in res.bloqueados)))
        por_gravedad = {k: sum(1 for b in res.bloqueados if b.severidad.value == k) for k in res.recuento}
        lineas += [f"🔒 **Y {n} {'punto más' if n == 1 else 'puntos más'} que hemos comprobado en {temas}** "
                   f"({_recuento(por_gravedad, total=False)}). Qué {'es' if n == 1 else 'son'} exactamente y cómo "
                   f"se arregla{'' if n == 1 else 'n'} paso a paso va en el diagnóstico completo.", ""]
        grupos: dict[tuple[str, Severidad], int] = {}
        for b in res.bloqueados:
            grupos[(b.tema, b.severidad)] = grupos.get((b.tema, b.severidad), 0) + 1
        for (tema, sev), cuantos in grupos.items():
            lineas.append(f"- 🔒 {_puntos(cuantos, sev)} en {tema}")
        lineas.append("")
    if res.bien:
        lineas += ["**Lo que está bien:** " + "; ".join(res.bien[:6]) + ".", ""]
    lineas += [res.cierre, "", f"_{res.aviso}_"]
    return "\n".join(lineas)


def _enumerar(cosas: list[str]) -> str:
    return cosas[0] if len(cosas) == 1 else ", ".join(cosas[:-1]) + " y " + cosas[-1]


def _puntos(n: int, sev: Severidad) -> str:
    """«1 punto grave», «3 puntos a mejorar»."""
    return f"{n} {'punto' if n == 1 else 'puntos'} " + _recuento({sev.value: n}, total=False).split(" ", 1)[1]


def _recuento(recuento: dict[str, int], total: bool = True) -> str:
    nombres = {"critica": ("crítico", "críticos"), "alta": ("grave", "graves"),
               "media": ("a mejorar", "a mejorar"), "baja": ("menor", "menores")}
    partes = [f"{n} {nombres[k][0] if n == 1 else nombres[k][1]}" for k, n in recuento.items() if n]
    suma = sum(recuento.values())
    if not total:
        return _enumerar(partes)
    return f"{suma} {'punto' if suma == 1 else 'puntos'} a revisar: " + _enumerar(partes)
