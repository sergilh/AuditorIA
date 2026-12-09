"""Aplicaciones de IA conectadas a Microsoft 365 o Google Workspace (IA-07).

Muchos empleados conectan con un clic asistentes de reuniones, de correo o de escritura a su cuenta de trabajo.
Con ese permiso la aplicación puede leer el correo, el calendario o los archivos de esa persona (o de todos, si
lo autorizó un administrador). Aquí se reconocen las de IA y se traducen sus permisos a algo legible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from auditoria.escaneo.correo_dns import Resultado
from auditoria.modelos import Estado

# Nombres o editores de aplicaciones de IA habituales (asistentes de reuniones, correo, escritura, chat).
PATRON_IA = re.compile(
    r"\b(AI|A\.I\.|GPT|LLM)\b|ChatGPT|OpenAI|Claude|Anthropic|Perplexity|Gemini|Copilot|Otter|Fireflies|Read\s?AI|"
    r"tl;?dv|Fathom|Avoma|Gong|Fellow|MeetGeek|Sembly|Tactiq|Granola|Jamie|Supernormal|Krisp|Notta|Bardeen|Lindy|"
    r"Relevance|Grammarly|Copy\.ai|Jasper|Motion|Reclaim|Superhuman|Shortwave|Notion|Mistral|Poe\b|DeepSeek|"
    r"Doubao|Kimi|Qwen|Gamma|Tome|Glean|Writer\b|Rewind|Limitless|Plaud|Zoom\s?AI", re.I)
SIN_GARANTIAS = re.compile(r"DeepSeek|Doubao|Kimi|Qwen", re.I)
# Primera parte (Microsoft y Google): no son terceros.
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

# Permiso → qué puede leer o hacer (Microsoft Graph y Google).
PERMISOS = [
    (re.compile(r"^Mail\.Send", re.I), "enviar correo"),
    (re.compile(r"^Mail\.|^IMAP\.|^POP\.|gmail|mail\.google\.com", re.I), "correo"),
    (re.compile(r"^(Files|Sites)\.|drive|docs|sheets|slides", re.I), "archivos"),
    (re.compile(r"^Calendars?\.|calendar", re.I), "calendario"),
    (re.compile(r"^(Chat|ChannelMessage|Team)\.", re.I), "chats de Teams"),
    (re.compile(r"^OnlineMeeting|transcript|meetings|^CallRecords", re.I), "reuniones y transcripciones"),
    (re.compile(r"^Notes\.", re.I), "notas de OneNote"),
    (re.compile(r"^Contacts\.|^People\.|contacts", re.I), "contactos"),
    (re.compile(r"^(Directory|User\.Read\.All|Group)|admin\.directory", re.I), "directorio de la empresa"),
]


def es_ia(nombre: str, editor: str = "") -> bool:
    return bool(PATRON_IA.search(nombre or "") or PATRON_IA.search(editor or ""))


def accesos(permisos: list[str]) -> list[str]:
    """Permisos traducidos, sin repetir y en orden de gravedad."""
    salida = []
    for p in permisos:
        for patron, texto in PERMISOS:
            if patron.search(p.strip()) and texto not in salida:
                salida.append(texto)
                break
    return [t for _, t in PERMISOS if t in salida]


@dataclass
class AppIA:
    nombre: str
    editor: str = ""
    verificado: bool | None = None
    usuarios: int = 0  # cuántas personas la autorizaron para sí mismas
    toda_la_empresa: bool = False  # autorizada por un administrador para todos
    permisos: list[str] = field(default_factory=list)

    @property
    def accesos(self) -> list[str]:
        return accesos(self.permisos)

    def linea(self) -> str:
        quien = ("autorizada por un administrador para toda la empresa" if self.toda_la_empresa else
                 f"autorizada por {self.usuarios} {'persona' if self.usuarios == 1 else 'personas'} para su cuenta")
        editor = ""
        if self.verificado is False:
            editor = ", editor sin verificar"
        elif self.verificado:
            editor = ", editor verificado"
        puede = ", ".join(self.accesos) or "datos básicos del perfil"
        return f"{self.nombre} ({quien}{editor}): puede acceder a {puede}"


TEXTO_CONSENTIMIENTO = {
    "todos": "cualquier empleado puede autorizar por su cuenta cualquier aplicación",
    "verificados": "los empleados solo pueden autorizar apps de editores verificados con permisos de bajo riesgo",
    "ninguno": "solo un administrador puede autorizar aplicaciones",
}


def evaluar(apps: list[AppIA], consentimiento: str | None, plataforma: str) -> Resultado:
    """IA-07 a partir de las apps de IA encontradas y de quién puede autorizarlas."""
    con_datos = [a for a in apps if a.accesos]
    detalles = [a.linea() for a in sorted(con_datos, key=lambda a: (-a.usuarios, a.nombre))][:20]
    if consentimiento:
        detalles.append(f"En {plataforma}, {TEXTO_CONSENTIMIENTO[consentimiento]}.")
    evidencia = {"apps_ia": [{"nombre": a.nombre, "usuarios": a.usuarios, "toda_la_empresa": a.toda_la_empresa,
                              "accesos": a.accesos, "verificado": a.verificado} for a in con_datos],
                 "consentimiento_usuarios": consentimiento}
    sin_garantias = [a.nombre for a in con_datos if SIN_GARANTIAS.search(a.nombre)]
    por_usuarios = [a for a in con_datos if a.usuarios and not a.toda_la_empresa]
    if sin_garantias:
        return Resultado(Estado.NO_CUMPLE, f"Hay IA de proveedores sin garantías de protección de datos conectada a "
                         f"{plataforma}: {', '.join(sin_garantias)}.", detalles, evidencia)
    if por_usuarios:
        n = len(por_usuarios)
        resumen = (f"{'Hay 1 aplicación de IA conectada' if n == 1 else f'Hay {n} aplicaciones de IA conectadas'} "
                   f"a {plataforma} por los propios empleados, con acceso a sus datos")
        estado = Estado.NO_CUMPLE if consentimiento == "todos" else Estado.PARCIAL
        return Resultado(estado, resumen + ".", detalles, evidencia)
    if con_datos:
        return Resultado(Estado.PARCIAL, f"Hay aplicaciones de IA autorizadas para toda la empresa en {plataforma}: "
                         "confirmar que están aprobadas y con contrato de encargado del tratamiento.",
                         detalles, evidencia)
    if consentimiento == "todos":
        return Resultado(Estado.PARCIAL, f"No hay apps de IA conectadas a {plataforma}, pero cualquier empleado puede "
                         "conectar una por su cuenta.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"No hay aplicaciones de IA con acceso a los datos de {plataforma}.",
                     detalles, evidencia)
