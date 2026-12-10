"""Entrevista sin IA: una sola pregunta por control, eligiendo el criterio escrito del catálogo.

Sirve para probar el flujo completo sin créditos de API, y como alternativa si la API no está disponible.
Cumple la misma interfaz que ModeloClaude, así que el Entrevistador aplica las mismas reglas (por ejemplo,
un control crítico solo declarado nunca pasa de «parcial»).

Para que sea corta sin perder nada: las preguntas de referencia se enseñan como guía en el mismo mensaje
que las opciones (son las que separan un criterio de otro), y el detalle se pide después, opcional.
"""

from __future__ import annotations

import json
import re

from auditoria.entrevista.modelo import Turno

AVISO_SIN_IA = (
    "Hola. Esta es la entrevista de AuditorIA, en modo sin IA. Solo se pregunta lo que la herramienta no ha "
    "podido comprobar por sí misma.\n"
    "En cada tema verás unas preguntas guía y eliges con un número la opción que mejor os describe.\n"
    "Tus respuestas las revisará un consultor humano antes de emitir el informe.\n"
    "No escribas contraseñas ni datos personales de nadie. Si no sabes algo, elige 0: también es útil.\n"
    "Puedes escribir \"saltar\" para pasar al siguiente tema o \"salir\" para guardar y terminar más tarde."
)

OPCIONES = {"1": "cumple", "2": "parcial", "3": "no_cumple", "4": "no_aplica", "0": "no_evaluado"}
ELEGIR = "¿Qué describe mejor vuestra situación?"
DETALLE = "Si quieres, añade un detalle en una línea (qué usáis, desde cuándo...). Pulsa Intro para seguir."


def _ficha(mensajes: list[dict]) -> dict:
    texto = mensajes[0]["content"]
    return json.loads(texto.split("Ficha del control:\n", 1)[1].rsplit("\n\nEmpieza.", 1)[0])


def _respuestas(mensajes: list[dict]) -> list[str]:
    salida = []
    for m in mensajes:
        if m["role"] == "user":
            encontrada = re.search(r"<respuesta_cliente>(.*)</respuesta_cliente>", m["content"], re.S)
            if encontrada:
                salida.append(encontrada.group(1).strip())
    return salida


def pregunta_unica(ficha: dict) -> str:
    """Un solo mensaje: las preguntas guía (para pensar la respuesta) y las opciones a elegir."""
    c = ficha["criterios"]
    guia = "\n".join(f"  · {p}" for p in ficha["preguntas_de_referencia"])
    return (f"Para responder, piensa en:\n{guia}\n\n"
            f"{ELEGIR} Escribe el número:\n"
            f"  1) {c['cumple']}\n  2) {c['parcial']}\n  3) {c['no_cumple']}\n"
            "  4) No aplica en nuestra empresa\n  0) No lo sé")


class ModeloSinIA:
    """Pregunta una vez por control (guía + opciones) y, si hay algo que contar, pide un detalle opcional."""

    @staticmethod
    def respuesta_valida(mensaje: str, respuesta: str) -> bool:
        """En la elección solo vale un número de la lista (el entrevistador vuelve a preguntar si no)."""
        if ELEGIR not in mensaje:
            return True
        return respuesta.strip(" .)") in OPCIONES

    def siguiente(self, sistema: str, mensajes: list[dict]) -> Turno:
        ficha = _ficha(mensajes)
        respuestas = _respuestas(mensajes)
        if not respuestas:
            return Turno(accion="preguntar", mensaje=pregunta_unica(ficha), estado="pendiente", resumen="",
                         pruebas_solicitadas=[])
        opcion = respuestas[0].strip(" .)")
        estado = OPCIONES.get(opcion)
        if estado is None:
            return Turno(accion="cerrar", mensaje="No he entendido la opción; lo dejo sin evaluar.",
                         estado="no_evaluado", resumen=f"Opción no válida ({opcion!r}).", pruebas_solicitadas=[])
        # El detalle solo se pide cuando aporta algo al consultor (no en «no aplica» ni en «no lo sé»).
        if estado in ("cumple", "parcial", "no_cumple") and len(respuestas) == 1:
            return Turno(accion="preguntar", mensaje=DETALLE, estado="pendiente", resumen="", pruebas_solicitadas=[])
        dicho = respuestas[1] if len(respuestas) > 1 and respuestas[1] else "sin detalles"
        pruebas = ficha["pruebas_aceptadas"] if estado in ("cumple", "parcial") else []
        return Turno(accion="cerrar", mensaje="Gracias.", estado=estado,
                     resumen=f"Elegido por el cliente: {estado}. Dijo: {dicho}", pruebas_solicitadas=pruebas)
