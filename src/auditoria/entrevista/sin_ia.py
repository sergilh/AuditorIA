"""Entrevista sin IA: pregunta el catálogo tal cual y deja elegir el criterio.

Sirve para probar el flujo completo sin créditos de API, y como alternativa si la API no está disponible.
Cumple la misma interfaz que ModeloClaude, así que el Entrevistador aplica las mismas reglas.
"""

from __future__ import annotations

import json
import re

from auditoria.entrevista.modelo import Turno

AVISO_SIN_IA = (
    "Hola. Esta es la entrevista guiada de AuditorIA, en modo sin IA: verás las preguntas del catálogo "
    "y al final de cada tema elegirás la opción que mejor describe vuestra situación.\n"
    "Tus respuestas las revisará un consultor humano antes de emitir el informe.\n"
    "No escribas contraseñas ni datos personales de nadie. Si no sabes algo, di \"no sé\": también es útil.\n"
    "Puedes escribir \"saltar\" para pasar a la siguiente pregunta o \"salir\" para guardar y terminar más tarde."
)

OPCIONES = {"1": "cumple", "2": "parcial", "3": "no_cumple", "4": "no_aplica", "0": "no_evaluado"}
MAX_PREGUNTAS = 3  # el Entrevistador admite 4 mensajes por tema; el último es la elección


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


def _preguntas(ficha: dict) -> list[str]:
    preguntas = list(ficha["preguntas_de_referencia"])
    if len(preguntas) > MAX_PREGUNTAS:
        preguntas = preguntas[:MAX_PREGUNTAS - 1] + [" ".join(preguntas[MAX_PREGUNTAS - 1:])]
    return preguntas


class ModeloSinIA:
    """Hace las preguntas de referencia y luego pide elegir entre los criterios escritos."""

    @staticmethod
    def respuesta_valida(mensaje: str, respuesta: str) -> bool:
        """En la elección final solo vale un número de la lista (el entrevistador vuelve a preguntar si no)."""
        if not mensaje.startswith("¿Qué describe mejor"):
            return True
        return respuesta.strip(" .)") in OPCIONES

    def siguiente(self, sistema: str, mensajes: list[dict]) -> Turno:
        ficha = _ficha(mensajes)
        preguntas = _preguntas(ficha)
        respuestas = _respuestas(mensajes)
        if len(respuestas) < len(preguntas):
            return Turno(accion="preguntar", mensaje=preguntas[len(respuestas)], estado="pendiente",
                         resumen="", pruebas_solicitadas=[])
        if len(respuestas) == len(preguntas):
            c = ficha["criterios"]
            eleccion = (
                "¿Qué describe mejor vuestra situación? Escribe el número:\n"
                f"  1) {c['cumple']}\n  2) {c['parcial']}\n  3) {c['no_cumple']}\n"
                "  4) No aplica en nuestra empresa\n  0) No lo sé"
            )
            return Turno(accion="preguntar", mensaje=eleccion, estado="pendiente", resumen="", pruebas_solicitadas=[])
        opcion = respuestas[len(preguntas)].strip(" .)")
        estado = OPCIONES.get(opcion)
        dicho = " | ".join(r for r in respuestas[:len(preguntas)] if r) or "sin detalles"
        if estado is None:
            return Turno(accion="cerrar", mensaje="No he entendido la opción; lo dejo sin evaluar.",
                         estado="no_evaluado", resumen=f"Opción no válida ({opcion!r}). Dijo: {dicho}",
                         pruebas_solicitadas=[])
        pruebas = ficha["pruebas_aceptadas"] if estado in ("cumple", "parcial") else []
        return Turno(accion="cerrar", mensaje="Gracias.", estado=estado,
                     resumen=f"Elegido por el cliente: {estado}. Dijo: {dicho}", pruebas_solicitadas=pruebas)
