"""Acceso al modelo de lenguaje detrás de una interfaz pequeña, para poder simularlo en pruebas."""

from __future__ import annotations

import json
from typing import Literal, Protocol

from pydantic import BaseModel, Field, ValidationError

MODELO_POR_DEFECTO = "claude-opus-5-5"


class Turno(BaseModel):
    """Lo que devuelve el modelo en cada paso de la entrevista de un control."""

    accion: Literal["preguntar", "cerrar"]
    mensaje: str = Field(description="Texto para la persona entrevistada: una pregunta, o un cierre breve.")
    estado: Literal["pendiente", "cumple", "parcial", "no_cumple", "no_aplica", "no_evaluado"]
    resumen: str = Field(description="Al cerrar: conclusión en una frase, citando lo que dijo el cliente. Si no, vacío.")
    pruebas_solicitadas: list[str] = Field(description="Pruebas que el consultor debería pedir para verificar.")


ESQUEMA_TURNO = {
    "type": "object",
    "properties": {
        "accion": {"type": "string", "enum": ["preguntar", "cerrar"]},
        "mensaje": {"type": "string"},
        "estado": {"type": "string", "enum": ["pendiente", "cumple", "parcial", "no_cumple", "no_aplica", "no_evaluado"]},
        "resumen": {"type": "string"},
        "pruebas_solicitadas": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["accion", "mensaje", "estado", "resumen", "pruebas_solicitadas"],
    "additionalProperties": False,
}


class ErrorModelo(RuntimeError):
    """Fallo en un paso concreto: el control queda sin evaluar y la entrevista sigue."""


class ErrorModeloFatal(RuntimeError):
    """Fallo que impide seguir (credenciales, red): la entrevista se guarda y se detiene."""


class ModeloConversacion(Protocol):
    def siguiente(self, sistema: str, mensajes: list[dict]) -> Turno:
        """Devuelve el siguiente turno dada la conversación del control en curso."""


class ModeloClaude:
    """Claude vía la API de Anthropic, con salida JSON validada contra ESQUEMA_TURNO."""

    def __init__(self, modelo: str = MODELO_POR_DEFECTO, cliente=None, respaldo_ante_rechazo: bool = True):
        import anthropic  # importación diferida: las pruebas no necesitan el SDK

        self.cliente = cliente or anthropic.Anthropic()
        self.modelo = modelo
        self.respaldo_ante_rechazo = respaldo_ante_rechazo
        self.ultimo_uso = None  # uso de tokens de la última llamada, para calcular el gasto

    def _crear(self, sistema: str, mensajes: list[dict], esquema: dict | None = None, esfuerzo: str = "low"):
        extra = {}
        if self.respaldo_ante_rechazo:
            # Si el modelo declina por un falso positivo de sus filtros, la API reintenta con otro modelo.
            extra = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        return self.cliente.beta.messages.create(
            model=self.modelo,
            max_tokens=4000,
            system=[{"type": "text", "text": sistema, "cache_control": {"type": "ephemeral"}}],
            messages=mensajes,
            output_config={"effort": esfuerzo, "format": {"type": "json_schema", "schema": esquema or ESQUEMA_TURNO}},
            **extra,
        )

    def siguiente(self, sistema: str, mensajes: list[dict]) -> Turno:
        datos = self.json(sistema, mensajes, ESQUEMA_TURNO)
        try:
            return Turno.model_validate(datos)
        except ValidationError as exc:
            raise ErrorModelo(f"Respuesta del modelo con formato inesperado: {exc}") from exc

    def json(self, sistema: str, mensajes: list[dict], esquema: dict, esfuerzo: str = "low") -> dict:
        """Una llamada con salida JSON según el esquema. Traduce los errores de la API a ErrorModelo/ErrorModeloFatal."""
        import anthropic

        try:
            try:
                respuesta = self._crear(sistema, mensajes, esquema, esfuerzo)
            except anthropic.BadRequestError as exc:
                # Algunas cuentas no tienen acceso al respaldo ante rechazos: se desactiva y se reintenta.
                if self.respaldo_ante_rechazo and "fallback" in str(exc.message).lower():
                    self.respaldo_ante_rechazo = False
                    respuesta = self._crear(sistema, mensajes, esquema, esfuerzo)
                else:
                    raise
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            raise ErrorModeloFatal(f"La clave de la API no es válida o no tiene permisos: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise ErrorModeloFatal("No hay conexión con la API de Anthropic.") from exc
        except anthropic.RateLimitError as exc:
            raise ErrorModeloFatal(f"Límite de uso de la API alcanzado: {exc.message}") from exc
        except TypeError as exc:  # el SDK no encuentra credenciales
            raise ErrorModeloFatal("Falta la clave de la API de Anthropic (variable ANTHROPIC_API_KEY).") from exc
        except anthropic.APIStatusError as exc:
            if exc.status_code < 500:
                # Un error 4xx se repetiría en todos los temas: mejor parar y enseñarlo.
                raise ErrorModeloFatal(f"La API rechazó la petición ({exc.status_code}): {exc.message}") from exc
            raise ErrorModelo(f"Error temporal de la API ({exc.status_code}): {exc.message}") from exc
        self.ultimo_uso = getattr(respuesta, "usage", None)
        if respuesta.stop_reason == "refusal":
            raise ErrorModelo("El modelo ha declinado responder a este paso.")
        if respuesta.stop_reason == "max_tokens":
            raise ErrorModelo("La respuesta del modelo se ha cortado.")
        texto = next((b.text for b in respuesta.content if b.type == "text"), None)
        if texto is None:
            raise ErrorModelo("El modelo no ha devuelto texto.")
        try:
            return json.loads(texto)
        except json.JSONDecodeError as exc:
            raise ErrorModelo(f"Respuesta del modelo con formato inesperado: {exc}") from exc
