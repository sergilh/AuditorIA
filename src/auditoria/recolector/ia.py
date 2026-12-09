"""Herramientas de IA instaladas en los equipos (área 18, uso de IA).

Solo ve programas instalados: el uso desde el navegador (chatgpt.com, gemini.google.com...) y las extensiones
no aparecen, así que no encontrar nada no demuestra que no se use IA.
"""

from __future__ import annotations

import re

# nombre → (patrón sobre el nombre del programa, tipo)
#   nube: la IA corre en servidores del proveedor; con cuenta gratuita o personal puede guardar o aprender de
#         lo que se escribe (depende del plan, que desde el equipo no se ve).
#   local: el modelo corre en el propio equipo; los datos no salen.
#   sin_garantias: proveedor que trata los datos fuera de la UE sin garantías reconocidas por el RGPD.
HERRAMIENTAS = {
    "ChatGPT": (r"^ChatGPT\b", "nube"),
    "Claude": (r"^Claude(\.app)?$", "nube"),
    "Gemini": (r"^(Google )?Gemini\b", "nube"),
    "Perplexity": (r"Perplexity", "nube"),
    "Le Chat (Mistral)": (r"^Le Chat\b|Mistral", "nube"),
    "Poe": (r"^Poe\b", "nube"),
    "Cursor": (r"^Cursor\b", "nube"),
    "Windsurf": (r"^Windsurf\b", "nube"),
    "Grammarly": (r"Grammarly", "nube"),
    "DeepL": (r"^DeepL\b", "nube"),
    "Otter": (r"^Otter\b", "nube"),
    "Fireflies": (r"Fireflies", "nube"),
    "DeepSeek": (r"DeepSeek", "sin_garantias"),
    "Doubao": (r"Doubao", "sin_garantias"),
    "Kimi": (r"^Kimi\b", "sin_garantias"),
    "Qwen": (r"^Qwen\b|Tongyi", "sin_garantias"),
    "Ollama": (r"^Ollama\b", "local"),
    "LM Studio": (r"^LM Studio\b", "local"),
    "GPT4All": (r"GPT4All", "local"),
    "Jan": (r"^Jan(\.app)?$", "local"),
}

TEXTO_TIPO = {"nube": "en la nube", "local": "local, los datos no salen del equipo",
              "sin_garantias": "proveedor sin garantías de protección de datos en la UE"}


def detectar(software) -> list[dict]:
    """[{herramienta, tipo, programa, version}] de la lista de software de un equipo."""
    encontradas, vistas = [], set()
    for s in software if isinstance(software, list) else []:
        nombre = str((s or {}).get("nombre") or "") if isinstance(s, dict) else str(s)
        for herramienta, (patron, tipo) in HERRAMIENTAS.items():
            if herramienta not in vistas and re.search(patron, nombre.strip(), re.I):
                vistas.add(herramienta)
                encontradas.append({"herramienta": herramienta, "tipo": tipo, "programa": nombre,
                                    "version": s.get("version") if isinstance(s, dict) else None})
                break
    return encontradas
