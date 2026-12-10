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
    "Codex (OpenAI)": (r"^(OpenAI )?Codex\b", "nube"),  # agente de programación; en Windows crea cuentas CodexSandbox*
    "Windsurf": (r"^Windsurf\b", "nube"),
    "Grammarly": (r"Grammarly", "nube"),
    "DeepL": (r"^DeepL\b", "nube"),
    "Otter": (r"^Otter\b", "nube"),
    "Fireflies": (r"Fireflies", "nube"),
    "Microsoft Copilot": (r"^(Microsoft )?Copilot\b", "nube"),
    "Comet (Perplexity)": (r"^Comet(\.app)?$|Perplexity Comet", "nube"),  # navegadores con agente de IA: leen y actúan en las webs
    "Dia": (r"^Dia(\.app)?$", "nube"),
    "Granola": (r"^Granola\b", "nube"),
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
              "sin_garantias": "proveedor sin garantías de protección de datos en la UE",
              "extension": "extensión del navegador"}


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


def detectar_por_cuentas(cuentas) -> list[dict]:
    """Agentes de IA que se delatan por las cuentas locales que crean (Codex crea CodexSandboxOnline/Offline
    para su espacio aislado en Windows, aunque se instale con npm y no salga en «Agregar o quitar programas»)."""
    nombres = [str((c or {}).get("nombre") or "") for c in cuentas if isinstance(c, dict)] if isinstance(cuentas, list) else []
    if any(n.lower().startswith("codexsandbox") for n in nombres):
        return [{"herramienta": "Codex (OpenAI)", "tipo": "nube", "programa": "cuentas CodexSandbox del equipo",
                 "version": None}]
    return []


def detectar_extensiones(extensiones) -> list[dict]:
    """Extensiones de IA de Chrome, Edge o Brave: [{herramienta, tipo, navegador, todas_las_webs, perfiles}]."""
    from auditoria.conectores.apps_ia import PATRON_IA, SIN_GARANTIAS

    encontradas = []
    for e in extensiones if isinstance(extensiones, list) else [extensiones] if isinstance(extensiones, dict) else []:
        if not isinstance(e, dict):
            continue
        nombre = str(e.get("nombre") or "").strip()
        if not nombre or not PATRON_IA.search(nombre):
            continue
        encontradas.append({"herramienta": nombre[:80], "tipo": "sin_garantias" if SIN_GARANTIAS.search(nombre)
                            else "extension", "navegador": e.get("navegador"), "version": e.get("version"),
                            "todas_las_webs": bool(e.get("todas_las_webs")), "perfiles": e.get("perfiles") or 1})
    return encontradas
