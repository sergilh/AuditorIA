"""Convierte el Markdown del informe (un subconjunto conocido) en una página HTML autónoma e imprimible.

Todo el texto se escapa: los resúmenes y detalles pueden venir de webs y respuestas del cliente.
"""

from __future__ import annotations

import html
import re

CSS = """
:root { --tinta:#1d2430; --suave:#5b6576; --linea:#d9dee7; --fondo:#f5f7fa; --acento:#1f5fae; }
* { box-sizing: border-box; }
body { font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: var(--tinta);
       max-width: 980px; margin: 0 auto; padding: 40px 28px 80px; }
h1 { font-size: 28px; margin: 0 0 12px; color: var(--acento); }
h2 { font-size: 21px; margin: 40px 0 12px; padding-bottom: 6px; border-bottom: 2px solid var(--acento); }
h3 { font-size: 16px; margin: 26px 0 8px; }
p { margin: 8px 0; }
ul { margin: 6px 0 10px; padding-left: 22px; }
li { margin: 3px 0; }
blockquote { margin: 12px 0; padding: 10px 14px; background: #fff7e0; border-left: 4px solid #e0a800; }
table { width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 13.5px; }
th, td { border: 1px solid var(--linea); padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: var(--fondo); font-weight: 600; }
tr:nth-child(even) td { background: #fbfcfd; }
em { color: var(--suave); }
.portada { background: var(--fondo); border-radius: 8px; padding: 18px 22px; margin-bottom: 8px; }
@media print {
  body { padding: 0; max-width: none; font-size: 12px; }
  h2 { break-before: page; } h2:first-of-type { break-before: auto; }
  table, h3 { break-inside: avoid; }
}
"""


def _en_linea(texto: str) -> str:
    t = html.escape(texto, quote=False)
    t = t.replace("&lt;br&gt;", "<br>")
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*(?=\S)(.+?)(?<=\S)\*(?![\w*])", r"<em>\1</em>", t)
    t = re.sub(r"\b([A-Z]{2,4})-(\d{2})\b", "\\1&#8209;\\2", t)  # que COP-01 no se parta en dos líneas
    return t.replace("\\|", "|")


def _celdas(linea: str) -> list[str]:
    s = linea.strip()[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [p.strip() for p in re.split(r"(?<!\\)\|", s)]


def markdown_a_html(md: str, titulo: str) -> str:
    salida: list[str] = []
    lineas = md.splitlines()
    i = 0
    en_portada = False
    while i < len(lineas):
        linea = lineas[i]
        if linea.startswith("# "):
            salida.append(f'<div class="portada"><h1>{_en_linea(linea[2:])}</h1>')
            en_portada = True
        elif linea.startswith("## "):
            if en_portada:
                salida.append("</div>")
                en_portada = False
            salida.append(f"<h2>{_en_linea(linea[3:])}</h2>")
        elif linea.startswith("### "):
            salida.append(f"<h3>{_en_linea(linea[4:])}</h3>")
        elif linea.startswith("|"):
            filas = []
            while i < len(lineas) and lineas[i].startswith("|"):
                filas.append(lineas[i])
                i += 1
            cab = _celdas(filas[0])
            cuerpo = [_celdas(f) for f in filas[2:]]
            salida.append("<table><thead><tr>" + "".join(f"<th>{_en_linea(c)}</th>" for c in cab) + "</tr></thead><tbody>")
            for f in cuerpo:
                salida.append("<tr>" + "".join(f"<td>{_en_linea(c)}</td>" for c in f) + "</tr>")
            salida.append("</tbody></table>")
            continue
        elif linea.startswith("- "):
            salida.append("<ul>")
            while i < len(lineas) and lineas[i].startswith("- "):
                salida.append(f"<li>{_en_linea(lineas[i][2:])}</li>")
                i += 1
            salida.append("</ul>")
            continue
        elif linea.startswith("> "):
            salida.append(f"<blockquote>{_en_linea(linea[2:])}</blockquote>")
        elif linea.strip():
            parrafo = [linea]
            while i + 1 < len(lineas) and lineas[i + 1].strip() and not re.match(r"^(#|\||- |> )", lineas[i + 1]):
                i += 1
                parrafo.append(lineas[i])
            salida.append("<p>" + "<br>".join(_en_linea(p.rstrip()) for p in parrafo) + "</p>")
        i += 1
    if en_portada:
        salida.append("</div>")
    cuerpo = "\n".join(salida)
    return (f'<!DOCTYPE html>\n<html lang="es">\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"<title>{html.escape(titulo)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n{cuerpo}\n</body>\n</html>\n")
