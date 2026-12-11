"""Convierte el Markdown del informe (un subconjunto conocido) en una página HTML autónoma e imprimible,
con la imagen de la marca (marca.py): portada, secciones numeradas, cifras clave y fichas de cada control.

Todo el texto se escapa: los resúmenes y detalles pueden venir de webs y respuestas del cliente. La página no
carga nada de fuera (ni fuentes ni imágenes): se abre igual sin internet y no avisa a terceros de que se lee.
"""

from __future__ import annotations

import html
import re

from auditoria.marca import MARCA

CSS = """
:root { --tinta:#17151f; --suave:#5d5a6b; --linea:#e7e3f0; --fondo:#faf9fd; --lila:#f3eefc;
        --morado:#7b3fe4; --morado-oscuro:#3b1a78; --rosa:#d16ad6; --ok:#1f9d6b; --medio:#e0a106;
        --alto:#e8742c; --mal:#d64545; --gris:#a7a3b3; }
* { box-sizing: border-box; }
html { background: #fff; }
body { font: 15px/1.6 "Inter", "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; color: var(--tinta);
       max-width: 1000px; margin: 0 auto; padding: 0 36px 80px; }
h1, h2, h3, .cifra b, .marca-texto { font-family: "Space Grotesk", "Sora", "Segoe UI", system-ui, sans-serif; }
h1 { font-size: 30px; margin: 0 0 12px; }
h2 { font-size: 27px; font-weight: 600; letter-spacing: -0.01em; margin: 6px 0 18px; }
h3 { font-size: 17px; font-weight: 600; margin: 26px 0 8px; }
p { margin: 8px 0; }
ul { margin: 6px 0 12px; padding-left: 20px; }
li { margin: 4px 0; }
li::marker { color: var(--morado); }
strong { font-weight: 600; }
em { color: var(--suave); }
pre.copiar { margin: 6px 0 12px; padding: 10px 14px; background: #1d1a29; color: #f3eefc; border-radius: 10px;
             font: 12.5px/1.5 ui-monospace, "Cascadia Mono", Consolas, monospace; white-space: pre-wrap;
             word-break: break-all; break-inside: avoid; }
blockquote { margin: 14px 0; padding: 12px 16px; background: var(--lila); border-left: 3px solid var(--morado);
             border-radius: 0 10px 10px 0; color: var(--morado-oscuro); }
table { width: 100%; border-collapse: separate; border-spacing: 0; margin: 12px 0 22px; font-size: 13.5px;
        border: 1px solid var(--linea); border-radius: 12px; overflow: hidden; }
th { background: var(--lila); color: var(--morado-oscuro); font-weight: 600; font-size: 11.5px;
     letter-spacing: .06em; text-transform: uppercase; }
th, td { padding: 9px 12px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--linea); }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:nth-child(even) td { background: #fcfbfe; }
.punto { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 6px; vertical-align: 1px; }
.p-ok { background: var(--ok); } .p-medio { background: var(--medio); } .p-alto { background: var(--alto); }
.p-mal { background: var(--mal); } .p-na { background: var(--gris); }
.p-sin { background: #fff; border: 1.5px dashed var(--gris); }

/* Portada */
.portada { min-height: 96vh; display: flex; flex-direction: column; padding: 48px 0 32px; position: relative; }
.portada::before { content: ""; position: absolute; inset: -40px -36px auto auto; width: 520px; height: 520px;
                   background: radial-gradient(circle at 60% 40%, #e9dcfb 0%, #f6effd 45%, transparent 70%);
                   z-index: -1; }
.marca { display: flex; align-items: flex-end; gap: 8px; }
.marca-texto { font-size: 40px; font-weight: 700; letter-spacing: -0.02em; line-height: 1;
               background: linear-gradient(90deg, var(--rosa), var(--morado) 55%, var(--morado-oscuro));
               -webkit-background-clip: text; background-clip: text; color: transparent; }
.marca small { color: var(--rosa); font-size: 12px; letter-spacing: .18em; margin-bottom: 4px; }
.eyebrow { color: var(--morado); font-size: 12px; font-weight: 600; letter-spacing: .22em; text-transform: uppercase; }
.portada .eyebrow { margin-top: 18vh; }
.portada h1 { font-size: 64px; line-height: 1.02; letter-spacing: -0.03em; font-weight: 600; margin: 14px 0 6px; }
.portada h1 span { display: block; color: var(--morado); }
.portada .lema { font-size: 18px; color: var(--suave); margin: 10px 0 40px; max-width: 620px; }
.ficha-portada { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px 40px; margin-top: auto;
                 padding-top: 22px; border-top: 1px solid var(--linea); font-size: 13.5px; }
.ficha-portada div { display: flex; flex-direction: column; }
.ficha-portada b { font-size: 11px; letter-spacing: .14em; text-transform: uppercase; color: var(--morado);
                   font-weight: 600; }
.confidencial { margin-top: 18px; font-size: 12px; color: var(--suave); }

/* Secciones */
.seccion { margin-top: 56px; padding-top: 8px; }
.seccion > .eyebrow { display: block; margin-bottom: 4px; }
.cifras { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0 24px; }
.cifra { background: var(--fondo); border: 1px solid var(--linea); border-radius: 14px; padding: 14px 16px; }
.cifra b { display: block; font-size: 30px; line-height: 1.1; font-weight: 600; }
.cifra span { font-size: 12.5px; color: var(--suave); }
.cifra.ok b { color: var(--ok); } .cifra.medio b { color: var(--medio); } .cifra.mal b { color: var(--mal); }
.cifra.morado b { color: var(--morado); }
.grafico { margin: 10px 0 18px; }
.grafico svg { width: 100%; height: auto; display: block; }
.portada.compacta { min-height: 0; padding-bottom: 6px; border-bottom: 1px solid var(--linea); }
.portada.compacta .eyebrow { margin-top: 26px; }
.portada.compacta h1 { font-size: 36px; margin: 8px 0 4px; }
.portada.compacta h1 span { display: inline; margin-left: .25em; }
.portada.compacta .confidencial { display: none; }
.portada.compacta .lema { font-size: 15px; margin: 4px 0 14px; }
.portada.compacta .ficha-portada { grid-template-columns: repeat(4, 1fr); padding-top: 12px; }
.control { border: 1px solid var(--linea); border-radius: 14px; padding: 4px 20px 12px; margin: 14px 0;
           background: #fff; }
.control h3 { margin-top: 14px; }
.cierre { margin-top: 64px; padding: 28px 32px; border-radius: 18px; color: #fff;
          background: linear-gradient(120deg, var(--morado-oscuro), var(--morado) 60%, var(--rosa)); }
.cierre p { margin: 6px 0; } .cierre b { font-family: "Space Grotesk", "Segoe UI", sans-serif; font-size: 22px; }
.pie { margin-top: 20px; font-size: 12px; color: var(--suave); text-align: center; }

@page { size: A4; margin: 16mm 14mm 18mm; }
@page { @bottom-left { content: "__PIE__"; font-size: 9px; color: #8a8698; }
        @bottom-right { content: counter(page); font-size: 9px; color: #8a8698; } }
@media print {
  .marca-texto { background: none; color: var(--morado); -webkit-text-fill-color: var(--morado); }
  body { padding: 0; max-width: none; font-size: 11.5px; }
  .portada { min-height: 255mm; break-after: page; }
  .portada.compacta { min-height: 0; break-after: auto; }
  .portada.compacta .eyebrow { margin-top: 0; }
  .grafico { break-inside: avoid; }
  .portada .eyebrow { margin-top: 60mm; }
  .seccion { break-before: page; margin-top: 0; }
  .seccion:first-of-type { break-before: auto; }
  table, .control, .cifras, .cierre { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
* { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
"""

# Iconos del Markdown → puntos de color (el Markdown sigue legible por sí solo).
PUNTOS = {"🟢": "ok", "🟡": "medio", "🟠": "alto", "🔴": "mal", "⚪": "na", "❔": "sin"}
_CIFRAS = re.compile(r"^<!-- cifras (.*) -->$")
_GRAFICO = re.compile(r"^<!-- grafico (\{.*\}) -->$")
COLORES = {"ok": "#1f9d6b", "medio": "#e0a106", "alto": "#e8742c", "mal": "#d64545", "sin": "#a7a3b3",
           "morado": "#7b3fe4"}


def _en_linea(texto: str) -> str:
    t = html.escape(texto, quote=False)
    t = t.replace("&lt;br&gt;", "<br>")
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*(?=\S)(.+?)(?<=\S)\*(?![\w*])", r"<em>\1</em>", t)
    t = re.sub(r"\b([A-Z]{2,4})-(\d{2})\b", "\\1&#8209;\\2", t)  # que COP-01 no se parta en dos líneas
    for icono, clase in PUNTOS.items():
        t = t.replace(icono + " ", f'<span class="punto p-{clase}"></span>').replace(
            icono, f'<span class="punto p-{clase}"></span>')
    return t.replace("\\|", "|")


def _celdas(linea: str) -> list[str]:
    s = linea.strip()[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [p.strip() for p in re.split(r"(?<!\\)\|", s)]


def _marca() -> str:
    corazon = ('<svg width="22" height="20" viewBox="0 0 24 22" aria-hidden="true"><path d="M12 20s-8-5.2-8-11a4.5 '
               '4.5 0 0 1 8-2.8A4.5 4.5 0 0 1 20 9c0 5.8-8 11-8 11z" fill="none" stroke="#b061dc" stroke-width="2"/>'
               '</svg>')
    return (f'<div class="marca">{corazon}<span class="marca-texto">{html.escape(MARCA["nombre"].lower())}</span>'
            f'<small>{html.escape(MARCA["apellido"])}</small></div>')


def _portada(titulo: str, meta: list[str]) -> str:
    principal, _, empresa = titulo.partition(": ")
    datos = []
    for linea in meta:
        m = re.match(r"^\*\*(.+?):\*\*\s*(.*?)\s*$", linea.strip())
        if m:
            datos.append(f"<div><b>{_en_linea(m.group(1))}</b>{_en_linea(m.group(2))}</div>")
        elif linea.strip():
            datos.append(f"<div>{_en_linea(linea.strip())}</div>")
    return (f'<header class="portada">{_marca()}'
            f'<span class="eyebrow">{html.escape(MARCA["linea"])}</span>'
            f'<h1>{_en_linea(principal)}{f"<span>{_en_linea(empresa)}</span>" if empresa else ""}</h1>'
            f'<p class="lema">{html.escape(MARCA["lema_informe"])}</p>'
            f'<div class="ficha-portada">{"".join(datos)}</div>'
            f'<p class="confidencial">Documento confidencial, preparado para uso exclusivo del cliente.</p></header>')


def _cifras(texto: str) -> str:
    valores = dict(re.findall(r'(\w+)="([^"]*)"', texto))
    tarjetas = [("evaluados", "controles evaluados", "morado"), ("cumple", "cumplen", "ok"),
                ("parcial", "a medias", "medio"), ("no_cumple", "no cumplen", "mal")]
    return '<div class="cifras">' + "".join(
        f'<div class="cifra {clase}"><b>{html.escape(valores[c])}</b><span>{texto_}</span></div>'
        for c, texto_, clase in tarjetas if c in valores) + "</div>"


def _grafico(texto: str) -> str:
    """Barras horizontales en SVG (se imprimen siempre, a diferencia de los fondos CSS).

    `{"filas": [[etiqueta, valor, clase, texto_del_valor], ...], "max": 100}`; un valor nulo se dibuja vacío.
    """
    import json

    try:
        datos = json.loads(texto)
        filas = [(str(f[0]), f[1], str(f[2]), str(f[3])) for f in datos["filas"]][:20]
        maximo = float(datos.get("max") or 100)
    except (ValueError, KeyError, IndexError, TypeError):
        return ""
    ancho, alto_fila, x0, barra = 760, 21, 330, 300
    partes = [f'<svg viewBox="0 0 {ancho} {alto_fila * len(filas) + 6}" role="img" '
              f'font-family="Inter, Segoe UI, system-ui, sans-serif">']
    for n, (etiqueta, valor, clase, texto_valor) in enumerate(filas):
        y = n * alto_fila + 4
        color = COLORES.get(clase, COLORES["morado"])
        largo = 0 if not isinstance(valor, (int, float)) else max(0.0, min(1.0, valor / maximo)) * barra
        partes.append(f'<text x="{x0 - 12}" y="{y + 15}" text-anchor="end" font-size="13" fill="#17151f">'
                      f'{html.escape(etiqueta if len(etiqueta) <= 44 else etiqueta[:43] + "…")}</text>'
                      f'<rect x="{x0}" y="{y + 4}" width="{barra}" height="14" rx="7" fill="#f3eefc"/>'
                      + (f'<rect x="{x0}" y="{y + 4}" width="{max(largo, 8):.0f}" height="14" rx="7" fill="{color}"/>'
                         if largo else "")
                      + f'<text x="{x0 + barra + 12}" y="{y + 15}" font-size="13" font-weight="600" fill="{color}">'
                        f'{html.escape(texto_valor[:24])}</text>')
    partes.append("</svg>")
    return f'<div class="grafico">{"".join(partes)}</div>'


def markdown_a_html(md: str, titulo: str, documento_corto: bool = False, cabecera_compacta: bool = False) -> str:
    salida: list[str] = []
    lineas = md.splitlines()
    i = 0
    abiertos: list[str] = []  # "seccion" y "control" abiertos

    def cerrar(hasta: str) -> None:
        while abiertos:
            tipo = abiertos.pop()
            salida.append("</section>" if tipo == "seccion" else "</div>")
            if tipo == hasta:
                break

    while i < len(lineas):
        linea = lineas[i]
        cifras = _CIFRAS.match(linea.strip())
        grafico = _GRAFICO.match(linea.strip())
        if linea.startswith("```"):  # bloque para copiar (arreglos listos): se escapa todo, sin formato
            codigo = []
            i += 1
            while i < len(lineas) and not lineas[i].startswith("```"):
                codigo.append(lineas[i])
                i += 1
            salida.append(f'<pre class="copiar"><code>{html.escape(chr(10).join(codigo))}</code></pre>')
        elif linea.startswith("# "):
            meta = []
            while i + 1 < len(lineas) and not lineas[i + 1].startswith("## "):
                i += 1
                meta.append(lineas[i])
            portada = _portada(linea[2:], meta)
            if cabecera_compacta:
                portada = portada.replace('<header class="portada">', '<header class="portada compacta">', 1)
            salida.append(portada)
        elif cifras:
            salida.append(_cifras(cifras.group(1)))
        elif grafico:
            salida.append(_grafico(grafico.group(1)))
        elif linea.startswith("## "):
            cerrar("seccion")
            texto = linea[3:]
            m = re.match(r"^(\d+)\.\s+(.*)$", texto)
            salida.append('<section class="seccion">')
            abiertos.append("seccion")
            if m:
                salida.append(f'<span class="eyebrow">{int(m.group(1)):02d} · {html.escape(m.group(2))}</span>'
                              f"<h2>{_en_linea(m.group(2))}</h2>")
            else:
                salida.append(f"<h2>{_en_linea(texto)}</h2>")
        elif linea.startswith("### "):
            if abiertos and abiertos[-1] == "control":
                cerrar("control")
            texto = linea[4:]
            if any(texto.startswith(icono) for icono in PUNTOS):  # ficha de un control del anexo
                salida.append('<div class="control">')
                abiertos.append("control")
            salida.append(f"<h3>{_en_linea(texto)}</h3>")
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
            while i + 1 < len(lineas) and lineas[i + 1].strip() and not re.match(r"^(#|\||- |> |<!--|```)", lineas[i + 1]):
                i += 1
                parrafo.append(lineas[i])
            salida.append("<p>" + "<br>".join(_en_linea(p.rstrip()) for p in parrafo) + "</p>")
        i += 1
    cerrar("")
    salida.append(f'<div class="cierre"><b>{html.escape(MARCA["firma"])}</b>'
                  f'<p>{html.escape(MARCA["cierre"])}</p></div>'
                  f'<p class="pie">{html.escape(MARCA["pie"])}</p>')
    css = CSS.replace("__PIE__", MARCA["pie"].replace('"', "'"))
    if documento_corto:
        css = css.replace(".seccion { break-before: page; margin-top: 0; }", ".seccion { margin-top: 24px; }")
    if cabecera_compacta:  # resumen de dos páginas: todo más apretado
        css += """
.seccion { margin-top: 18px; } h2 { font-size: 22px; margin: 2px 0 8px; } .seccion > .eyebrow { margin-bottom: 0; }
.cifras { margin: 8px 0 6px; } .cifra { padding: 8px 14px; } .cifra b { font-size: 24px; }
.portada.compacta .lema { display: none; } .portada.compacta .eyebrow { margin-top: 14px; }
.marca-texto { font-size: 30px; } .cierre { margin-top: 18px; padding: 14px 22px; }
.cierre b { font-size: 17px; } table { margin: 6px 0; } td, th { padding-top: 6px; padding-bottom: 6px; }
@media print { body { font-size: 10.5px; } .portada.compacta h1 { font-size: 28px; } h2, .eyebrow { break-after: avoid; }
  td, th { padding-top: 3px; padding-bottom: 3px; } .cierre { margin-top: 10px; padding: 10px 18px; }
  p.pie, .cierre { display: none; }  /* la marca ya va en la portada y en el pie de cada página */
  .grafico { break-inside: avoid; } }
"""
    cuerpo = "\n".join(salida)
    return (f'<!DOCTYPE html>\n<html lang="es">\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"<title>{html.escape(titulo)}</title>\n<style>{css}</style>\n</head>\n<body>\n{cuerpo}\n</body>\n</html>\n")
