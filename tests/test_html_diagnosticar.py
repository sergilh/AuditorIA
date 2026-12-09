from auditoria import cli
from auditoria.html import markdown_a_html
from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad


def test_html_escapa_y_convierte():
    md = ("# Informe: <Pyme>\n\n**Fecha:** hoy  \n**Estado:** borrador\n\n## 1. Resumen\n\n"
          "> aviso\n\n- uno *cursiva*\n- dos\n\n| A | B |\n|---|---|\n| x \\| y | <script>alert(1)</script><br>z |\n")
    pagina = markdown_a_html(md, "T <1>")
    assert "<script>alert" not in pagina and "&lt;script&gt;" in pagina
    assert "<title>T &lt;1&gt;</title>" in pagina
    assert "<h1>Informe<span>&lt;Pyme&gt;</span></h1>" in pagina
    assert "01 · Resumen</span><h2>Resumen</h2>" in pagina
    assert "<b>Fecha</b>hoy" in pagina and "<b>Estado</b>borrador" in pagina
    assert "http" not in pagina.split("<body>")[0]  # sin fuentes ni recursos externos
    assert "<blockquote>aviso</blockquote>" in pagina and "<em>cursiva</em>" in pagina
    assert "<th>A</th><th>B</th>" in pagina
    assert "<td>x | y</td>" in pagina  # la barra escapada no parte la celda
    assert pagina.count("<td>") == 2 and "<br>z" in pagina


def test_html_no_parte_ids():
    assert "COP&#8209;01" in markdown_a_html("texto COP-01", "t")


def test_html_asteriscos_sueltos():
    assert "<em>" not in markdown_a_html("comodín *.ejemplo.es y 3 * 4", "t")


def test_diagnosticar_sin_ia(monkeypatch, tmp_path, capsys):
    hallazgo = Hallazgo(control_id="COR-02", estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                        severidad=Severidad.ALTA, resumen="Sin DMARC", evidencia={"dominio": "pyme.es"})
    monkeypatch.setattr(cli, "escanear_dominio", lambda dominio, ctx, catalogo: [hallazgo])
    monkeypatch.setattr(cli, "ResolutorDNS", lambda: None)
    alta = ["Talleres", "8", "Microsoft 365", "n", "s", "n", "s", "n", "n"]  # sector… 5 factores, sin autorización
    respuestas = iter(alta + ["no", "nadie", "3", "salir"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    assert cli.main(["diagnosticar", "https://www.Pyme.es/", "--empresa", "Pyme Z", "--sin-ia", "--areas", "mfa",
                     "--carpeta", str(tmp_path), "--sin-web", "--sin-subdominios"]) == 0
    assert (tmp_path / "pyme.es.escaneo.json").exists()
    assert (tmp_path / "pyme.es.sesion.json").exists()
    pagina = (tmp_path / "pyme.es.html").read_text(encoding="utf-8")
    assert "Pyme Z" in pagina and "Sin DMARC" in pagina
    md = (tmp_path / "pyme.es.md").read_text(encoding="utf-8")
    assert "🔴 MFA-01" in md  # respondió 3 = no cumple
    salida = capsys.readouterr().out
    assert "3/3 Informe" in salida and "Alta del cliente" in salida
    assert "no consta autorización firmada" in md and "Talleres, 8 personas" in md
    assert "Ajustado por el perfil: venta online" in md


def test_informe_crea_md_y_html(catalogo, tmp_path):
    sesion = tmp_path / "s.json"
    sesion.write_text('{"empresa": "P", "creada": "x", "controles": {}}', encoding="utf-8")
    assert cli.main(["informe", "--sesion", str(sesion), "--salida", str(tmp_path / "inf.md")]) == 0
    assert (tmp_path / "inf.md").exists() and (tmp_path / "inf.html").exists()
