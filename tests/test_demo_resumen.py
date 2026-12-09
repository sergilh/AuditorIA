"""Demo de una sola orden y resumen para dirección."""

import json

from fastapi.testclient import TestClient

from auditoria.cli import main
from auditoria.html import markdown_a_html


def test_demo_monta_todo_sin_red(tmp_path, monkeypatch):
    def sin_red(*a, **k):
        raise AssertionError("la demo no debe conectarse a nada")

    monkeypatch.setattr("urllib.request.urlopen", sin_red)
    monkeypatch.setattr("socket.create_connection", sin_red)
    assert main(["demo", "--sin-web", "--carpeta", str(tmp_path)]) == 0
    d = "gestoria-demo.es"
    for sufijo in ("escaneo", "m365", "azure", "filtraciones", "recolector", "agentes"):
        assert (tmp_path / f"{d}.{sufijo}.json").exists(), sufijo
    informe = (tmp_path / f"{d}.md").read_text(encoding="utf-8")
    assert "Gestoría Demo, S.L." in informe and "firmada por" in informe
    resumen = (tmp_path / f"{d}.resumen.md").read_text(encoding="utf-8")
    assert "## 2. Nivel de protección por área" in resumen and "<!-- grafico" in resumen
    pagina = (tmp_path / f"{d}.resumen.html").read_text(encoding="utf-8")
    assert "<svg" in pagina and 'class="portada compacta"' in pagina and "Ransomware" in pagina
    # Se puede repetir: empieza siempre de cero.
    assert main(["demo", "--sin-web", "--carpeta", str(tmp_path)]) == 0


def test_grafico_escapa_y_tolera_datos_rotos():
    datos = {"filas": [["<script>x</script>", 40, "mal", "40 %"], ["Sin datos", None, "sin", "—"]], "max": 100}
    pagina = markdown_a_html(f"<!-- grafico {json.dumps(datos)} -->", "t")
    assert "<script>x" not in pagina and "&lt;script&gt;" in pagina and pagina.count("<rect") == 3
    assert "<svg" not in markdown_a_html('<!-- grafico {"filas": 3} -->', "t")


def test_panel_muestra_el_resumen(tmp_path):
    from auditoria.web.app import crear_app

    assert main(["demo", "--sin-web", "--carpeta", str(tmp_path)]) == 0
    web = TestClient(crear_app(tmp_path), base_url="http://127.0.0.1")
    assert "Resumen para dirección" in web.get("/clientes/gestoria-demo.es").text
    r = web.get("/clientes/gestoria-demo.es/resumen")
    assert r.status_code == 200 and "Nivel de protección por área" in r.text
