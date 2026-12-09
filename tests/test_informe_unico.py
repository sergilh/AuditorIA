"""Un solo informe por cliente que se va rellenando con cada paso (recolector, nube, escaneo, entrevista)."""

import json

from auditoria import cli

D = "gestoria-demo.es"


def _controles(tmp_path):
    return json.loads((tmp_path / f"{D}.hallazgos.json").read_text(encoding="utf-8"))["hallazgos"]


def test_se_va_rellenando(tmp_path):
    assert cli.main(["recolector", D, "--demo", "--sin-vulnerabilidades", "--carpeta", str(tmp_path)]) == 0
    html = tmp_path / f"{D}.html"
    assert html.exists() and (tmp_path / f"{D}.md").exists()
    antes = _controles(tmp_path)
    assert antes["RED-15"]["estado"] == "no_cumple"
    assert antes.get("MFA-05", {}).get("estado", "sin_evaluar") == "sin_evaluar"

    # la nube se suma al mismo informe, sin crear otro
    assert cli.main(["m365", "--demo", "--dominio", D, "--carpeta", str(tmp_path)]) == 0
    despues = _controles(tmp_path)
    assert despues["MFA-05"]["estado"] != "sin_evaluar"
    assert despues["RED-15"]["estado"] == antes["RED-15"]["estado"]  # lo del recolector sigue ahí
    assert sorted(p.name for p in tmp_path.glob("*.html")) == [f"{D}.html", f"{D}.resumen.html"]

    # y se puede rehacer cuando se quiera solo con el dominio
    html.unlink()
    assert cli.main(["informe", D, "--carpeta", str(tmp_path)]) == 0
    assert html.exists()


def test_informe_sin_nada(tmp_path):
    assert cli.main(["informe", "nada.es", "--carpeta", str(tmp_path)]) == 2
