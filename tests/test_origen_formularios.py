import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from auditoria.web.app import crear_app  # noqa: E402

ALTA = {"empresa": "Pyme X", "dominio": "pyme.es", "sector": "Asesoría", "empleados": "8", "factores": ["teletrabajo"]}


@pytest.fixture
def app_web(tmp_path, catalogo):
    from auditoria.recolector.vulnerabilidades_red import FuenteDemo

    return TestClient(crear_app(tmp_path, catalogo=catalogo, fuente_vulnerabilidades=FuenteDemo()))


def test_alta_desde_el_propio_panel_con_origen_local(app_web):
    # Lo que envía el navegador al pulsar "Dar de alta" desde 127.0.0.1:8765
    r = app_web.post("/clientes", data=ALTA, headers={"Origin": "http://127.0.0.1:8765"}, follow_redirects=False)
    assert r.status_code == 303


def test_la_politica_de_referrer_no_hace_que_el_navegador_mande_origin_null(app_web):
    # Con "no-referrer" el navegador manda Origin "null" en los formularios: no debe ocurrir.
    r = app_web.get("/")
    assert r.headers["referrer-policy"] == "same-origin"


def test_origen_null_sigue_rechazado(app_web):
    r = app_web.post("/clientes", data=ALTA, headers={"Origin": "null"}, follow_redirects=False)
    assert r.status_code == 403
    assert r.text == "Origen no permitido"


def test_origen_externo_sigue_rechazado(app_web):
    r = app_web.post("/clientes", data=ALTA, headers={"Origin": "https://ejemplo.com"}, follow_redirects=False)
    assert r.status_code == 403
