"""Hojas de identificación del consultor: quién es cada cuenta, datos sensibles y equipos retirados."""

import json

from auditoria import cli, fichas
from auditoria.modelos import Estado
from auditoria.recolector.reglas import evaluar_recolector

D = "gestoria-demo.es"


def _demo(tmp_path):
    assert cli.main(["recolector", D, "--demo", "--sin-vulnerabilidades", "--carpeta", str(tmp_path)]) == 0


def _hallazgos(tmp_path, catalogo, marcadas):
    fichas.guardar(fichas.ruta(tmp_path, D), marcadas, "Sergi")
    inst = cli._construir_instantanea(tmp_path, D, mostrar=lambda *_: None)
    return inst, {h.control_id: h for h in evaluar_recolector(inst, catalogo)}


def test_candidatos(tmp_path):
    _demo(tmp_path)
    c = fichas.candidatos(cli._construir_instantanea(tmp_path, D, mostrar=lambda *_: None))
    nombres = {u["clave"] for u in c["usuarios"]}
    assert {"laura.antigua", "becario2024", "soporte"} <= nombres
    assert "administrador" in nombres  # del dominio sí sale; las integradas de cada PC no
    assert any(e["nombre"] == "PC-ANTIGUO" for e in c["equipos"])
    assert {x["clave"] for x in c["compartidos"]} == {"servidor\\contabilidad", "servidor\\datos", "servidor\\escaneos"}


def test_sin_fichas_no_cambia_nada(tmp_path, catalogo):
    _demo(tmp_path)
    inst, h = _hallazgos(tmp_path, catalogo, fichas.vacia())
    assert "ACC-01" not in h and fichas.de_instantanea(inst) is None


def test_antiguo_empleado_activo(tmp_path, catalogo):
    _demo(tmp_path)
    _, h = _hallazgos(tmp_path, catalogo, {"usuarios": {"laura.antigua": "antiguo", "gerencia": "empleado"}})
    assert h["ACC-01"].estado == Estado.NO_CUMPLE
    assert "laura.antigua" in h["ACC-01"].detalles[0]  # en el informe, con el nombre real
    assert "consultor/fichas" in h["ACC-01"].evidencia["citas"]


def test_todo_identificado(tmp_path, catalogo):
    _demo(tmp_path)
    inst = cli._construir_instantanea(tmp_path, D, mostrar=lambda *_: None)
    todos = {u["clave"]: "empleado" for u in fichas.candidatos(inst)["usuarios"]}
    _, h = _hallazgos(tmp_path, catalogo, {"usuarios": todos})
    assert h["ACC-01"].estado == Estado.CUMPLE
    todos["becario2024"] = "antiguo"
    todos.pop("escaner")
    _, h = _hallazgos(tmp_path, catalogo, {"usuarios": todos})
    assert h["ACC-01"].estado == Estado.NO_CUMPLE


def test_datos_sensibles_y_retirados(tmp_path, catalogo):
    _demo(tmp_path)
    _, antes = _hallazgos(tmp_path, catalogo, fichas.vacia())
    _, h = _hallazgos(tmp_path, catalogo, {"equipos": {"pc-antiguo": "retirado", "servidor": "sensible"},
                                           "compartidos": {"servidor\\escaneos": "sensible"}})
    assert any("PC-ANTIGUO" in d for d in h["ACC-02"].detalles)
    assert any("[datos sensibles]" in d for d in h["DAT-04"].detalles)
    if antes["PRO-10"].estado != Estado.CUMPLE:  # el servidor de la demo no está cifrado
        assert h["PRO-10"].estado == Estado.NO_CUMPLE and "SERVIDOR" in h["PRO-10"].detalles[0]


def test_orden_fichas(tmp_path, monkeypatch):
    _demo(tmp_path)
    respuestas = iter(["3", "fin"])  # primer usuario: «ya no trabaja aquí»
    monkeypatch.setattr("builtins.input", lambda *_: next(respuestas))
    assert cli.main(["fichas", D, "--carpeta", str(tmp_path), "--consultor", "Sergi"]) == 0
    guardadas = json.loads((tmp_path / f"{D}.fichas.json").read_text(encoding="utf-8"))
    assert guardadas["usuarios"] == {"admin.it": "antiguo"} and guardadas["consultor"] == "Sergi"
    assert (tmp_path / f"{D}.html").exists()
    datos = json.loads((tmp_path / f"{D}.recolector.json").read_text(encoding="utf-8"))
    assert any(h["control_id"] == "ACC-01" and h["estado"] == "no_cumple" for h in datos)
    assert cli.main(["fichas", D, "--carpeta", str(tmp_path), "--ver"]) == 0


def test_web(tmp_path):
    import pytest

    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.recolector.vulnerabilidades_red import FuenteDemo
    from auditoria.web.app import crear_app

    cliente = TestClient(crear_app(tmp_path, escanear=lambda d: [], fuente_vulnerabilidades=FuenteDemo()))
    cliente.post("/clientes", data={"empresa": "Gestoría", "dominio": D, "sector": "Asesoría", "empleados": "8"})
    assert cliente.post(f"/clientes/{D}/recolector/demo", follow_redirects=False).status_code == 303
    assert "Hojas de identificación" in cliente.get(f"/clientes/{D}").text
    r = cliente.get(f"/clientes/{D}/fichas")
    assert r.status_code == 200 and "laura.antigua" in r.text
    r = cliente.post(f"/clientes/{D}/fichas", data={"usuarios::laura.antigua": "antiguo", "consultor": "Sergi",
                                                    "otra::cosa": "antiguo", "usuarios::gerencia": "inventado"},
                     follow_redirects=False)
    assert r.status_code == 303
    assert fichas.cargar(fichas.ruta(tmp_path, D))["usuarios"] == {"laura.antigua": "antiguo"}


def test_web_vuelve_a_comprobar(tmp_path):
    import pytest

    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.recolector.vulnerabilidades_red import FuenteDemo
    from auditoria.web.app import crear_app

    cliente = TestClient(crear_app(tmp_path, escanear=lambda d: [], fuente_vulnerabilidades=FuenteDemo()))
    cliente.post("/clientes", data={"empresa": "Gestoría", "dominio": D, "sector": "Asesoría", "empleados": "8"})
    cliente.post(f"/clientes/{D}/recolector/demo")
    cliente.post(f"/clientes/{D}/fichas", data={"usuarios::laura.antigua": "antiguo", "consultor": "Sergi"})
    datos = json.loads((tmp_path / f"{D}.recolector.json").read_text(encoding="utf-8"))
    assert any(h["control_id"] == "ACC-01" and h["estado"] == "no_cumple" for h in datos)
