"""Asistente de IA del portal que repasa con el cliente cuentas, equipos y carpetas."""

import json

import pytest

from auditoria import asistente_fichas as asis
from auditoria import cli, fichas

D = "gestoria-demo.es"


class ModeloFalso:
    def __init__(self, respuestas):
        self.respuestas = list(respuestas)
        self.vistos = []

    def json(self, sistema, mensajes, esquema, esfuerzo="low"):
        self.vistos.append((sistema, mensajes))
        return self.respuestas.pop(0)


@pytest.fixture
def candidatos(tmp_path):
    assert cli.main(["recolector", D, "--demo", "--sin-vulnerabilidades", "--carpeta", str(tmp_path)]) == 0
    return fichas.candidatos(cli._construir_instantanea(tmp_path, D, mostrar=lambda *_: None))


def _codigo(candidatos, clave):
    return next(c for c, (_, x) in asis.codigos(candidatos).items() if x["clave"] == clave)


def test_no_envia_nombres_y_marca(candidatos):
    u = _codigo(candidatos, "laura.antigua")
    modelo = ModeloFalso([
        {"mensaje": f"¿Alguna de estas personas ya no trabaja aquí? {u}", "marcas": [], "terminado": False},
        {"mensaje": "Gracias, lo anoto.", "terminado": False,
         "marcas": [{"id": u, "tipo": "antiguo", "nota": "se fue en junio"},
                    {"id": "U999", "tipo": "antiguo", "nota": ""},          # código que no existe
                    {"id": "E1", "tipo": "antiguo", "nota": ""}]},          # tipo que no vale para equipos
    ])
    conv = asis.vacia()
    asis.turno(conv, candidatos, None, modelo, "Gestoría")
    assert asis.mostrar(conv["mensajes"][-1]["texto"], asis.codigos(candidatos)).endswith("laura.antigua")
    asis.turno(conv, candidatos, "Laura.Antigua se fue en junio, y becario2024 también", modelo, "Gestoría")
    assert conv["propuestas"]["usuarios"] == {"laura.antigua": "antiguo"}
    assert conv["notas"] == {"usuarios::laura.antigua": "se fue en junio"}
    todo = json.dumps(modelo.vistos, ensure_ascii=False).lower()
    assert "laura.antigua" not in todo and "becario2024" not in todo and "pc-antiguo" not in todo
    assert u in modelo.vistos[-1][1][-1]["content"]  # el nombre escrito por el cliente llega como código


def test_limite_de_mensajes(candidatos):
    conv = asis.vacia()
    conv["mensajes"] += [{"rol": "cliente", "texto": "x"}] * asis.MAX_TURNOS
    asis.turno(conv, candidatos, "otra", ModeloFalso([]))
    assert conv["terminado"]


def test_portal_formulario_y_consultor(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.recolector.vulnerabilidades_red import FuenteDemo
    from auditoria.web.app import crear_app
    from auditoria.web.almacen import AlmacenLocal

    cliente = TestClient(crear_app(tmp_path, escanear=lambda d: [], fuente_vulnerabilidades=FuenteDemo()))
    cliente.post("/clientes", data={"empresa": "Gestoría", "dominio": D, "sector": "Asesoría", "empleados": "8"})
    cliente.post(f"/clientes/{D}/recolector/demo")
    token = AlmacenLocal(tmp_path).token(D)
    r = cliente.get(f"/c/{token}/identificacion")
    assert r.status_code == 200 and "laura.antigua" in r.text and "Empezar" not in r.text  # sin IA: formulario
    cliente.post(f"/c/{token}/identificacion/formulario",
                 data={"usuarios::laura.antigua": "antiguo", "usuarios::nadie": "antiguo"})
    conv = asis.cargar(asis.ruta(tmp_path, D))
    assert conv["propuestas"]["usuarios"] == {"laura.antigua": "antiguo"}
    assert cliente.post(f"/c/{token}/identificacion/mensaje", data={"texto": "hola"}).status_code == 400
    r = cliente.get(f"/clientes/{D}/fichas")
    assert "El cliente dice: Ya no trabaja aquí" in r.text
    # lo propuesto no cuenta hasta que el consultor guarda
    assert fichas.cargar(fichas.ruta(tmp_path, D))["usuarios"] == {}


def test_portal_con_asistente(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.recolector.vulnerabilidades_red import FuenteDemo
    from auditoria.web.app import crear_app
    from auditoria.web.almacen import AlmacenLocal

    modelo = ModeloFalso([{"mensaje": "¿Empezamos con las cuentas? U1", "marcas": [], "terminado": False},
                          {"mensaje": "Anotado. Hemos terminado.", "marcas": [{"id": "U1", "tipo": "empleado",
                                                                               "nota": ""}], "terminado": True}])
    cliente = TestClient(crear_app(tmp_path, usar_ia=True, escanear=lambda d: [], modelo_asistente=modelo,
                                   fuente_vulnerabilidades=FuenteDemo()))
    cliente.post("/clientes", data={"empresa": "Gestoría", "dominio": D, "sector": "Asesoría", "empleados": "8"})
    cliente.post(f"/clientes/{D}/recolector/demo")
    token = AlmacenLocal(tmp_path).token(D)
    assert "Empezar" in cliente.get(f"/c/{token}/identificacion").text
    cliente.post(f"/c/{token}/identificacion/mensaje", data={"texto": ""})
    assert "admin.it" in cliente.get(f"/c/{token}/identificacion").text  # U1 enseñado con su nombre
    cliente.post(f"/c/{token}/identificacion/mensaje", data={"texto": "es empleado"})
    r = cliente.get(f"/c/{token}/identificacion")
    assert "Hemos terminado" in r.text and "Tu respuesta" not in r.text
    assert asis.cargar(asis.ruta(tmp_path, D))["propuestas"]["usuarios"] == {"admin.it": "empleado"}
