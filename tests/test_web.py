import re

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from auditoria.modelos import Estado, Hallazgo, Respaldo  # noqa: E402
from auditoria.web.app import crear_app  # noqa: E402

PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                    "1f15c4890000000d49444154789c6300010000000500010d0a2db40000000049454e44ae426082")


def escaneo_falso(dominio):
    return [Hallazgo(control_id="COR-01", estado=Estado.CUMPLE, respaldo=Respaldo.VERIFICADO, severidad="baja",
                     resumen="SPF correcto", evidencia={"dominio": dominio}),
            Hallazgo(control_id="DNS-04", estado=Estado.NO_EVALUADO, respaldo=Respaldo.VERIFICADO, severidad="baja",
                     resumen="Sin RDAP")]


@pytest.fixture
def web(tmp_path, catalogo):
    app = crear_app(tmp_path, escanear=escaneo_falso, catalogo=catalogo)
    cliente = TestClient(app)
    r = cliente.post("/clientes", data={"empresa": "Pyme X", "dominio": "www.Pyme.es", "sector": "Asesoría",
                                        "empleados": "8", "factores": ["teletrabajo"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/clientes/pyme.es"
    return cliente


def test_flujo_completo(web, catalogo):
    assert "Pyme X" in web.get("/").text
    assert web.post("/clientes/pyme.es/escanear").status_code == 200
    assert web.post("/clientes/pyme.es/demo/m365").status_code == 200
    pagina = web.get("/clientes/pyme.es").text
    enlace = re.search(r'href="(/c/[\w-]+)"', pagina).group(1)

    # portal del cliente: la caducidad que el escaneo no pudo ver se pregunta; lo verificado por M365 no
    portal = web.get(enlace).text
    assert "Tema 1 de" in portal and "MFA en el correo" not in portal
    temas = int(re.search(r"Tema 1 de (\d+)", portal).group(1))
    for _ in range(temas):
        control = re.search(r'name="control" value="([A-Z]+-\d+)"', web.get(enlace).text).group(1)
        web.post(f"{enlace}/responder", data={"control": control, "opcion": "1", "respuestas": ["Sí, todo"]})
    assert "Gracias" in web.get(enlace).text

    # el cliente sube una prueba y el consultor la revisa
    assert "Restauración" in web.get(f"{enlace}/pruebas").text
    r = web.post(f"{enlace}/pruebas", data={"control": "COP-03"}, files={"fichero": ("restauracion.png", PNG)})
    assert "consultor" in r.text
    pagina = web.get("/clientes/pyme.es").text
    assert "Pruebas del cliente por revisar (1)" in pagina
    guardado = re.search(r'name="fichero" value="([^"]+)"', pagina).group(1)
    assert web.get(f"/clientes/pyme.es/pruebas/{guardado}").content == PNG
    assert web.post("/clientes/pyme.es/firmar", data={"consultor": "Sergi"}).status_code == 400  # falta revisarla
    web.post("/clientes/pyme.es/prueba", data={"control": "COP-03", "fichero": guardado, "estado": "cumple",
                                               "observado": "Restauración de noviembre"})
    assert "por revisar" not in web.get("/clientes/pyme.es").text

    # ajuste del consultor y firma
    web.post("/clientes/pyme.es/ajuste", data={"control": "RED-01", "estado": "parcial", "nota": "WPA2 con clave débil",
                                               "consultor": "Sergi"})
    informe = web.post("/clientes/pyme.es/firmar", data={"consultor": "Sergi"}).text
    assert "revisado y firmado por Sergi" in informe and "Guardar como PDF" in informe
    assert "WPA2 con clave débil" in informe
    assert "Firmado" in web.get("/").text


def test_portal_y_rutas_protegidas(web):
    assert web.get("/c/inventado").status_code == 404
    assert web.get("/clientes/otro.es").status_code == 404
    assert web.get("/clientes/pyme.es/pruebas/..%2Fpyme.es.sesion.json").status_code == 404
    assert web.post("/clientes", data={"empresa": "X", "dominio": "../../etc"}).status_code == 400


def test_subida_no_admitida(web):
    enlace = re.search(r'href="(/c/[\w-]+)"', web.get("/clientes/pyme.es").text).group(1)
    r = web.post(f"{enlace}/pruebas", data={"control": "COP-03"}, files={"fichero": ("virus.exe", b"MZ")})
    assert "Formato no admitido" in r.text
