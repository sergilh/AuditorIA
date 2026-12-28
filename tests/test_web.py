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
    from auditoria.recolector.vulnerabilidades_red import FuenteDemo

    app = crear_app(tmp_path, escanear=escaneo_falso, catalogo=catalogo, fuente_vulnerabilidades=FuenteDemo())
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
        web.post(f"{enlace}/responder", data={"control": control, "opcion": "1", "detalle": "Sí, todo"})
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


def test_revision_tecnica_con_recolector_y_agentes(web):
    from auditoria.recolector.importar import ficheros_demo

    web.post("/clientes/pyme.es/escanear")
    web.post("/clientes/pyme.es/demo/m365")
    # sin nada del recolector, la auditoría por áreas funciona igual sobre lo recogido
    ficheros = [("ficheros", (r.name, r.read_bytes(), "application/json")) for r in ficheros_demo()[:2]]
    r = web.post("/clientes/pyme.es/recolector", files=ficheros)
    assert r.status_code == 200 and "Equipos del recolector: 2" in r.text
    assert "Sin evaluar" in r.text
    r = web.post("/clientes/pyme.es/recolector/demo")
    assert "Equipos del recolector: 6" in r.text and "demostración" in r.text

    pagina = web.post("/clientes/pyme.es/auditar").text
    assert "Comprobaciones automáticas" in pagina and "Repetir auditoría por áreas" in pagina
    # cada hallazgo del recolector enlaza sus evidencias, y la evidencia muestra quién la cita
    cita = re.search(r'href="/clientes/pyme.es/evidencias/(recolector/[^"]+)"', pagina).group(1)
    evidencia = web.get(f"/clientes/pyme.es/evidencias/{cita}").text
    assert "Hallazgos que la citan" in evidencia and "nombres reales" in evidencia
    assert "m365/" in web.get("/clientes/pyme.es/evidencias").text
    # por área: cuántos controles están bien y mal, y qué control usa cada evidencia
    assert "Controles revisados" in pagina and "🔴" in pagina
    correo = web.get("/clientes/pyme.es/evidencias?agente=correo").text
    assert "Qué está bien y qué mal en esta área" in correo and "COR-01" in correo
    assert web.get("/clientes/pyme.es/evidencias/no/existe").status_code == 404
    informe = web.get("/clientes/pyme.es/informe").text
    assert "Recolector" in informe or "recolector" in informe


def test_recolector_rechaza_ficheros_ajenos(web):
    r = web.post("/clientes/pyme.es/recolector", files=[("ficheros", ("x.json", b'{"a": 1}', "application/json"))])
    assert r.status_code == 400 and "recolector" in r.text
    assert "Equipos del recolector: ninguno" in web.get("/clientes/pyme.es").text
    assert web.post("/clientes/pyme.es/auditar").status_code == 400  # aún no hay nada recogido


def test_subida_con_tope_total(web, monkeypatch, tmp_path):
    from auditoria.recolector.importar import ficheros_demo
    from auditoria.web import app as modulo

    ficheros = [("ficheros", (r.name, r.read_bytes(), "application/json")) for r in ficheros_demo()[:2]]
    monkeypatch.setattr(modulo, "MAX_TOTAL", len(ficheros[0][1][1]) + 10)
    r = web.post("/clientes/pyme.es/recolector", files=ficheros)
    assert r.status_code == 400 and "1 GB" in r.text
    assert not list((tmp_path / "recolector").rglob("*.json"))  # no queda nada a medias


def test_peticiones_en_el_portal(web, tmp_path):
    import json

    web.post("/clientes/pyme.es/recolector/demo")
    (tmp_path / "pyme.es.agentes.json").write_text(json.dumps({
        "dominio": "pyme.es", "fecha": "2026-12-08T10:00:00Z", "coste_dolares": 0.2, "agentes": [
            {"agente": "copias", "modelo": "x", "estado": "ok", "pasos": 3, "coste_dolares": 0.02, "error": "",
             "hallazgos": [], "riesgos": [{"titulo": "Copias sin probar", "descripcion": "Nadie restaura.",
                                          "gravedad": "alta", "citas": ["recolector/x/copias"]}],
             "peticiones": [{"control_id": "COP-03", "que_falta": "Una captura de la última restauración"}]}],
        "cierre": None}), encoding="utf-8")
    pagina = web.get("/clientes/pyme.es").text
    assert "Copias sin probar" in pagina and "Una captura de la última restauración" in pagina
    enlace = re.search(r'href="(/c/[\w-]+)"', pagina).group(1)
    assert "Información que nos falta" in web.get(enlace).text
    assert "Lo pide la revisión técnica" in web.get(f"{enlace}/pruebas").text


def test_subir_zip_de_la_sonda(web, tmp_path):
    import io
    import json
    import zipfile

    from auditoria.recolector.importar import ficheros_demo

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("sonda.json", json.dumps({"formato": "auditoria-sonda", "version": 1, "recogido": "2026-12-08T12:00:00Z",
                                             "equipo_sonda": "SERVIDOR", "objetivos": [
                                                 {"equipo": "PC-ALMACEN", "estado": "sin_respuesta"}]}))
        for f in ficheros_demo()[:2]:
            z.write(f, f.name)
    r = web.post("/clientes/pyme.es/recolector", files=[("ficheros", ("sonda.zip", buf.getvalue(), "application/zip"))])
    assert r.status_code == 200 and "Equipos del recolector: 2" in r.text
    assert "PC-ALMACEN" in r.text


def test_plan_y_acta(web):
    plan = web.get("/clientes/pyme.es/documento/plan").text
    assert "Plan de auditoría de ciberseguridad" in plan and "Pyme X" in plan and "Asesoría" in plan
    assert "Falta la autorización firmada" in plan and "pentesting" in plan and "Guardar como PDF" in plan
    assert web.get("/clientes/pyme.es/documento/otro").status_code == 404

    web.post("/clientes/pyme.es/escanear")
    web.post("/clientes/pyme.es/recolector/demo")
    acta = web.get("/clientes/pyme.es/documento/acta").text
    assert "Acta de cierre" in acta and "DEMOSTRACIÓN" in acta and "pendiente de firma" in acta
    assert "Sin evaluar" in acta and "Riesgos principales" in acta and "Cuenta de administrador temporal" in acta
    carta = web.get("/clientes/pyme.es/documento/carta").text
    assert "Carta de diagnóstico" in carta and "DEMOSTRACIÓN" in carta and "BORRADOR" in carta


def test_demo_azure_y_filtraciones(web):
    assert web.post("/clientes/pyme.es/demo/azure").status_code == 200
    assert web.post("/clientes/pyme.es/demo/filtraciones").status_code == 200
    pagina = web.get("/clientes/pyme.es").text
    assert "COP-06" in pagina and "CON-07" in pagina
