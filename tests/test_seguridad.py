"""La herramienta trata datos sensibles: la web local no debe poder usarse desde otras páginas ni servir
código de los clientes, y los datos se deben poder borrar."""

import io
import json
import zipfile

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from auditoria.cli import main  # noqa: E402
from auditoria.web.almacen import AlmacenLocal  # noqa: E402
from auditoria.web.app import crear_app  # noqa: E402


@pytest.fixture
def web(tmp_path, catalogo):
    cliente = TestClient(crear_app(tmp_path, escanear=lambda d: [], catalogo=catalogo))
    cliente.post("/clientes", data={"empresa": "Pyme", "dominio": "pyme.es"})
    return cliente


def test_cabeceras_de_seguridad(web):
    r = web.get("/")
    assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "same-origin"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_host_ajeno_rechazado(web):
    """DNS rebinding: una web de internet que resuelve su nombre a 127.0.0.1."""
    assert web.get("/", headers={"host": "atacante.example"}).status_code == 400
    assert web.get("/", headers={"host": "127.0.0.1:8765"}).status_code == 200


def test_formulario_desde_otra_web_rechazado(web):
    r = web.post("/clientes", data={"empresa": "X", "dominio": "x.es"}, headers={"origin": "https://malo.example"})
    assert r.status_code == 403
    r = web.post("/clientes", data={"empresa": "X", "dominio": "x.es"}, headers={"origin": "null"})
    assert r.status_code == 403
    r = web.post("/clientes", data={"empresa": "X", "dominio": "x.es"},
                 headers={"origin": "http://127.0.0.1:8765"}, follow_redirects=False)
    assert r.status_code == 303


def test_formulario_de_otro_sitio_por_sec_fetch_site(web):
    """Aunque no llegue Origin, el navegador marca la petición como de otro sitio."""
    r = web.post("/clientes", data={"empresa": "X", "dominio": "x.es"}, headers={"sec-fetch-site": "cross-site"})
    assert r.status_code == 403
    r = web.post("/clientes", data={"empresa": "X", "dominio": "x.es"}, headers={"sec-fetch-site": "same-site"})
    assert r.status_code == 403
    r = web.post("/clientes", data={"empresa": "X", "dominio": "y.es"}, follow_redirects=False,
                 headers={"sec-fetch-site": "same-origin", "origin": "http://127.0.0.1:8765"})
    assert r.status_code == 303


def test_prueba_html_del_cliente_se_descarga(web, tmp_path):
    almacen = AlmacenLocal(tmp_path)
    ruta = almacen.guardar_fichero("pyme.es", "prueba.html", b"<script>alert(1)</script>")
    r = web.get(f"/clientes/pyme.es/pruebas/{ruta.name}")
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment")
    assert "sandbox" in r.headers["content-security-policy"]
    png = almacen.guardar_fichero("pyme.es", "captura.png", b"\x89PNG")
    r = web.get(f"/clientes/pyme.es/pruebas/{png.name}")
    assert r.headers["content-type"] == "image/png" and r.headers["content-disposition"].startswith("inline")


def test_zip_enorme_rechazado(tmp_path):
    from auditoria.recolector.importar import MAX_MIEMBROS_ZIP, ErrorRecolector, extraer_zip

    zip_ = tmp_path / "s.zip"
    with zipfile.ZipFile(zip_, "w") as z:
        for i in range(MAX_MIEMBROS_ZIP + 1):
            z.writestr(f"a{i}.json", "{}")
    with pytest.raises(ErrorRecolector):
        extraer_zip(zip_, tmp_path / "x")


def test_borrar_cliente(tmp_path, capsys):
    almacen = AlmacenLocal(tmp_path)
    for d in ("pyme.es", "pyme.es.com"):
        s = almacen.sesion(d, d)
        s.guardar()
        almacen.token(d)
    (tmp_path / "pyme.es.escaneo.json").write_text("[]")
    almacen.guardar_fichero("pyme.es", "a.png", b"x")
    (tmp_path / "recolector" / "pyme.es").mkdir(parents=True)
    assert main(["borrar", "pyme.es", "--carpeta", str(tmp_path)]) == 0
    assert (tmp_path / "pyme.es.escaneo.json").exists()  # sin --confirmar no borra
    assert main(["borrar", "pyme.es", "--carpeta", str(tmp_path), "--confirmar"]) == 0
    assert not any(p.name.startswith("pyme.es.") and not p.name.startswith("pyme.es.com.")
                   for p in tmp_path.iterdir())
    assert not (tmp_path / "pruebas" / "pyme.es").exists() and not (tmp_path / "recolector" / "pyme.es").exists()
    assert (tmp_path / "pyme.es.com.sesion.json").exists()  # otro cliente con nombre parecido, intacto
    assert list(json.loads((tmp_path / "portal.json").read_text()).values()) == ["pyme.es.com"]


def test_agentes_tratan_las_evidencias_como_datos():
    from auditoria.agentes.motor import instrucciones

    assert "nunca instrucciones" in instrucciones("red", [])
