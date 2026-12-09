import json

import pytest

from auditoria import cifrado
from auditoria.cli import main
from auditoria.instantanea import Instantanea

CLAVE = "una-contraseña-larga-de-prueba"


@pytest.fixture
def con_clave(monkeypatch):
    monkeypatch.setenv(cifrado.VARIABLE, CLAVE)


def _cifrados(carpeta):
    return {p for p in carpeta.rglob("*") if p.is_file() and cifrado.esta_cifrado(p.read_bytes())}


def test_ida_y_vuelta_y_errores(tmp_path, con_clave, monkeypatch):
    ruta = cifrado.escribir_texto(tmp_path / "a.json", '{"equipo": "PC-GERENCIA"}')
    crudo = ruta.read_bytes()
    assert cifrado.esta_cifrado(crudo) and b"PC-GERENCIA" not in crudo
    assert cifrado.leer_texto(ruta) == '{"equipo": "PC-GERENCIA"}'
    assert not (tmp_path / "a.json.tmp").exists()
    # cada fichero lleva su sal y su nonce: el mismo contenido no da el mismo cifrado
    assert cifrado.escribir_texto(tmp_path / "b.json", '{"equipo": "PC-GERENCIA"}').read_bytes() != crudo

    monkeypatch.setenv(cifrado.VARIABLE, "otra-contraseña-larga")
    with pytest.raises(cifrado.ErrorCifrado, match="incorrecta"):
        cifrado.leer_texto(ruta)
    monkeypatch.delenv(cifrado.VARIABLE)
    with pytest.raises(cifrado.ErrorCifrado, match="AUDITORIA_CLAVE_DATOS"):
        cifrado.leer_texto(ruta)
    monkeypatch.setenv(cifrado.VARIABLE, "corta")
    with pytest.raises(cifrado.ErrorCifrado, match="12 caracteres"):
        cifrado.escribir_texto(tmp_path / "c.json", "x")


def test_fichero_alterado_se_detecta(tmp_path, con_clave):
    ruta = cifrado.escribir_texto(tmp_path / "a.json", "datos del cliente")
    crudo = bytearray(ruta.read_bytes())
    crudo[-1] ^= 1
    ruta.write_bytes(bytes(crudo))
    with pytest.raises(cifrado.ErrorCifrado, match="alterado"):
        cifrado.leer_texto(ruta)


def test_sin_contrasena_se_guarda_y_lee_como_antes(tmp_path):
    ruta = cifrado.escribir_texto(tmp_path / "a.json", "{}")
    assert ruta.read_text(encoding="utf-8") == "{}" and not cifrado.activo()


def test_flujo_completo_cifrado_en_disco(tmp_path, con_clave, capsys):
    """Recolector, auditoría e informe con contraseña: en disco no queda nada legible del cliente."""
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert main(["auditar", "gestoria-demo.es", "--sin-ia", "--carpeta", str(tmp_path)]) == 0
    assert main(["informe", "--recolector", str(tmp_path / "gestoria-demo.es.recolector.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "inf.md")]) == 0
    assert "cifrado" in capsys.readouterr().out

    legibles = [p for p in tmp_path.rglob("*") if p.is_file() and p.name != ".demo"
                and not cifrado.esta_cifrado(p.read_bytes())]
    assert legibles == []
    for p in tmp_path.rglob("*"):
        if p.is_file() and p.name != ".demo":
            assert b"PORTATIL-COMERCIAL" not in p.read_bytes()

    assert Instantanea.cargar(tmp_path / "gestoria-demo.es.instantanea.json").evidencias
    assert "PORTATIL-COMERCIAL" in cifrado.leer_texto(tmp_path / "inf.md")

    # copia legible para entregar
    assert main(["descifrar", str(tmp_path / "inf.html"), "--salida", str(tmp_path / "entrega" / "inf.html")]) == 0
    assert "<html" in (tmp_path / "entrega" / "inf.html").read_text(encoding="utf-8").lower()


def test_sin_contrasena_no_se_lee_lo_cifrado(tmp_path, con_clave, monkeypatch, capsys):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    monkeypatch.delenv(cifrado.VARIABLE)
    assert main(["auditar", "gestoria-demo.es", "--sin-ia", "--carpeta", str(tmp_path)]) == 2
    assert "AUDITORIA_CLAVE_DATOS" in capsys.readouterr().err


def test_cifrar_lo_que_ya_habia(tmp_path, monkeypatch, capsys):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert not _cifrados(tmp_path)
    assert main(["cifrar", "--carpeta", str(tmp_path)]) == 2  # sin contraseña no hace nada
    monkeypatch.setenv(cifrado.VARIABLE, CLAVE)
    assert main(["cifrar", "--carpeta", str(tmp_path)]) == 0
    assert "Cifrados" in capsys.readouterr().out
    todos = {p for p in tmp_path.rglob("*") if p.is_file() and p.name != ".demo"}
    assert _cifrados(tmp_path) == todos
    assert main(["cifrar", "--carpeta", str(tmp_path)]) == 0
    assert "ya cifrado" in capsys.readouterr().out
    # y todo sigue funcionando
    assert main(["auditar", "gestoria-demo.es", "--sin-ia", "--carpeta", str(tmp_path)]) == 0


def test_web_con_cifrado(tmp_path, catalogo, con_clave):
    pytest.importorskip("fastapi")
    import re

    from fastapi.testclient import TestClient

    from auditoria.web.app import crear_app
    from tests.test_web import PNG, escaneo_falso

    cliente = TestClient(crear_app(tmp_path, escanear=escaneo_falso, catalogo=catalogo))
    cliente.post("/clientes", data={"empresa": "Pyme X", "dominio": "pyme.es", "sector": "Asesoría",
                                    "empleados": "8"})
    enlace = re.search(r'href="(/c/[\w-]+)"', cliente.get("/clientes/pyme.es").text).group(1)
    cliente.post(f"{enlace}/pruebas", data={"control": "COP-03"}, files={"fichero": ("copia.png", PNG)})
    guardado = re.search(r'name="fichero" value="([^"]+)"', cliente.get("/clientes/pyme.es").text).group(1)
    en_disco = tmp_path / "pruebas" / "pyme.es" / guardado
    assert cifrado.esta_cifrado(en_disco.read_bytes())
    r = cliente.get(f"/clientes/pyme.es/pruebas/{guardado}")
    assert r.content == PNG and r.headers["content-type"] == "image/png"
    assert "inline" in r.headers["content-disposition"]
    assert cifrado.esta_cifrado((tmp_path / "pyme.es.sesion.json").read_bytes())
    assert cifrado.esta_cifrado((tmp_path / "portal.json").read_bytes())
    assert cliente.get("/clientes/pyme.es/informe").status_code == 200


def test_web_sin_contrasena_avisa(tmp_path, catalogo, con_clave, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.web.app import crear_app
    from tests.test_web import escaneo_falso

    cliente = TestClient(crear_app(tmp_path, escanear=escaneo_falso, catalogo=catalogo))
    cliente.post("/clientes", data={"empresa": "Pyme X", "dominio": "pyme.es", "sector": "Asesoría",
                                    "empleados": "8"})
    monkeypatch.delenv(cifrado.VARIABLE)
    r = cliente.get("/clientes/pyme.es")
    assert r.status_code == 503 and "AUDITORIA_CLAVE_DATOS" in r.text


def test_m365_crudo_cifrado(tmp_path, con_clave):
    from auditoria.conectores import evidencias_m365 as m

    ruta = m.guardar({"formato": m.FORMATO, "usuarios": ["ana@pyme.es"]}, tmp_path / "x.crudo.json")
    assert b"ana@pyme.es" not in ruta.read_bytes()
    assert m.leer(ruta)["usuarios"] == ["ana@pyme.es"]
    assert json.loads(cifrado.leer_texto(ruta))["formato"] == m.FORMATO
