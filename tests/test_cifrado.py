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

    from auditoria import registro

    legibles = [p for p in tmp_path.rglob("*") if p.is_file() and p.name not in (".demo", registro.NOMBRE)
                and not cifrado.esta_cifrado(p.read_bytes())]
    assert legibles == []
    # El registro de accesos va cifrado línea a línea (para poder seguir añadiendo) y su cadena es correcta.
    lineas = (tmp_path / registro.NOMBRE).read_text().splitlines()
    assert lineas and all(x.startswith("C:") for x in lineas)
    assert registro.verificar(tmp_path)[0]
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
    from test_web import PNG, escaneo_falso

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
    from test_web import escaneo_falso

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


# ---------- resultado de la sonda cifrado con la clave pública del consultor

def _zip_de_sonda(tmp_path):
    import zipfile

    from auditoria.recolector.importar import ficheros_demo

    ruta = tmp_path / "sonda-PC-20261209-1000.zip"
    with zipfile.ZipFile(ruta, "w") as z:
        for f in ficheros_demo():
            if f.name.startswith("auditoria-"):
                z.write(f, f.name)
    return ruta


def test_claves_y_paquete_de_la_sonda(tmp_path, con_clave, monkeypatch, capsys):
    from cryptography.hazmat.primitives import serialization

    from auditoria.recolector import paquete
    from auditoria.recolector.importar import extraer_zip

    informes = tmp_path / "informes"
    assert main(["claves", "--carpeta", str(informes)]) == 0
    privada = informes / "claves" / paquete.PRIVADA
    publica_xml = (informes / "claves" / paquete.PUBLICA).read_text(encoding="utf-8")
    assert publica_xml.startswith("<RSAKeyValue><Modulus>") and "PRIVATE" not in publica_xml
    assert cifrado.esta_cifrado(privada.read_bytes())
    assert main(["claves", "--carpeta", str(informes)]) == 2  # no pisa unas claves que ya existen
    assert "--reemplazar" in capsys.readouterr().err

    clave = serialization.load_pem_private_key(cifrado.leer_bytes(privada), CLAVE.encode())
    zip_ = _zip_de_sonda(tmp_path)
    paquete_ruta = tmp_path / (zip_.name + ".cifrado")
    paquete_ruta.write_bytes(paquete.cifrar_paquete(zip_.read_bytes(), clave.public_key()))
    zip_.unlink()
    assert b"PORTATIL" not in paquete_ruta.read_bytes()

    extraidos = extraer_zip(paquete_ruta, tmp_path / "x", informes)
    assert any(p.name.startswith("auditoria-") for p in extraidos)

    # alterado: se rechaza
    malo = tmp_path / "malo.zip.cifrado"
    datos = bytearray(paquete_ruta.read_bytes())
    datos[len(datos) // 2] ^= 1
    malo.write_bytes(bytes(datos))
    from auditoria.recolector.importar import ErrorRecolector
    with pytest.raises(ErrorRecolector, match="modificado|dañado"):
        extraer_zip(malo, tmp_path / "y", informes)
    # sin contraseña no se abre
    monkeypatch.delenv(cifrado.VARIABLE)
    with pytest.raises(ErrorRecolector, match=cifrado.VARIABLE):
        extraer_zip(paquete_ruta, tmp_path / "z", informes)


def test_cli_recolector_con_paquete_cifrado(tmp_path, con_clave):
    from cryptography.hazmat.primitives import serialization

    from auditoria.recolector import paquete

    informes = tmp_path / "informes"
    paquete.generar(informes)
    clave = serialization.load_pem_private_key(
        cifrado.leer_bytes(informes / "claves" / paquete.PRIVADA), CLAVE.encode())
    zip_ = _zip_de_sonda(tmp_path)
    origen = tmp_path / "usb"
    origen.mkdir()
    (origen / (zip_.name + ".cifrado")).write_bytes(paquete.cifrar_paquete(zip_.read_bytes(), clave.public_key()))
    assert main(["recolector", "cliente.es", str(origen), "--carpeta", str(informes), "--sin-vulnerabilidades"]) == 0
    assert Instantanea.cargar(informes / "cliente.es.instantanea.json").evidencias


def test_otra_clave_no_abre_el_paquete(tmp_path, con_clave):
    from cryptography.hazmat.primitives.asymmetric import rsa

    from auditoria.recolector import paquete

    paquete.generar(tmp_path)
    ajena = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    datos = paquete.cifrar_paquete(b"zip", ajena)
    with pytest.raises(paquete.ErrorPaquete, match="otra clave"):
        paquete.descifrar_paquete(datos, tmp_path)


def test_la_sonda_cifra_con_el_mismo_formato():
    """La sonda (PowerShell) y paquete.py tienen que coincidir en el formato."""
    from pathlib import Path

    from auditoria.recolector import paquete

    texto = (Path(__file__).parents[1] / "recolector" / "windows" / "sonda.ps1").read_text(encoding="utf-8-sig")
    assert paquete.MAGIA.decode().strip() in texto
    assert "$rsa.Encrypt($secreto, $true)" in texto  # OAEP
    assert "HMACSHA256" in texto and "CipherMode]::CBC" in texto
    assert "Remove-Item -LiteralPath $zip" in texto  # no deja el .zip sin cifrar
