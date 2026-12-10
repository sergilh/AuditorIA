"""Registro de accesos encadenado y borrado automático tras la entrega."""

import json
from datetime import date, timedelta

import pytest

from auditoria import cifrado, conservacion, registro
from auditoria.cli import main
from auditoria.entrevista.entrevistador import Sesion
from auditoria.web.almacen import AlmacenLocal


def test_registro_detecta_cambios_y_borrados(tmp_path):
    for i in range(4):
        registro.registrar(tmp_path, f"orden: {i}", "pyme.es")
    assert registro.verificar(tmp_path)[0]
    fichero = registro.ruta(tmp_path)
    lineas = fichero.read_text().splitlines()

    cambiada = json.loads(lineas[1]); cambiada["usuario"] = "otro"
    fichero.write_text("\n".join([lineas[0], json.dumps(cambiada), *lineas[2:]]) + "\n")
    ok, texto = registro.verificar(tmp_path)
    assert not ok and "Línea 2" in texto

    fichero.write_text("\n".join([lineas[0], *lineas[2:]]) + "\n")  # quitar una entrada
    assert not registro.verificar(tmp_path)[0]


def test_registro_con_clave_cifrado_y_sellado(tmp_path, monkeypatch):
    monkeypatch.setenv(cifrado.VARIABLE, "contraseña-de-prueba-larga")
    registro.registrar(tmp_path, "orden: informe", "pyme.es")
    registro.registrar(tmp_path, "orden: web", "pyme.es")
    texto = registro.ruta(tmp_path).read_text()
    assert "pyme.es" not in texto and registro.verificar(tmp_path)[0]
    assert all(x["con_clave"] for x in registro.leer(tmp_path))
    monkeypatch.setenv(cifrado.VARIABLE, "otra-contraseña-distinta")
    assert not registro.verificar(tmp_path)[0]  # sin la contraseña buena no se puede leer ni rehacer


def test_las_ordenes_quedan_registradas(tmp_path, capsys):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert main(["registro", "--carpeta", str(tmp_path)]) == 0
    salida = capsys.readouterr().out
    assert "orden: recolector" in salida and "gestoria-demo.es" in salida and "OK  Correcto" in salida


def _cliente_entregado(base, dominio, hace_dias):
    s = Sesion(empresa="Pyme", ruta=base / f"{dominio}.sesion.json")
    fecha = (date.today() - timedelta(days=hace_dias)).isoformat() + "T10:00:00+00:00"
    s.revision = {"ajustes": {}, "firma": {"consultor": "Sergi", "fecha": fecha, "huella": "x"}}
    s.guardar()
    for sufijo in ("html", "md", "resumen.html", "hallazgos.json", "instantanea.json", "recolector.json",
                   "m365.crudo.json", "fichas.json"):
        (base / f"{dominio}.{sufijo}").write_text("{}")
    (base / "recolector" / dominio).mkdir(parents=True)
    (base / "recolector" / dominio / "auditoria-PC1.json").write_text("{}")


def test_borrado_automatico_tras_la_entrega(tmp_path, capsys):
    _cliente_entregado(tmp_path, "viejo.es", 40)
    _cliente_entregado(tmp_path, "nuevo.es", 5)
    assert main(["conservacion", "--carpeta", str(tmp_path)]) == 0
    assert "viejo.es" in capsys.readouterr().out and (tmp_path / "viejo.es.instantanea.json").exists()  # solo enseña
    assert conservacion.aplicar(tmp_path) == 1
    quedan = sorted(p.name for p in tmp_path.glob("viejo.es.*"))
    assert quedan == ["viejo.es.hallazgos.json", "viejo.es.html", "viejo.es.md", "viejo.es.purgado.json",
                      "viejo.es.resumen.html", "viejo.es.sesion.json"]
    assert not (tmp_path / "recolector" / "viejo.es").exists()
    assert (tmp_path / "nuevo.es.instantanea.json").exists()  # aún en plazo
    assert any("borrado automático" in x["accion"] for x in registro.leer(tmp_path))
    # El informe entregado no se rehace sin datos.
    assert main(["informe", "viejo.es", "--carpeta", str(tmp_path)]) == 2
    assert (tmp_path / "viejo.es.html").read_text() == "{}"


def test_sin_firma_no_se_borra_nada(tmp_path):
    s = Sesion(empresa="Pyme", ruta=tmp_path / "pyme.es.sesion.json")
    s.guardar()
    (tmp_path / "pyme.es.instantanea.json").write_text("{}")
    assert conservacion.caducados(AlmacenLocal(tmp_path), hoy=date.today() + timedelta(days=900)) == []
