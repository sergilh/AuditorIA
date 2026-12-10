"""Orden guiada `cliente DOMINIO`: hace lo que falta en orden, retoma, y no se salta la seguridad."""

import json

from auditoria import cli
from auditoria.entrevista.entrevistador import Sesion
from auditoria.guiado import Guia, _comillas_ps
from auditoria.perfil import Autorizacion, Perfil


def _alta(base, firmada):
    s = Sesion(empresa="Pyme", ruta=base / "pyme.es.sesion.json")
    s.perfil = Perfil(sector="x", empleados=5, autorizacion=Autorizacion(firmada=firmada)).model_dump()
    s.guardar()


class Registro:
    def __init__(self):
        self.ordenes = []

    def __call__(self, orden):
        self.ordenes.append(orden)
        return 0

    def nombres(self):
        return [o[0] for o in self.ordenes]


def _guia(tmp_path, respuestas, **kw):
    entradas = iter(respuestas)
    salida, ejecutar = [], Registro()
    guia = Guia("pyme.es", tmp_path, ejecutar=ejecutar, preguntar=lambda _: next(entradas),
                mostrar=salida.append, **kw)
    return guia, ejecutar, salida


def test_sin_autorizacion_no_toca_equipos(tmp_path):
    _alta(tmp_path, firmada=False)
    lanzado = []
    guia, ejecutar, salida = _guia(tmp_path, ["n"], es_windows=True,
                                   lanzar_recolector=lambda *a: lanzado.append(a) or 0)
    assert guia.recorrer() == 0
    assert lanzado == []
    assert ejecutar.nombres() == ["escanear", "auditar", "informe"]  # entrevista: dijo que no
    assert "--sin-ia" in ejecutar.ordenes[1]  # sin --ia no se gasta nada
    assert any("no consta autorización firmada" in s for s in salida)
    assert any("Falta la entrevista" in s for s in salida)


def test_recolector_aqui_se_importa_y_se_borra_el_bruto(tmp_path):
    _alta(tmp_path, firmada=True)
    (tmp_path / "recolector" / "windows").mkdir(parents=True)
    (tmp_path / "recolector" / "windows" / "recolector.ps1").write_text("#")
    vistos = {}

    def lanzar(script, salida, red):
        vistos.update(salida=salida, red=red)
        (salida / "auditoria-PC1-20261210-1000.json").write_text("{}")
        return 0

    guia, ejecutar, _ = _guia(tmp_path, ["1", "n"], es_windows=True, lanzar_recolector=lanzar, raiz=tmp_path)
    assert guia.recorrer() == 0
    assert vistos["red"] is True
    importar = next(o for o in ejecutar.ordenes if o[0] == "recolector")
    assert importar[2] == str(vistos["salida"])
    assert not vistos["salida"].exists()  # la copia sin cifrar no se queda en el disco


def test_cancelar_el_aviso_de_windows_no_importa_nada(tmp_path):
    _alta(tmp_path, firmada=True)
    (tmp_path / "recolector" / "windows").mkdir(parents=True)
    (tmp_path / "recolector" / "windows" / "recolector.ps1").write_text("#")
    guia, ejecutar, salida = _guia(tmp_path, ["1", "n"], es_windows=True, lanzar_recolector=lambda *a: 1,
                                   raiz=tmp_path)
    guia.recorrer()
    assert "recolector" not in ejecutar.nombres()
    assert any("administrador" in s for s in salida)


def test_escaneo_reciente_no_se_repite_y_salir_para(tmp_path):
    _alta(tmp_path, firmada=True)
    (tmp_path / "pyme.es.escaneo.json").write_text("[]")
    guia, ejecutar, salida = _guia(tmp_path, ["salir"], es_windows=True)
    assert guia.recorrer() == 1
    assert ejecutar.nombres() == []
    assert any("vuelve a lanzar" in s for s in salida)


def test_ctrl_c_dentro_de_un_paso_para_la_guia(tmp_path):
    _alta(tmp_path, firmada=False)
    entradas = iter([])
    guia = Guia("pyme.es", tmp_path, ejecutar=lambda o: 130, preguntar=lambda _: next(entradas),
                mostrar=lambda _: None)
    assert guia.recorrer() == 1


def test_comillas_de_powershell():
    assert _comillas_ps("C:\\Users\\o'neil\\x") == "'C:\\Users\\o''neil\\x'"


def test_cli_cliente_de_principio_a_fin(tmp_path, monkeypatch, capsys):
    """Alta, escaneo (simulado), comprobaciones, entrevista corta e informe con una sola orden."""
    from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad

    h = Hallazgo(control_id="COR-02", estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                 severidad=Severidad.ALTA, resumen="Sin DMARC", evidencia={"dominio": "pyme.es"})
    monkeypatch.setattr(cli, "escanear_dominio", lambda dominio, ctx, catalogo: [h])
    monkeypatch.setattr(cli, "ResolutorDNS", lambda: None)
    alta = ["Talleres", "8", "Microsoft 365", "n", "s", "n", "s", "n", "n"]  # sin autorización
    respuestas = iter(alta + ["s", "salir"])  # empieza la entrevista y sale enseguida
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    assert cli.main(["cliente", "https://www.Pyme.es/", "--carpeta", str(tmp_path), "--sin-panel"]) == 0
    salida = capsys.readouterr().out
    assert (tmp_path / "pyme.es.html").exists()
    assert "Escaneo externo" in salida and "[x] 6. Informe" in salida
    assert "Solo se pregunta lo que la herramienta no ha podido comprobar" in salida
    assert cli.main(["cliente", "pyme.es", "--carpeta", str(tmp_path), "--estado"]) == 0
    assert "quedan" in capsys.readouterr().out


def test_auditar_rehace_la_instantanea_si_hay_datos_nuevos(tmp_path, capsys):
    import os
    import time

    from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad

    h = Hallazgo(control_id="COR-02", estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                 severidad=Severidad.ALTA, resumen="Sin DMARC", evidencia={"dominio": "pyme.es"})
    escaneo = tmp_path / "pyme.es.escaneo.json"
    escaneo.write_text(json.dumps([h.model_dump(mode="json")]))
    assert cli.main(["auditar", "pyme.es", "--carpeta", str(tmp_path), "--sin-ia"]) == 0
    assert "se rehace" not in capsys.readouterr().out
    assert cli.main(["auditar", "pyme.es", "--carpeta", str(tmp_path), "--sin-ia"]) == 0
    assert "se rehace" not in capsys.readouterr().out
    futuro = time.time() + 60
    os.utime(escaneo, (futuro, futuro))
    assert cli.main(["auditar", "pyme.es", "--carpeta", str(tmp_path), "--sin-ia"]) == 0
    assert "se rehace" in capsys.readouterr().out


def test_clave_guardada_en_windows_se_usa_si_no_hay_variable(tmp_path, monkeypatch):
    """Simula DPAPI (que solo existe en Windows; el CI de Windows la prueba de verdad)."""
    from auditoria import cifrado

    monkeypatch.delenv(cifrado.VARIABLE, raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(cifrado, "_ES_WINDOWS", True)
    monkeypatch.setattr(cifrado, "_dpapi", lambda datos, proteger: datos[::-1])
    cifrado._contrasena_guardada.cache_clear()
    try:
        assert cifrado.origen() is None and not cifrado.activo()
        cifrado.guardar_en_windows("una-contraseña-larga")
        assert (tmp_path / "AuditorIA" / "clave-datos.dpapi").read_bytes() != "una-contraseña-larga".encode()
        assert cifrado.origen() == "windows" and cifrado.activo()
        ruta = tmp_path / "x.json"
        cifrado.escribir_texto(ruta, "secreto")
        assert cifrado.esta_cifrado(ruta.read_bytes()) and cifrado.leer_texto(ruta) == "secreto"
        monkeypatch.setenv(cifrado.VARIABLE, "otra-contraseña-larga")
        assert cifrado.origen() == "variable"  # la variable manda
        monkeypatch.delenv(cifrado.VARIABLE)
        assert cifrado.quitar_de_windows() and cifrado.origen() is None
    finally:
        cifrado._contrasena_guardada.cache_clear()
