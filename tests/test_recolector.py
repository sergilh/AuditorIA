import json

import pytest

from auditoria.cli import main
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import (ErrorRecolector, equipos_de, ficheros_demo, importar, leer,
                                           normalizar)
from auditoria.recolector.reglas import evaluar_recolector


@pytest.fixture
def demo():
    inst = Instantanea(dominio="gestoria-demo.es")
    importar(inst, ficheros_demo(), demostracion=True)
    return inst


def _demo(nombre):
    return json.loads(next(p for p in ficheros_demo() if nombre in p.name).read_text(encoding="utf-8"))


def test_leer_rechaza_ficheros_ajenos(tmp_path):
    otro = tmp_path / "x.json"
    otro.write_text('{"hola": 1}', encoding="utf-8")
    with pytest.raises(ErrorRecolector):
        leer(otro)
    roto = tmp_path / "y.json"
    roto.write_text("{", encoding="utf-8")
    with pytest.raises(ErrorRecolector):
        leer(roto)


def test_leer_utf16_de_powershell(tmp_path):
    f = tmp_path / "pc.json"
    f.write_bytes(json.dumps(_demo("pc-recepcion")).encode("utf-16"))
    assert leer(f)["equipo"]["nombre"] == "PC-RECEPCION"


def test_normalizar_windows():
    inst = Instantanea(dominio="x.es")
    pc = normalizar(_demo("pc-recepcion"), inst)
    assert (pc.so, pc.soportado, pc.cifrado_ok, pc.cortafuegos_ok) == ("windows", False, False, False)
    assert pc.bloqueo_segundos is None and pc.bloqueo_conocido
    assert len(pc.administradores) == 1 and pc.administradores[0].startswith("usuario-")
    assert "Escritorio remoto activo sin NLA" in pc.servicios_riesgo
    gerencia = normalizar(_demo("portatil-gerencia"), inst)
    assert gerencia.soportado and gerencia.cifrado_ok and gerencia.macros == "directiva"
    assert gerencia.administradores == [] and gerencia.bloqueo_segundos == 600
    comercial = normalizar(_demo("portatil-comercial"), inst)
    assert comercial.antivirus_ok is False and comercial.bloqueo_segundos == 1200


def test_powershell_lista_de_un_elemento():
    """ConvertTo-Json convierte listas de un elemento en objetos sueltos."""
    datos = _demo("portatil-comercial")
    datos["cifrado"] = datos["cifrado"][0]
    datos["antivirus"]["productos"] = datos["antivirus"]["productos"][0]
    e = normalizar(datos, Instantanea(dominio="x.es"))
    assert e.cifrado_ok is False and e.antivirus_ok is False


def test_normalizar_mac():
    mac = normalizar(_demo("macbook"), Instantanea(dominio="x.es"))
    assert (mac.so, mac.soportado, mac.cifrado_ok, mac.cortafuegos_ok) == ("macos", True, True, False)
    assert mac.bloqueo_segundos == 300
    assert mac.dias_ultimo_parche == 5  # 2-12-2026 → 7-12-2026
    assert "Compartir pantalla activo" in mac.servicios_riesgo
    viejo = _demo("macbook")
    viejo["sistema"]["version"] = "14.7"
    assert normalizar(viejo, Instantanea(dominio="x.es")).soportado is False


def test_evidencias_sin_nombres_de_usuario(demo):
    texto = json.dumps(demo.para_agentes(), ensure_ascii=False)
    for nombre in ("recepcion\\\\", "laura.antigua", "becario2024", '"diseno"'):
        assert nombre not in texto
    assert "seudonimos" not in demo.para_agentes()
    assert demo.revelar(demo.seudonimo("laura.antigua")) == "laura.antigua"
    assert demo.obtener("recolector/servidor/directorio").agente == "identidad"
    assert demo.obtener("recolector/servidor/red").agente == "red"
    assert len(equipos_de(demo)) == 5


def test_reglas_demo(demo, catalogo):
    h = {x.control_id: x for x in evaluar_recolector(demo, catalogo)}
    assert h["PAR-03"].estado == Estado.NO_CUMPLE
    assert h["PRO-03"].estado == Estado.PARCIAL and "PORTATIL-COMERCIAL" in h["PRO-03"].detalles[0]
    assert h["CON-03"].estado == Estado.NO_CUMPLE
    assert h["ACC-02"].estado == Estado.NO_CUMPLE and "laura.antigua" in h["ACC-02"].detalles[0]
    assert "recepcion" in " ".join(h["PRO-05"].evidencia["usuarios_admin"]).lower()
    for x in h.values():
        assert x.evidencia["citas"] and not demo.citas_invalidas(x.evidencia["citas"])


def test_cli_recolector_demo_e_informe(tmp_path, capsys):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert (tmp_path / "gestoria-demo.es.recolector.json").exists()
    inst = Instantanea.cargar(tmp_path / "gestoria-demo.es.instantanea.json")
    assert inst.recogidas[0].demostracion
    assert main(["informe", "--recolector", str(tmp_path / "gestoria-demo.es.recolector.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "inf.md")]) == 0
    assert "PORTATIL-COMERCIAL" in (tmp_path / "inf.md").read_text(encoding="utf-8")


def test_cli_recolector_ficheros_reales(tmp_path):
    origen = tmp_path / "usb"
    origen.mkdir()
    (origen / "auditoria-mac.json").write_text(json.dumps(_demo("macbook")), encoding="utf-8")
    carpeta = tmp_path / "informes"
    assert main(["recolector", "cliente.es", str(origen), "--carpeta", str(carpeta)]) == 0
    inst = Instantanea.cargar(carpeta / "cliente.es.instantanea.json")
    assert not inst.recogidas[0].demostracion and len(equipos_de(inst)) == 1
    malo = tmp_path / "malo.json"
    malo.write_text("{}", encoding="utf-8")
    assert main(["recolector", "cliente.es", str(malo), "--carpeta", str(carpeta)]) == 2


def test_tareas_de_windows_no_cuentan_como_copias():
    datos = _demo("pc-recepcion")
    datos["copias"]["tareas_programadas"] = [{"nombre": "RegIdleBackup", "ruta": "\\Microsoft\\Windows\\Registry\\",
                                              "estado": "Ready"}]
    assert normalizar(datos, Instantanea(dominio="x.es")).copias == []
