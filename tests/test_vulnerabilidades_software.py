"""Vulnerabilidades conocidas de los programas instalados (PAR-02 con el recolector)."""

import json

from auditoria import cli
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector import vulnerabilidades_software as vs
from auditoria.recolector.importar import a_evidencias, ficheros_demo, importar, leer
from auditoria.recolector.reglas import evaluar_recolector
from auditoria.recolector.vulnerabilidades_red import FuenteDemo


def test_reconocer_y_version():
    assert vs.version_limpia("6.02.0") == "6.02"
    assert vs.version_limpia("6.0.2 (33403)") == "6.0.2"
    assert vs.version_limpia("") is None
    r = vs.reconocer({"nombre": "WinRAR 6.02 (64 bits)", "version": "6.02.0"})
    assert r["producto"] == "WinRAR" and r["cpes"] == ["rarlab:winrar"]
    assert vs.reconocer({"nombre": "Google Chrome", "version": "147.0"}) is None  # lo revisa PAR-07
    assert vs.reconocer({"nombre": "Adobe Acrobat Reader DC", "version": "23.001.20093"})["producto"] == "Adobe Acrobat Reader"
    assert vs.reconocer({"nombre": "Adobe Acrobat (64-bit)", "version": "24.1"})["producto"] == "Adobe Acrobat"


def test_demo(tmp_path, catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    datos = vs.actualizar(inst, tmp_path, FuenteDemo())
    por_producto = {p["producto"]: p for p in datos["programas"]}
    assert por_producto["WinRAR"]["cves"][0]["id"] == "CVE-2023-38831" and por_producto["WinRAR"]["cves"][0]["kev"]
    assert por_producto["WinRAR"]["equipos"] == ["PORTATIL-COMERCIAL"]
    assert por_producto["Adobe Acrobat Reader"]["total"] == 1
    assert por_producto["AnyDesk"]["total"] == 0
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["PAR-02"].estado == Estado.NO_CUMPLE and "explotada" in h["PAR-02"].detalles[0]

    # el fichero guardado vuelve a entrar en la siguiente instantánea
    otra = Instantanea(dominio="gestoria-demo.es")
    importar(otra, list(ficheros_demo()) + [tmp_path / vs.FICHERO])
    assert otra.obtener("parches/vulnerabilidades-software").datos["reconocidos"] == datos["reconocidos"]


def test_version_corregida(tmp_path, catalogo):
    inst = Instantanea(dominio="x.es")
    from auditoria.instantanea import Evidencia

    inst.agregar(Evidencia(id="recolector/pc/software", fuente="recolector", agente="parches", sujeto="PC",
                           tipo="software_instalado", datos={"software": [{"nombre": "WinRAR 7.01", "version": "7.01.0"}]}))
    datos = vs.actualizar(inst, tmp_path, FuenteDemo())
    assert datos["programas"][0]["total"] == 0
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["PAR-02"].estado == Estado.CUMPLE


def test_cli_demo(tmp_path):
    assert cli.main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    guardado = tmp_path / "recolector" / "gestoria-demo.es" / vs.FICHERO
    assert json.loads(guardado.read_text(encoding="utf-8"))["formato"] == vs.FORMATO
    hallazgos = json.loads((tmp_path / "gestoria-demo.es.recolector.json").read_text(encoding="utf-8"))
    assert any(h["control_id"] == "PAR-02" and h["estado"] == "no_cumple" for h in hallazgos)
