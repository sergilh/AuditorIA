from auditoria.cli import main
from auditoria.instantanea import AGENTES, Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.ia import detectar
from auditoria.recolector.importar import a_evidencias, equipos_de, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector


def test_area_y_agente(catalogo):
    ia = [c for c in catalogo.values() if c.area == "ia"]
    assert [c.id for c in ia] == [f"IA-0{i}" for i in range(1, 7)]
    assert AGENTES["ia"][1] == ["ia"]
    assert "50" in catalogo["IA-06"].referencias.ai_act and "4" in catalogo["IA-04"].referencias.ai_act
    assert catalogo["IA-02"].critico


def test_detectar():
    sw = [{"nombre": "ChatGPT", "version": "1"}, {"nombre": "DeepSeek"}, {"nombre": "Ollama version 0.6"},
          {"nombre": "Microsoft Office"}, {"nombre": "Claude"}, {"nombre": "Claude Monet Wallpapers"}]
    encontradas = {h["herramienta"]: h["tipo"] for h in detectar(sw)}
    assert encontradas == {"ChatGPT": "nube", "DeepSeek": "sin_garantias", "Ollama": "local", "Claude": "nube"}
    assert detectar(None) == []


def _inst(ficheros):
    inst = Instantanea(dominio="x.es", empresa="X")
    for f in ficheros:
        a_evidencias(inst, leer(f))
    return inst


def test_reglas_con_la_demo(catalogo):
    inst = _inst(ficheros_demo())
    assert any(e.agente == "ia" and e.tipo == "equipo_ia" for e in inst.evidencias)
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["IA-01"].estado == Estado.PARCIAL
    assert "ChatGPT" in " ".join(h["IA-01"].detalles) and "navegador" in h["IA-01"].detalles[-1]
    assert h["IA-02"].estado == Estado.NO_CUMPLE and "DeepSeek" in h["IA-02"].resumen


def test_sin_herramientas_no_se_concluye(catalogo):
    inst = _inst([f for f in ficheros_demo() if "servidor" in f.name])
    assert all(e["ia"] == [] for e in equipos_de(inst))
    ids = {x.control_id for x in evaluar_recolector(inst, catalogo)}
    assert "IA-01" not in ids and "IA-02" not in ids


def test_una_sola_herramienta_en_singular(catalogo):
    from auditoria.recolector.reglas import herramientas_ia

    r = herramientas_ia([{"nombre": "PC-1", "ia": [{"herramienta": "ChatGPT", "tipo": "nube"}]}], None)
    assert r.resumen.startswith("Hay 1 herramienta de IA instalada en 1 equipo") and "está aprobada" in r.resumen


def test_informe_con_area_ia(tmp_path):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert main(["informe", "--recolector", str(tmp_path / "gestoria-demo.es.recolector.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "inf.md")]) == 0
    texto = (tmp_path / "inf.md").read_text(encoding="utf-8")
    assert "IA-02" in texto and "Reglamento europeo de IA" in texto and "Fuga de datos o daño por uso de IA" in texto
