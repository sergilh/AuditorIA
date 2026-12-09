from auditoria.cli import main
from auditoria.instantanea import AGENTES, Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.ia import detectar
from auditoria.recolector.importar import a_evidencias, equipos_de, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector


def test_area_y_agente(catalogo):
    ia = [c for c in catalogo.values() if c.area == "ia"]
    assert [c.id for c in ia] == [f"IA-{i:02d}" for i in range(1, 13)]
    assert AGENTES["ia"][1] == ["ia"]
    assert "50" in catalogo["IA-06"].referencias.ai_act and "4" in catalogo["IA-04"].referencias.ai_act
    assert not catalogo["IA-02"].critico and catalogo["IA-02"].severidad_si_falla.value == "alta"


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
    assert "ChatGPT" in " ".join(h["IA-01"].detalles) and "webs de IA" in h["IA-01"].detalles[-1]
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


# ---------- IA-07: apps de IA conectadas a Microsoft 365 y Google

def test_apps_ia_en_la_demo_de_m365_y_google(catalogo):
    from auditoria.conectores.demo import ClienteGoogleDemo, ClienteGraphDemo
    from auditoria.conectores.m365 import evaluar_m365
    from auditoria.conectores.workspace import evaluar_workspace

    m = {h.control_id: h for h in evaluar_m365(ClienteGraphDemo(), catalogo)[0]}["IA-07"]
    assert m.estado == Estado.NO_CUMPLE and "2 aplicaciones de IA" in m.resumen
    texto = " ".join(m.detalles)
    assert "Otter.ai (autorizada por 2 personas" in texto and "correo" in texto
    assert "Copilot" not in texto and "Gestor de clientes" not in texto  # Microsoft y apps que no son de IA, fuera
    assert "cualquier empleado puede autorizar" in texto
    g = {h.control_id: h for h in evaluar_workspace(ClienteGoogleDemo(), catalogo)[0]}["IA-07"]
    assert g.estado == Estado.PARCIAL and "Fireflies" in g.detalles[0] and "Zoom" not in " ".join(g.detalles)


def test_evaluar_apps_ia():
    from auditoria.conectores.apps_ia import AppIA, accesos, evaluar

    assert accesos(["Mail.Read", "Mail.Send", "Files.Read.All", "User.Read", "offline_access"]) == [
        "enviar correo", "correo", "archivos"]
    otter = AppIA("Otter.ai", usuarios=1, permisos=["Calendars.Read"])
    assert evaluar([otter], "verificados", "Microsoft 365").estado == Estado.PARCIAL
    assert evaluar([otter], "todos", "Microsoft 365").estado == Estado.NO_CUMPLE
    assert evaluar([AppIA("DeepSeek", toda_la_empresa=True, permisos=["Mail.Read"])], "ninguno", "M").estado \
        == Estado.NO_CUMPLE
    assert evaluar([AppIA("Read AI", toda_la_empresa=True, permisos=["Mail.Read"])], "ninguno", "M").estado \
        == Estado.PARCIAL
    assert evaluar([AppIA("Grammarly", usuarios=3, permisos=["User.Read"])], "ninguno", "M").estado == Estado.CUMPLE
    assert evaluar([], "todos", "M").estado == Estado.PARCIAL
    assert evaluar([], "ninguno", "M").estado == Estado.CUMPLE


def test_extensiones_de_ia(catalogo):
    from auditoria.recolector.ia import detectar_extensiones

    ext = [{"navegador": "Chrome", "nombre": "Monica - Your ChatGPT AI Assistant", "todas_las_webs": True},
           {"navegador": "Edge", "nombre": "uBlock Origin", "todas_las_webs": True},
           {"navegador": "Chrome", "nombre": "DeepSeek AI Chat", "todas_las_webs": False}]
    d = {x["herramienta"]: x for x in detectar_extensiones(ext)}
    assert set(d) == {"Monica - Your ChatGPT AI Assistant", "DeepSeek AI Chat"}
    assert d["Monica - Your ChatGPT AI Assistant"]["tipo"] == "extension" and d["DeepSeek AI Chat"]["tipo"] == "sin_garantias"

    h = {x.control_id: x for x in evaluar_recolector(_inst(ficheros_demo()), catalogo)}["IA-01"]
    texto = " ".join(h.detalles)
    assert "Monica" in texto and "puede leer todas las webs" in texto and "Google Docs Offline" not in texto
    assert h.detalles[0].startswith("Las extensiones que leen todas las webs")


def test_recolector_lee_extensiones_sin_datos_de_navegacion():
    from pathlib import Path

    texto = (Path(__file__).parents[1] / "recolector" / "windows" / "recolector.ps1").read_text(encoding="utf-8-sig")
    bloque = texto.split("# --- Extensiones del navegador")[1].split("# --- Copias de seguridad")[0]
    assert "manifest.json" in bloque
    for prohibido in ("History", "Login Data", "Cookies", "Bookmarks", "Web Data"):
        assert prohibido not in bloque


def test_plantilla_de_normas_de_ia(tmp_path, catalogo):
    from datetime import date

    from auditoria.documentos import normas_ia
    from auditoria.evidencias.politicas import cargar_modelos

    md = normas_ia("pyme.es", "Pyme X", [("ChatGPT", "En la nube")], date(2026, 12, 9))
    assert "Pyme X" in md and "| ChatGPT | En la nube | [Sí / No] |" in md and "09/12/2027" in md
    # cubre los temas del modelo con el que se revisa IA-03
    for tema in ("Herramientas permitidas", "nunca se meten", "revisa siempre", "Automatizaciones", "Transparencia",
                 "Formación", "Si algo sale mal", "Aceptación"):
        assert tema in md
    assert len(cargar_modelos(catalogo)["uso_ia"].puntos) == 8

    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert main(["documento", "normas-ia", "gestoria-demo.es", "--carpeta", str(tmp_path)]) == 0
    texto = (tmp_path / "gestoria-demo.es.normas-ia.md").read_text(encoding="utf-8")
    assert "| DeepSeek | Proveedor sin garantías de protección de datos en la UE |" in texto
    assert "Monica" in texto and "PORTATIL" not in texto  # sin nombres de equipos


def test_web_normas_ia(tmp_path, catalogo):
    import pytest

    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from auditoria.web.app import crear_app

    cliente = TestClient(crear_app(tmp_path, escanear=lambda d: [], catalogo=catalogo))
    cliente.post("/clientes", data={"empresa": "Pyme X", "dominio": "pyme.es", "sector": "Asesoría", "empleados": "8"})
    assert "/documento/normas-ia" in cliente.get("/clientes/pyme.es").text
    r = cliente.get("/clientes/pyme.es/documento/normas-ia")
    assert r.status_code == 200 and "Normas de uso de la inteligencia artificial" in r.text


def test_copilot_con_microsoft_365(catalogo):
    from auditoria.conectores import evidencias_m365
    from auditoria.conectores.demo import ClienteGraphDemo
    from auditoria.modelos import Estado

    crudo = evidencias_m365.recoger(ClienteGraphDemo("premium"))
    h = {x.control_id: x for x in evidencias_m365.evaluar_crudo(crudo, catalogo)}["IA-11"]
    assert h.estado == Estado.PARCIAL and "3 usuarios" in h.resumen
    assert any("cualquiera" in d for d in h.detalles)  # la demo permite enlaces abiertos
    crudo["licencias"] = [{"skuPartNumber": "SPB", "consumedUnits": 10},
                          {"skuPartNumber": "Microsoft_365_Copilot", "consumedUnits": 0}]
    assert evidencias_m365.copilot(crudo).estado == Estado.NO_APLICA  # comprada pero sin asignar
    crudo["licencias"] = None
    assert evidencias_m365.copilot(crudo) is None  # sin permiso: no se inventa nada


def test_detecta_navegadores_y_asistentes_de_ia():
    from auditoria.recolector.ia import detectar

    nombres = {d["herramienta"] for d in detectar([{"nombre": "Comet"}, {"nombre": "Microsoft Copilot"},
                                                   {"nombre": "Comet Backup"}, {"nombre": "Notion"}])}
    assert nombres == {"Comet (Perplexity)", "Microsoft Copilot"}
    assert detectar([{"nombre": "Comet Backup"}]) == []  # otro programa con el mismo nombre
