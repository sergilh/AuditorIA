import json
import zipfile
from types import SimpleNamespace

import pytest

from auditoria import cli
from auditoria.entrevista.entrevistador import Sesion
from auditoria.entrevista.modelo import ModeloClaude
from auditoria.evidencias.evaluador import Veredicto, aplicar_veredicto, revisar_a_mano, revisar_con_ia
from auditoria.evidencias.lector import ErrorPrueba, leer_prueba
from auditoria.evidencias.politicas import (Revision, aplicar_revision, cargar_modelos, estado_revision,
                                            revisar_politica_con_ia)
from auditoria.modelos import Estado, Respaldo

PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                    "1f15c4890000000d49444154789c6300010000000500010d0a2db40000000049454e44ae426082")


class ModeloFalso:
    def __init__(self, datos):
        self.datos = datos
        self.llamadas = []

    def json(self, sistema, mensajes, esquema, esfuerzo="low"):
        self.llamadas.append((sistema, mensajes, esquema, esfuerzo))
        return self.datos


def sesion_con_declaracion(tmp_path, control="COP-03", estado="parcial"):
    sesion = Sesion(empresa="Pyme", ruta=tmp_path / "s.json")
    sesion.controles[control] = {"transcripcion": [], "hallazgo": {
        "control_id": control, "estado": estado, "respaldo": "declarado", "severidad": "media",
        "resumen": "Dice que lo probaron", "detalles": [], "evidencia": {}}}
    sesion.guardar()
    return sesion


def docx(ruta, parrafos):
    cuerpo = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in parrafos)
    with zipfile.ZipFile(ruta, "w") as z:
        z.writestr("word/document.xml", f'<w:document xmlns:w="x"><w:body>{cuerpo}</w:body></w:document>')
    return ruta


# ---------- lector

def test_lector_imagen_pdf_docx_texto(tmp_path):
    (tmp_path / "c.png").write_bytes(PNG)
    p = leer_prueba(tmp_path / "c.png")
    assert p.bloque["type"] == "image" and p.bloque["source"]["media_type"] == "image/png" and len(p.sha256) == 64
    (tmp_path / "d.pdf").write_bytes(b"%PDF-1.4 prueba")
    assert leer_prueba(tmp_path / "d.pdf").bloque["source"]["media_type"] == "application/pdf"
    w = leer_prueba(docx(tmp_path / "n.docx", ["Normas &amp; uso", "Bloquear la sesión"]))
    assert w.bloque["source"]["type"] == "text" and "Normas & uso\nBloquear" in w.texto
    (tmp_path / "x.exe").write_bytes(b"MZ")
    with pytest.raises(ErrorPrueba):
        leer_prueba(tmp_path / "x.exe")
    with pytest.raises(ErrorPrueba):
        leer_prueba(tmp_path / "no.png")


# ---------- pruebas por control

def test_prueba_concluyente_pasa_a_verificado(catalogo, tmp_path):
    sesion = sesion_con_declaracion(tmp_path)
    (tmp_path / "r.png").write_bytes(PNG)
    prueba = leer_prueba(tmp_path / "r.png")
    modelo = ModeloFalso({"pertinente": True, "estado": "cumple", "observado": "Restauración del 03/11/2026, 42 min",
                          "motivo": "Restauración documentada hace un mes.", "alertas": []})
    veredicto = revisar_con_ia(modelo, catalogo["COP-03"], prueba)
    _, mensajes, esquema, esfuerzo = modelo.llamadas[0]
    assert mensajes[0]["content"][1]["type"] == "image" and esfuerzo == "medium"
    assert "COP-03" in mensajes[0]["content"][0]["text"] and esquema["required"]
    assert aplicar_veredicto(sesion, catalogo["COP-03"], prueba, veredicto, "IA") == Estado.CUMPLE
    guardada = Sesion.abrir(tmp_path / "s.json", "")
    h = guardada.hallazgos()[0]
    assert h.respaldo == Respaldo.VERIFICADO and h.estado == Estado.CUMPLE
    assert any("Pendiente de confirmar" in d for d in h.detalles) and any("Antes: parcial" in d for d in h.detalles)
    assert guardada.controles["COP-03"]["pruebas"][0]["sha256"] == prueba.sha256
    assert "data" not in json.dumps(guardada.controles)  # el fichero no se copia en la sesión


def test_prueba_con_alertas_no_pasa_de_parcial(catalogo, tmp_path):
    sesion = sesion_con_declaracion(tmp_path, "MFA-01")
    (tmp_path / "m.png").write_bytes(PNG)
    v = Veredicto(pertinente=True, estado="cumple", observado="Informe de MFA", motivo="Todos con MFA",
                  alertas=["La captura no tiene fecha"])
    estado = aplicar_veredicto(sesion, catalogo["MFA-01"], leer_prueba(tmp_path / "m.png"), v, "IA")
    assert estado == Estado.PARCIAL


def test_prueba_no_pertinente_no_cambia_nada(catalogo, tmp_path):
    sesion = sesion_con_declaracion(tmp_path)
    (tmp_path / "f.png").write_bytes(PNG)
    v = Veredicto(pertinente=False, estado="no_concluyente", observado="Una factura", motivo="", alertas=[])
    assert aplicar_veredicto(sesion, catalogo["COP-03"], leer_prueba(tmp_path / "f.png"), v, "IA") == Estado.PARCIAL
    assert sesion.hallazgos()[0].respaldo == Respaldo.DECLARADO
    assert len(sesion.controles["COP-03"]["pruebas"]) == 1


def test_revision_a_mano(catalogo, tmp_path):
    (tmp_path / "r.png").write_bytes(PNG)
    respuestas = iter(["7", "2", "Restauración de 2024"])
    salida = []
    v = revisar_a_mano(catalogo["COP-03"], leer_prueba(tmp_path / "r.png"), lambda _: next(respuestas), salida.append)
    assert v.estado == "parcial" and v.observado == "Restauración de 2024" and "Escribe 1, 2, 3 o 0." in salida


def test_modelo_claude_json_envia_esquema(catalogo):
    respuesta = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text='{"a": 1}')])
    kwargs = {}
    cliente = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(
        create=lambda **k: kwargs.update(k) or respuesta)))
    esquema = {"type": "object"}
    assert ModeloClaude(cliente=cliente).json("s", [], esquema, esfuerzo="medium") == {"a": 1}
    assert kwargs["output_config"] == {"effort": "medium", "format": {"type": "json_schema", "schema": esquema}}


# ---------- documentos

def test_modelos_de_politicas(catalogo):
    modelos = cargar_modelos(catalogo)
    assert {m.control for m in modelos.values()} == {"GOB-02", "GOB-04", "CON-03", "INC-02", "PRV-02", "DAT-01",
                                                         "IA-03", "DAT-06", "DAT-07", "LEG-04", "LEG-05"}
    assert len(modelos["encargado"].puntos) == 9  # art. 28.3 RGPD: objeto + letras a-h


def test_estado_de_la_revision(catalogo):
    m = cargar_modelos(catalogo)["contrasenas"]
    todos = [{"id": p.id, "estado": "presente"} for p in m.puntos]
    assert estado_revision(m, Revision(puntos=todos))[0] == Estado.CUMPLE
    assert estado_revision(m, Revision(puntos=todos, plantilla_sin_adaptar=True))[0] == Estado.PARCIAL
    cinco = todos[:5]  # 5 de 7 presentes, 2 sin mencionar = ausentes
    estado, faltan, _ = estado_revision(m, Revision(puntos=cinco))
    assert estado == Estado.PARCIAL and len(faltan) == 2
    assert estado_revision(m, Revision(puntos=todos[:2]))[0] == Estado.NO_CUMPLE


def test_revision_de_politica_con_ia(catalogo, tmp_path):
    m = cargar_modelos(catalogo)["teletrabajo"]
    prueba = leer_prueba(docx(tmp_path / "t.docx", ["Normas de teletrabajo", "Usar la VPN"]))
    datos = {"puntos": [{"id": p.id, "estado": "presente", "cita": "..."} for p in m.puntos[:6]]
             + [{"id": "perdida", "estado": "incompleto", "cita": "avisar"}],
             "plantilla_sin_adaptar": False, "fecha_documento": "2026-03-01", "observaciones": ""}
    modelo = ModeloFalso(datos)
    revision = revisar_politica_con_ia(modelo, m, prueba)
    esquema = modelo.llamadas[0][2]
    assert "aceptacion" in esquema["properties"]["puntos"]["items"]["properties"]["id"]["enum"]
    sesion = Sesion(empresa="P", ruta=tmp_path / "s.json")
    estado = aplicar_revision(sesion, catalogo["GOB-04"], m, prueba, revision, "IA")
    h = sesion.hallazgos()[0]
    assert estado == Estado.PARCIAL and h.respaldo == Respaldo.VERIFICADO
    assert any(d.startswith("Falta: Aceptación firmada") for d in h.detalles)
    assert any(d.startswith("Incompleto: Aviso inmediato") for d in h.detalles)


# ---------- línea de órdenes

def test_cli_prueba_y_politica_sin_ia(monkeypatch, tmp_path, capsys):
    sesion_con_declaracion(tmp_path, "COP-03")
    (tmp_path / "r.png").write_bytes(PNG)
    respuestas = iter(["1", "Restauración del 03/11/2026"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    assert cli.main(["prueba", "--sesion", str(tmp_path / "s.json"), "--control", "cop-03",
                     "--fichero", str(tmp_path / "r.png"), "--sin-ia"]) == 0
    assert "COP-03 queda en «cumple»" in capsys.readouterr().out

    contrato = docx(tmp_path / "c.docx", ["Contrato de encargado"])
    respuestas = iter(["1"] * 8 + ["3", "n"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    assert cli.main(["politica", "--tipo", "encargado", "--sesion", str(tmp_path / "s.json"),
                     "--fichero", str(contrato), "--sin-ia"]) == 0
    salida = capsys.readouterr().out
    assert "PRV-02 queda en «parcial»" in salida and "Falta: Información para demostrar" in salida
    controles = Sesion.abrir(tmp_path / "s.json", "").controles
    assert controles["PRV-02"]["hallazgo"]["respaldo"] == "verificado"

    assert cli.main(["prueba", "--sesion", str(tmp_path / "otra.json"), "--control", "COP-03",
                     "--fichero", str(tmp_path / "r.png"), "--sin-ia"]) == 2
    assert cli.main(["prueba", "--sesion", str(tmp_path / "s.json"), "--control", "XXX-99",
                     "--fichero", str(tmp_path / "r.png"), "--sin-ia"]) == 2


def test_prueba_antes_de_la_entrevista_no_se_pierde(catalogo, tmp_path):
    from auditoria.entrevista.entrevistador import Entrevistador
    from auditoria.entrevista.sin_ia import ModeloSinIA

    sesion = Sesion(empresa="P", ruta=tmp_path / "s.json")
    (tmp_path / "f.png").write_bytes(PNG)
    v = Veredicto(pertinente=False, estado="no_concluyente", observado="Otra cosa", motivo="", alertas=[])
    aplicar_veredicto(sesion, catalogo["COP-03"], leer_prueba(tmp_path / "f.png"), v, "IA")
    assert sesion.hallazgos() == []
    respuestas = iter(["sí", "1"] * 10)
    Entrevistador(catalogo, ModeloSinIA(), lambda _: next(respuestas), lambda _: None).entrevistar(sesion, ["copias"])
    assert "hallazgo" in sesion.controles["COP-03"] and len(sesion.controles["COP-03"]["pruebas"]) == 1
