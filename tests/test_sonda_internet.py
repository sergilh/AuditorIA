"""Pruebas de salida a internet de la sonda (RED-13 filtrado DNS y RED-14 puertos de salida) y asistente."""

from pathlib import Path

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector, filtrado_dns, salida_internet

RAIZ = Path(__file__).parents[1]


def _eq(internet):
    return {"nombre": "SERVIDOR", "internet": internet}


def _dns(local, referencia="resuelve", publico="no_resuelve"):
    return {"control_dns": "resuelve", "dns_publico": publico,
            "dns": [{"dominio": d, "local": {"estado": local}, "referencia": {"estado": referencia}}
                    for d in ("malware.testcategory.com", "www.internetbadguys.com")]}


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    assert inst.obtener("recolector/servidor/internet").agente == "red"
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["RED-13"].estado == Estado.NO_CUMPLE and h["RED-14"].estado == Estado.NO_CUMPLE


def test_filtrado_dns():
    assert filtrado_dns([{"nombre": "PC"}], None) is None
    assert filtrado_dns([_eq(dict(_dns("resuelve"), control_dns="error"))], None) is None  # sin DNS no se concluye
    assert filtrado_dns([_eq(_dns("resuelve"))], None).estado == Estado.NO_CUMPLE
    assert filtrado_dns([_eq(_dns("bloqueado"))], None).estado == Estado.CUMPLE
    # sin respuesta en local pero sí en el DNS público: bloqueado por el filtro
    assert filtrado_dns([_eq(_dns("sin_respuesta"))], None).estado == Estado.CUMPLE
    # si el dominio tampoco existe en el DNS público, no se sabe nada
    assert filtrado_dns([_eq(_dns("sin_respuesta", referencia="sin_respuesta"))], None) is None
    r = filtrado_dns([_eq(_dns("bloqueado", publico="resuelve"))], None)
    assert r.estado == Estado.PARCIAL and "DNS público" in r.resumen


def test_salida_internet():
    def puertos(**abiertos):
        base = {p: False for p in ("80", "21", "23", "25", "445", "1433", "3389", "4444", "6667")}
        base["80"] = True
        base.update({k.removeprefix("p"): v for k, v in abiertos.items()})
        return {"puertos": base}

    assert salida_internet([_eq({"puertos": {"80": False, "25": True}})], None) is None  # sin servidor de prueba
    assert salida_internet([_eq(puertos())], None).estado == Estado.CUMPLE
    r = salida_internet([_eq(puertos(p25=True, p445=True))], None)
    assert r.estado == Estado.PARCIAL and r.resumen.startswith("Se puede salir a internet por 2 puertos")
    todos = puertos(**{f"p{p}": True for p in ("21", "23", "25", "445", "1433", "3389", "4444", "6667")})
    assert salida_internet([_eq(todos)], None).estado == Estado.NO_CUMPLE


def test_lanzador_y_asistente():
    bat = (RAIZ / "recolector" / "windows" / "IniciarSonda.bat").read_bytes()
    assert b"\r\n" in bat and b"-Asistente" in bat and b"RunAs" in bat
    sonda = (RAIZ / "recolector" / "windows" / "sonda.ps1").read_text(encoding="utf-8-sig")
    # el asistente exige la autorización y comprueba la cuenta antes de empezar; la contraseña no se guarda
    assert "autorización firmada" in sonda and "ValidateCredentials" in sonda
    assert "Export-Clixml" not in sonda and "ConvertFrom-SecureString" not in sonda
    # lectura en paralelo con límite configurable
    assert "$Simultaneos" in sonda and "Lanzar" in sonda and "Recoger" in sonda
    recolector = (RAIZ / "recolector" / "windows" / "recolector.ps1").read_text(encoding="utf-8-sig")
    assert "portquiz.net" in recolector and "testcategory.com" in recolector
