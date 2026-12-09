from datetime import datetime, timezone

from auditoria import cli
from auditoria.conectores.demo import ClienteGraphDemo
from auditoria.conectores.m365 import evaluar_m365
from auditoria.modelos import Estado

AHORA = datetime(2026, 12, 8, tzinfo=timezone.utc)


def test_demo_premium_recorre_paginas_y_concluye(catalogo):
    graph = ClienteGraphDemo("premium", AHORA)
    hallazgos, faltan = evaluar_m365(graph, catalogo, AHORA)
    h = {x.control_id: x for x in hallazgos}
    assert not faltan
    assert any("$skiptoken" in u for u in graph.peticiones)  # siguió @odata.nextLink
    assert "becario2024@talleresdemo.es" in h["ACC-02"].detalles[0]  # está en la segunda página
    assert "antonio.exempleado" not in h["ACC-02"].detalles[0]  # cuenta desactivada
    assert h["MFA-01"].estado == Estado.PARCIAL and "gestoria" not in h["MFA-01"].detalles[0]  # invitados fuera
    assert h["MFA-02"].estado == Estado.PARCIAL  # acceso condicional solo para admins y uno sin registrar
    assert h["PAR-03"].estado == Estado.NO_CUMPLE and "TD-ADMON" in h["PAR-03"].detalles[0]  # 24H2 en Pro
    assert h["PRO-03"].estado == Estado.PARCIAL and "MacBook-Marta" in h["PRO-03"].detalles[0]
    assert "iPhone" not in h["PRO-03"].detalles[0]
    assert h["PRO-01"].estado == Estado.PARCIAL and "TD-TALLER-01" in h["PRO-01"].detalles[0]
    assert "pedro.personal@gmail.com" in h["COR-06"].detalles[0]
    assert "marta.gerente" not in h["COR-06"].detalles[0]  # redirección interna
    assert h["MFA-05"].estado == Estado.CUMPLE
    assert h["GOB-05"].estado == Estado.PARCIAL and "53 %" in h["GOB-05"].resumen


def test_demo_sin_licencias_premium(catalogo):
    hallazgos, faltan = evaluar_m365(ClienteGraphDemo("estandar", AHORA), catalogo, AHORA)
    # lo único que no necesita P1 ni Intune
    assert [h.control_id for h in hallazgos] == ["COR-06", "MFA-05", "GOB-05", "IA-07", "PRO-12"]
    assert "Entra ID P1" in faltan["registro_mfa"] and "Intune" in faltan["equipos"]
    assert "inicio_sesion" in faltan


def test_cli_demo(capsys, tmp_path):
    salida = tmp_path / "demo.json"
    assert cli.main(["m365", "--demo", "--salida", str(salida)]) == 0
    texto = capsys.readouterr().out
    assert "DEMOSTRACIÓN" in texto and "MFA-01" in texto and salida.exists()


def test_cli_m365_sin_tenant_ni_demo():
    assert cli.main(["m365"]) == 2
