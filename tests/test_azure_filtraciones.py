"""Conector de Azure (EXT-04, DAT-05, COP-06, PRO-15) y filtraciones en la web oscura (CON-07)."""

from datetime import date

import pytest
from fastapi.testclient import TestClient

from auditoria.conectores.azure import _abierta_a_internet, _puertos_regla, evaluar_azure
from auditoria.conectores.demo import ClienteAzureDemo
from auditoria.cli import main
from auditoria.escaneo.filtraciones import ClienteHibpDemo, evaluar
from auditoria.modelos import Estado


def test_azure_demo(catalogo):
    hallazgos, faltan = evaluar_azure(ClienteAzureDemo(), catalogo)
    h = {x.control_id: x for x in hallazgos}
    assert not faltan
    assert h["EXT-04"].estado == Estado.NO_CUMPLE and "RDP" in h["EXT-04"].detalles[0]
    assert "ssh-proveedor" not in " ".join(h["EXT-04"].detalles)  # SSH solo desde una IP concreta
    assert h["DAT-05"].estado == Estado.NO_CUMPLE and any("stdocumentosdemo" in d for d in h["DAT-05"].detalles)
    assert h["COP-06"].estado == Estado.NO_CUMPLE
    assert any("vm-pruebas" in d for d in h["COP-06"].detalles) and any("23 días" in d for d in h["COP-06"].detalles)
    assert h["PRO-15"].estado == Estado.PARCIAL and "41 %" in h["PRO-15"].resumen
    assert all(x.evidencia["fuente"] == "Microsoft Azure" for x in hallazgos)


def test_reglas_de_red():
    abierta = {"properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "Internet",
                              "destinationPortRanges": ["3380-3390"]}}
    assert _abierta_a_internet(abierta) and 3389 in _puertos_regla(abierta)
    assert _puertos_regla({"properties": {"destinationPortRange": "*"}}) is None
    assert not _abierta_a_internet({"properties": {"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*"}})


def test_sin_rol_lector(catalogo):
    class SinPermiso(ClienteAzureDemo):
        def listar(self, ruta):
            from auditoria.conectores.graph import ErrorGraph
            raise ErrorGraph("HTTP 403: AuthorizationFailed", 403)

    hallazgos, faltan = evaluar_azure(SinPermiso(), catalogo)
    assert hallazgos == [] and "Lector" in " ".join(faltan.values())


def test_filtraciones():
    r = evaluar(ClienteHibpDemo(), "empresa.es", hoy=date(2026, 12, 9))
    assert r.estado == Estado.NO_CUMPLE and "mlopez@empresa.es" in r.detalles[0]
    assert "contraseña" in " ".join(r.detalles)  # tipos de datos en español
    # Dentro de 4 años la filtración de 2025 ya no es reciente: queda parcial.
    assert evaluar(ClienteHibpDemo(), "empresa.es", hoy=date(2029, 6, 1)).estado == Estado.PARCIAL

    class Limpio(ClienteHibpDemo):
        def dominio(self, dominio):
            return {}

    assert evaluar(Limpio(), "empresa.es").estado == Estado.CUMPLE


def test_cli_y_informe(tmp_path):
    assert main(["azure", "--demo", "--dominio", "demo.es", "--carpeta", str(tmp_path)]) == 0
    assert main(["filtraciones", "demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    texto = (tmp_path / "demo.es.md").read_text(encoding="utf-8")
    assert "Copias de los servidores en la nube" in texto and "CON-07" in texto


def test_cli_real_pide_clave(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDITORIA_HIBP_CLAVE", raising=False)
    assert main(["filtraciones", "demo.es", "--carpeta", str(tmp_path)]) == 2
    monkeypatch.delenv("AUDITORIA_M365_SECRETO", raising=False)
    assert main(["azure", "--tenant", "x.onmicrosoft.com", "--carpeta", str(tmp_path)]) == 2


def test_cli_real_exige_autorizacion_firmada(tmp_path, monkeypatch, capsys, alta_firmada):
    monkeypatch.setenv("AUDITORIA_HIBP_CLAVE", "x")
    monkeypatch.setenv("AUDITORIA_M365_SECRETO", "x")
    monkeypatch.setenv("AUDITORIA_M365_APP", "app")
    usados = []
    monkeypatch.setattr("auditoria.escaneo.filtraciones.ClienteHibpReal", lambda *a: usados.append("hibp"))
    monkeypatch.setattr("auditoria.conectores.azure.ClienteAzureReal", lambda *a: usados.append("azure"))
    assert main(["filtraciones", "pyme.es", "--carpeta", str(tmp_path)]) == 2
    assert main(["azure", "--tenant", "x.onmicrosoft.com", "--dominio", "pyme.es", "--carpeta", str(tmp_path)]) == 2
    assert main(["azure", "--tenant", "x.onmicrosoft.com", "--carpeta", str(tmp_path)]) == 2
    assert "autorización" in capsys.readouterr().err and not usados
    # El dominio se valida: nada de rutas fuera de la carpeta del cliente.
    with pytest.raises(SystemExit):
        main(["filtraciones", "../../fuera", "--demo", "--carpeta", str(tmp_path)])
    alta_firmada(tmp_path)
    try:
        main(["filtraciones", "pyme.es", "--carpeta", str(tmp_path)])
    except Exception:  # el cliente falso no sabe responder; basta con que se haya intentado
        pass
    assert usados == ["hibp"]
