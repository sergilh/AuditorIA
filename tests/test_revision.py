import json

import pytest

from auditoria import cli
from auditoria.modelos import Estado, Hallazgo
from auditoria.revision import (PENDIENTE_IA, ajustar, aplicar_revision, comparar, firma_vigente, firmar, instantanea,
                                revision_vacia)


def h(cid, estado, detalles=(), respaldo="declarado"):
    return Hallazgo(control_id=cid, estado=estado, respaldo=respaldo, severidad="media", resumen="x",
                    detalles=list(detalles))


def test_ajuste_confirma_lo_de_la_ia_y_permite_firmar(catalogo):
    hallazgos = {"COP-03": h("COP-03", Estado.CUMPLE, ["Prueba…", PENDIENTE_IA], "verificado")}
    revision = revision_vacia()
    with pytest.raises(ValueError, match="COP-03"):
        firmar(revision, hallazgos, "Sergi")
    ajustar(revision, "COP-03", Estado.CUMPLE, "Visto el registro", "Sergi")
    finales = aplicar_revision(catalogo, hallazgos, revision)
    assert PENDIENTE_IA not in finales["COP-03"].detalles
    assert any("Revisado por Sergi" in d and "Visto el registro" in d for d in finales["COP-03"].detalles)
    firma = firmar(revision, finales, "Sergi")
    assert firma_vigente(revision, finales) == firma


def test_cambio_despues_de_firmar_anula_la_firma(catalogo):
    hallazgos = {"MFA-04": h("MFA-04", Estado.PARCIAL)}
    revision = revision_vacia()
    firmar(revision, hallazgos, "Sergi")
    assert firma_vigente(revision, hallazgos)
    otros = {"MFA-04": h("MFA-04", Estado.CUMPLE)}  # p. ej. se aportó una prueba nueva
    assert firma_vigente(revision, otros) is None
    ajustar(revision, "MFA-04", Estado.NO_CUMPLE, "", "Sergi")
    assert revision["firma"] is None
    finales = aplicar_revision(catalogo, hallazgos, revision)
    assert finales["MFA-04"].estado == Estado.NO_CUMPLE and finales["MFA-04"].severidad.value != "media"
    assert "cambia de «parcial» a «no_cumple»" in finales["MFA-04"].detalles[-1]


def test_ajuste_de_un_control_sin_hallazgo(catalogo):
    revision = revision_vacia()
    ajustar(revision, "RED-01", Estado.CUMPLE, "Visto en la visita", "Sergi")
    assert aplicar_revision(catalogo, {}, revision)["RED-01"].estado == Estado.CUMPLE


def test_comparar(catalogo):
    antes = instantanea({"COP-01": h("COP-01", Estado.NO_CUMPLE), "MFA-01": h("MFA-01", Estado.CUMPLE)}, "2025-12-01")
    ahora = {"COP-01": h("COP-01", Estado.CUMPLE), "MFA-01": h("MFA-01", Estado.PARCIAL)}
    texto = "\n".join(comparar(catalogo, json.loads(json.dumps(antes)), ahora))
    assert "2025-12-01" in texto and "Copias de seguridad" in texto and "▲" in texto
    assert "**Mejoran (1):** COP-01" in texto and "**Empeoran (1):** MFA-01" in texto


def test_cli_revisar_y_firmar(monkeypatch, tmp_path, capsys):
    respuestas = iter(["Asesoría", "8", "M365", "n", "n", "n", "n", "n", "n"] + ["2"] * 400)
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    monkeypatch.setattr(cli, "escanear_dominio", lambda dominio, ctx, catalogo: [])
    monkeypatch.setattr(cli, "ResolutorDNS", lambda: None)
    assert cli.main(["diagnosticar", "pyme.es", "--carpeta", str(tmp_path), "--sin-ia"]) == 0
    anterior = tmp_path / "pyme.es.hallazgos.json"
    assert anterior.exists()
    (tmp_path / "antes.json").write_text(anterior.read_text(encoding="utf-8"), encoding="utf-8")
    assert cli.main(["revisar", "pyme.es", "--carpeta", str(tmp_path), "--control", "COP-01", "--estado", "cumple",
                     "--consultor", "Sergi", "--nota", "Visto"]) == 0
    assert cli.main(["firmar", "pyme.es", "--carpeta", str(tmp_path), "--consultor", "Sergi",
                     "--anterior", str(tmp_path / "antes.json")]) == 0
    informe = (tmp_path / "pyme.es.md").read_text(encoding="utf-8")
    assert "revisado y firmado por Sergi" in informe and "**Mejoran (1):** COP-01" in informe
    assert cli.main(["revisar", "nada.es", "--carpeta", str(tmp_path)]) == 2
