import pytest

from auditoria.catalogo import ErrorCatalogo, cargar_catalogo
from auditoria.escaneo.orquestador import COMPROBACIONES
from auditoria.modelos import Metodo


def test_catalogo_carga_y_tiene_las_areas_de_la_fase_1(catalogo):
    areas = {c.area for c in catalogo.values()}
    assert {"correo", "dns", "mfa", "contrasenas", "copias", "parches"} <= areas


def test_las_comprobaciones_del_catalogo_existen(catalogo):
    for c in catalogo.values():
        if c.comprobacion:
            assert c.comprobacion in COMPROBACIONES, c.id
            assert Metodo.ESCANEO in c.metodos, c.id


def test_controles_de_entrevista_tienen_preguntas(catalogo):
    for c in catalogo.values():
        if Metodo.ENTREVISTA in c.metodos:
            assert c.preguntas, f"{c.id} se evalúa por entrevista pero no tiene preguntas"


def test_todos_los_controles_tienen_alguna_referencia(catalogo):
    for c in catalogo.values():
        refs = c.referencias
        assert refs.cis or refs.nist_csf or refs.nis2, c.id


def test_controles_criticos_esperados(catalogo):
    criticos = {c.id for c in catalogo.values() if c.critico}
    assert {"MFA-01", "MFA-02", "COP-01", "COP-02", "COP-03"} <= criticos


def test_id_duplicado_falla(tmp_path):
    entrada = """
- id: XX-01
  area: x
  titulo: t
  descripcion: d
  severidad_si_falla: baja
  metodos: [entrevista]
  criterios: {cumple: a, parcial: b, no_cumple: c}
  recomendacion: r
  referencias: {}
"""
    (tmp_path / "a.yaml").write_text(entrada)
    (tmp_path / "b.yaml").write_text(entrada)
    with pytest.raises(ErrorCatalogo, match="duplicado"):
        cargar_catalogo(tmp_path)


def test_campo_desconocido_falla(tmp_path):
    (tmp_path / "a.yaml").write_text("- {id: XX-01, inventado: 1}\n")
    with pytest.raises(ErrorCatalogo, match="XX-01"):
        cargar_catalogo(tmp_path)


def test_todas_las_areas_tienen_nombre_y_orden(catalogo):
    from auditoria.catalogo import AREAS

    assert {c.area for c in catalogo.values()} == set(AREAS)


def test_todas_las_letras_nis2_cubiertas(catalogo):
    letras = {r.rsplit(".", 1)[1] for c in catalogo.values() for r in c.referencias.nis2 if r.startswith("21.2.")}
    assert letras == set("abcdefghij")


def test_criticos_coherentes_con_su_severidad():
    """Un control crítico es el que tiene severidad crítica, y al revés: así puntuación, riesgos y plan coinciden."""
    from auditoria.catalogo import cargar_catalogo
    from auditoria.modelos import Severidad

    for c in cargar_catalogo().values():
        assert c.critico == (c.severidad_si_falla == Severidad.CRITICA), c.id
