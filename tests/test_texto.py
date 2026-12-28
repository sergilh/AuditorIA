from auditoria.texto import cuantos, todos


def test_cuantos_concuerda_en_numero():
    assert cuantos(1, "equipo", "equipos") == "1 equipo"
    assert cuantos(0, "equipo", "equipos") == "0 equipos"
    assert cuantos(3, "cuenta lleva", "cuentas llevan") == "3 cuentas llevan"


def test_todos_con_uno_o_varios():
    assert todos(1, "El único usuario tiene MFA.", "Los {n} usuarios tienen MFA.") == "El único usuario tiene MFA."
    assert todos(4, "El único usuario tiene MFA.", "Los {n} usuarios tienen MFA.") == "Los 4 usuarios tienen MFA."
