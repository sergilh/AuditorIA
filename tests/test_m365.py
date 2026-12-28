from datetime import datetime, timezone

import pytest

from auditoria import cli
from auditoria.conectores import m365
from auditoria.conectores.graph import ErrorGraph, url_consentimiento
from auditoria.conectores.m365 import evaluar_m365
from auditoria.entrevista.entrevistador import Entrevistador, Sesion
from auditoria.entrevista.sin_ia import ModeloSinIA
from auditoria.modelos import Estado, Respaldo

AHORA = datetime(2026, 12, 8, tzinfo=timezone.utc)


class GraphFalso:
    """Responde por ruta; una excepción en el mapa se lanza (para simular 403)."""

    def __init__(self, datos):
        self.datos = datos
        self.rutas = []

    def _buscar(self, ruta):
        self.rutas.append(ruta)
        for clave, valor in self.datos.items():
            if ruta.split("?")[0] == clave:
                if isinstance(valor, Exception):
                    raise valor
                return valor
        raise ErrorGraph("HTTP 404: no encontrado", 404)

    def listar(self, ruta):
        return self._buscar(ruta)

    def obtener(self, ruta):
        return self._buscar(ruta)


def reg(upn, mfa=True, admin=False):
    return {"userPrincipalName": upn, "isMfaRegistered": mfa, "isAdmin": admin, "userType": "member"}


def usuario(uid, upn, ultimo="2026-12-01T10:00:00Z", activo=True):
    return {"id": uid, "userPrincipalName": upn, "accountEnabled": activo, "userType": "Member",
            "createdDateTime": "2024-01-01T00:00:00Z", "signInActivity": {"lastSuccessfulSignInDateTime": ultimo}}


def equipo(eid, so="Windows", version="10.0.26200.100", cifrado=True):
    return {"id": eid, "deviceName": f"PC-{eid}", "operatingSystem": so, "osVersion": version, "isEncrypted": cifrado}


PROTEGIDO = {"realTimeProtectionEnabled": True, "malwareProtectionEnabled": True, "signatureUpdateOverdue": False}


PUNTUACION = {"currentScore": 60.0, "maxScore": 80.0, "createdDateTime": "2026-12-08T00:00:00Z",
              "averageComparativeScores": [{"basis": "AllTenants", "averageScore": 36.4}],
              "controlScores": [{"controlName": "AdminMFAV2", "score": 10.0},
                                {"controlName": "mdo_safeattachments", "score": 2.0},
                                {"controlName": "Viejo", "score": 0.0}]}


def base(**cambios):
    datos = {
        "/reports/authenticationMethods/userRegistrationDetails": [
            reg("ana@pyme.es", admin=True), reg("luis@pyme.es"), {**reg("invitado@x.com", mfa=False), "userType": "guest"}],
        "/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": True},
        "/identity/conditionalAccess/policies": [],
        "/users": [usuario("1", "ana@pyme.es"), usuario("2", "luis@pyme.es")],
        "/domains": [{"id": "pyme.es"}, {"id": "pyme.onmicrosoft.com"}],
        "/deviceManagement/managedDevices": [equipo("a"), equipo("b")],
        "/deviceManagement/managedDevices/a/windowsProtectionState": PROTEGIDO,
        "/deviceManagement/managedDevices/b/windowsProtectionState": PROTEGIDO,
        "/users/1/mailFolders/inbox/messageRules": [],
        "/users/2/mailFolders/inbox/messageRules": [],
        "/security/secureScores": {"value": [PUNTUACION]},
        "/security/secureScoreControlProfiles": [
            {"id": "AdminMFAV2", "title": "Exigir MFA a administradores", "maxScore": 10},
            {"id": "mdo_safeattachments", "title": "Datos adjuntos seguros", "maxScore": 8},
            {"id": "Viejo", "title": "Obsoleto", "maxScore": 50, "deprecated": True}],
        "/oauth2PermissionGrants": [],
        "/auditLogs/signIns": [],
        "/devices": [],
        "/deviceAppManagement/managedAppPolicies": [],
        "/policies/authorizationPolicy": {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": []}},
    }
    datos.update(cambios)
    return datos


def evaluar(catalogo, datos):
    hallazgos, faltan = evaluar_m365(GraphFalso(datos), catalogo, AHORA)
    return {h.control_id: h for h in hallazgos}, faltan


def test_todo_bien(catalogo):
    h, faltan = evaluar(catalogo, base())
    assert {k: v.estado for k, v in h.items()} == {
        "MFA-01": Estado.CUMPLE, "MFA-02": Estado.CUMPLE, "ACC-02": Estado.CUMPLE, "PRO-01": Estado.CUMPLE,
        "PRO-03": Estado.CUMPLE, "PAR-03": Estado.CUMPLE, "MFA-05": Estado.CUMPLE,
        "GOB-05": Estado.CUMPLE, "IA-07": Estado.CUMPLE,
        "INC-04": Estado.CUMPLE}  # COR-06 sin reenvíos: no concluye
    assert all(x.respaldo == Respaldo.VERIFICADO and x.evidencia["fuente"] == "Microsoft 365" for x in h.values())
    assert not faltan


def test_mfa_registrado_pero_no_obligatorio(catalogo):
    h, _ = evaluar(catalogo, base(**{"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False}}))
    assert h["MFA-01"].estado == Estado.PARCIAL and "no es obligatorio" in h["MFA-01"].resumen


def test_acceso_condicional_exige_mfa(catalogo):
    politica = {"state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
                "conditions": {"applications": {"includeApplications": ["All"]}, "users": {"includeUsers": ["All"]}}}
    h, _ = evaluar(catalogo, base(**{"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
                                     "/identity/conditionalAccess/policies": [politica]}))
    assert h["MFA-01"].estado == Estado.CUMPLE


def test_politica_en_modo_informe_no_cuenta(catalogo):
    politica = {"state": "enabledForReportingButNotEnforced", "grantControls": {"builtInControls": ["mfa"]},
                "conditions": {"applications": {"includeApplications": ["All"]}, "users": {"includeUsers": ["All"]}}}
    h, _ = evaluar(catalogo, base(**{"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
                                     "/identity/conditionalAccess/policies": [politica]}))
    assert h["MFA-01"].estado == Estado.PARCIAL


def test_usuarios_y_admin_sin_mfa(catalogo):
    h, _ = evaluar(catalogo, base(**{"/reports/authenticationMethods/userRegistrationDetails": [
        reg("ana@pyme.es", mfa=False, admin=True), reg("luis@pyme.es", mfa=False)]}))
    assert h["MFA-01"].estado == Estado.NO_CUMPLE and h["MFA-02"].estado == Estado.NO_CUMPLE
    assert "ana@pyme.es" in h["MFA-02"].detalles[1]


def test_sin_licencia_p1_deja_el_control_a_la_entrevista(catalogo):
    prohibido = ErrorGraph("HTTP 403: Forbidden", 403)
    h, faltan = evaluar(catalogo, base(**{"/reports/authenticationMethods/userRegistrationDetails": prohibido}))
    assert "MFA-01" not in h and "MFA-02" not in h
    assert "Entra ID P1" in faltan["registro_mfa"]


def test_sin_intune(catalogo):
    h, faltan = evaluar(catalogo, base(**{"/deviceManagement/managedDevices": ErrorGraph("HTTP 403", 403)}))
    assert not {"PRO-01", "PRO-03", "PAR-03"} & set(h)
    assert "Intune" in faltan["equipos"]


def test_cuentas_inactivas(catalogo):
    usuarios = [usuario(str(i), f"u{i}@pyme.es") for i in range(8)] + [usuario("9", "viejo@pyme.es", "2026-08-01T00:00:00Z"),
                                                                       usuario("10", "baja@pyme.es", "2025-01-01T00:00:00Z", activo=False)]
    h, _ = evaluar(catalogo, base(**{"/users": usuarios}))
    assert h["ACC-02"].estado == Estado.PARCIAL and "viejo@pyme.es" in h["ACC-02"].detalles[0]
    assert "baja@pyme.es" not in h["ACC-02"].detalles[0]  # desactivada: no cuenta


def test_equipos_con_problemas(catalogo):
    h, _ = evaluar(catalogo, base(**{
        "/deviceManagement/managedDevices": [equipo("a", version="10.0.19045.1"), equipo("b", cifrado=False),
                                             equipo("c", so="iOS", version="18.1")],
        "/deviceManagement/managedDevices/a/windowsProtectionState": {**PROTEGIDO, "signatureUpdateOverdue": True},
    }))
    assert h["PRO-01"].estado == Estado.PARCIAL and "PC-a" in h["PRO-01"].detalles[0]
    assert h["PRO-03"].estado == Estado.PARCIAL and "PC-b" in h["PRO-03"].detalles[0]  # iOS no cuenta
    assert h["PAR-03"].estado == Estado.NO_CUMPLE and "Windows 10" in h["PAR-03"].detalles[0]


def test_windows_11_24h2_fuera_de_soporte_en_pro():
    assert m365._compilacion("10.0.26100.4000") < m365.WINDOWS_COMPILACION_MINIMA
    assert m365._compilacion("10.0.26200.100") >= m365.WINDOWS_COMPILACION_MINIMA
    assert m365._compilacion("raro") is None


def test_reenvio_externo(catalogo):
    regla = {"isEnabled": True, "actions": {"forwardTo": [{"emailAddress": {"address": "yo@gmail.com"}}],
                                            "redirectTo": [{"emailAddress": {"address": "jefe@pyme.es"}}]}}
    h, _ = evaluar(catalogo, base(**{"/users/2/mailFolders/inbox/messageRules": [regla]}))
    assert h["COR-06"].estado == Estado.NO_CUMPLE
    assert "luis@pyme.es → yo@gmail.com" in h["COR-06"].detalles[0] and "jefe@pyme.es" not in h["COR-06"].detalles[0]


def test_la_entrevista_omite_lo_verificado(catalogo):
    sesion = Sesion(empresa="P")
    respuestas = iter(["1", "todos", "salir"])
    salida = []
    Entrevistador(catalogo, ModeloSinIA(), preguntar=lambda _: next(respuestas), mostrar=salida.append).entrevistar(
        sesion, ["mfa"], omitir={"MFA-01", "MFA-02"})
    assert list(sesion.controles) == ["MFA-03"]


def test_url_consentimiento():
    url = url_consentimiento("pyme.onmicrosoft.com", "abc")
    assert url.startswith("https://login.microsoftonline.com/pyme.onmicrosoft.com/adminconsent?client_id=abc")


def test_cli_m365_sin_secreto(monkeypatch, tmp_path, alta_firmada):
    monkeypatch.delenv("AUDITORIA_M365_SECRETO", raising=False)
    alta_firmada(tmp_path)
    with pytest.raises(SystemExit, match="AUDITORIA_M365_SECRETO"):
        cli.main(["m365", "--m365-tenant", "pyme.onmicrosoft.com", "--m365-app", "abc", "--dominio", "pyme.es",
                  "--carpeta", str(tmp_path)])


def test_cli_m365_real_exige_autorizacion_firmada(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AUDITORIA_M365_SECRETO", "x")
    llamadas = []
    monkeypatch.setattr("auditoria.conectores.graph.ClienteGraphReal", lambda *a, **k: llamadas.append(a))
    base = ["m365", "--m365-tenant", "pyme.onmicrosoft.com", "--m365-app", "abc", "--carpeta", str(tmp_path)]
    assert cli.main(base) == 2
    assert cli.main(base + ["--dominio", "pyme.es"]) == 2
    assert "autorización firmada" in capsys.readouterr().err and not llamadas


def test_cli_m365_guarda_y_alimenta_el_informe(monkeypatch, tmp_path, catalogo, alta_firmada):
    monkeypatch.setenv("AUDITORIA_M365_SECRETO", "x")
    alta_firmada(tmp_path)
    monkeypatch.setattr("auditoria.conectores.graph.ClienteGraphReal", lambda *a, **k: GraphFalso(base()))
    salida = tmp_path / "m365.json"
    assert cli.main(["m365", "--m365-tenant", "pyme.onmicrosoft.com", "--m365-app", "abc", "--dominio", "pyme.es",
                     "--carpeta", str(tmp_path), "--salida", str(salida)]) == 0
    assert cli.main(["informe", "--m365", str(salida), "--empresa", "P", "--salida", str(tmp_path / "i.md")]) == 0
    texto = (tmp_path / "i.md").read_text(encoding="utf-8")
    assert "Los 2 usuarios tienen MFA y es obligatorio." in texto


BLOQUEO = {"displayName": "Bloquear heredada", "state": "enabled", "grantControls": {"builtInControls": ["block"]},
           "conditions": {"clientAppTypes": ["exchangeActiveSync", "other"],
                          "applications": {"includeApplications": ["All"]}, "users": {"includeUsers": ["All"]}}}
SIN_PREDETERMINADOS = {"/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False}}


def test_autenticacion_heredada(catalogo):
    h, _ = evaluar(catalogo, base(**SIN_PREDETERMINADOS, **{"/identity/conditionalAccess/policies": [BLOQUEO]}))
    assert h["MFA-05"].estado == Estado.CUMPLE and "Bloquear heredada" in h["MFA-05"].resumen
    informe = {**BLOQUEO, "state": "enabledForReportingButNotEnforced"}
    h, _ = evaluar(catalogo, base(**SIN_PREDETERMINADOS, **{"/identity/conditionalAccess/policies": [informe]}))
    assert h["MFA-05"].estado == Estado.PARCIAL and "modo informe" in h["MFA-05"].detalles[0]
    sin_p1 = ErrorGraph("HTTP 403", 403)
    h, _ = evaluar(catalogo, base(**SIN_PREDETERMINADOS, **{"/identity/conditionalAccess/policies": sin_p1}))
    assert h["MFA-05"].estado == Estado.PARCIAL and "SMTP AUTH" in h["MFA-05"].detalles[0]
    h, _ = evaluar(catalogo, base(**{"/policies/identitySecurityDefaultsEnforcementPolicy": sin_p1,
                                     "/identity/conditionalAccess/policies": sin_p1}))
    assert "MFA-05" not in h


def test_puntuacion_de_seguridad(catalogo):
    h, _ = evaluar(catalogo, base())
    g = h["GOB-05"]
    assert "75 %" in g.resumen and "36,4" in g.resumen
    assert g.detalles == ["Mejoras con más puntos pendientes:", "Datos adjuntos seguros (+6 puntos)"]
    h, _ = evaluar(catalogo, base(**{"/security/secureScores": {"value": [{**PUNTUACION, "currentScore": 20.0}]}}))
    assert h["GOB-05"].estado == Estado.NO_CUMPLE
    h, faltan = evaluar(catalogo, base(**{"/security/secureScores": ErrorGraph("HTTP 403", 403)}))
    assert "GOB-05" not in h and "SecurityEvents" in faltan["puntuacion_seguridad"]


def test_una_sola_persona_en_singular(catalogo):
    """Una microempresa con un único usuario: «El único usuario tiene», no «Los 1 usuarios tienen»."""
    h, _ = evaluar(catalogo, base(**{
        "/reports/authenticationMethods/userRegistrationDetails": [reg("ana@pyme.es")]}))
    assert h["MFA-01"].resumen == "El único usuario tiene MFA y es obligatorio."
