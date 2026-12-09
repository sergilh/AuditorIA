from datetime import datetime, timezone

from auditoria import cli
from auditoria.conectores.demo import ClienteGoogleDemo
from auditoria.conectores.google import ALCANCES, ErrorGoogle, instrucciones_delegacion, listar_paginas
from auditoria.conectores.workspace import evaluar_workspace
from auditoria.modelos import Estado, Respaldo

AHORA = datetime(2026, 12, 8, tzinfo=timezone.utc)
ADMIN = "https://admin.googleapis.com/admin/directory/v1"
INFORMES = "https://admin.googleapis.com/admin/reports/v1"
GMAIL = "https://gmail.googleapis.com/gmail/v1"


class GoogleFalso:
    def __init__(self, datos):
        self.datos = datos

    def obtener(self, url, usuario=None):
        valor = self.datos.get(url.split("?")[0])
        if valor is None:
            raise ErrorGoogle("HTTP 404", 404)
        if isinstance(valor, Exception):
            raise valor
        return valor

    def listar(self, url, campo, usuario=None):
        return listar_paginas(self, url, campo, usuario)


def usuario(correo, dos_pasos=True, obligatorio=True, admin=False, ultimo="2026-12-01T10:00:00.000Z", **extra):
    return {"primaryEmail": correo, "isEnrolledIn2Sv": dos_pasos, "isEnforcedIn2Sv": obligatorio, "isAdmin": admin,
            "lastLoginTime": ultimo, "creationTime": "2024-01-01T00:00:00.000Z", **extra}


def base(usuarios=None, **cambios):
    usuarios = usuarios or [usuario("ana@pyme.es", admin=True), usuario("luis@pyme.es")]
    datos = {f"{ADMIN}/users": {"users": usuarios},
             f"{ADMIN}/customer/my_customer/domains": {"domains": [{"domainName": "pyme.es"}]},
             f"{INFORMES}/activity/users/all/applications/token": {"items": []},
             f"{INFORMES}/activity/users/all/applications/login": {"items": []},
             f"{ADMIN}/customer/my_customer/devices/mobile": {"mobiledevices": []}}
    for u in usuarios:
        datos[f"{GMAIL}/users/{u['primaryEmail']}/settings/autoForwarding"] = {"enabled": False}
        datos[f"{GMAIL}/users/{u['primaryEmail']}/settings/filters"] = {}
    datos.update(cambios)
    return datos


def evaluar(catalogo, datos):
    hallazgos, faltan = evaluar_workspace(GoogleFalso(datos), catalogo, AHORA)
    return {h.control_id: h for h in hallazgos}, faltan


def test_todo_bien(catalogo):
    h, faltan = evaluar(catalogo, base())
    assert {k: v.estado for k, v in h.items()} == {
        "MFA-01": Estado.CUMPLE, "MFA-02": Estado.CUMPLE, "ACC-02": Estado.CUMPLE, "IA-07": Estado.CUMPLE,
        "INC-04": Estado.CUMPLE}
    assert all(x.respaldo == Respaldo.VERIFICADO and x.evidencia["fuente"] == "Google Workspace" for x in h.values())
    assert not faltan


def test_dos_pasos_no_obligatorio_y_suspendidos_fuera(catalogo):
    usuarios = [usuario("ana@pyme.es", admin=True, obligatorio=False), usuario("luis@pyme.es", dos_pasos=False),
                usuario("viejo@pyme.es", dos_pasos=False, suspended=True, ultimo="2020-01-01T00:00:00.000Z")]
    h, _ = evaluar(catalogo, base(usuarios))
    assert h["MFA-01"].estado == Estado.PARCIAL and "no es obligatoria" in h["MFA-01"].resumen
    assert "viejo" not in " ".join(h["MFA-01"].detalles) and "viejo" not in " ".join(h["ACC-02"].detalles)
    assert h["MFA-02"].estado == Estado.PARCIAL


def test_nunca_ha_entrado(catalogo):
    usuarios = [usuario("ana@pyme.es"), usuario("nuevo@pyme.es", ultimo="1970-01-01T00:00:00.000Z")]
    h, _ = evaluar(catalogo, base(usuarios))
    assert "nuevo@pyme.es" in h["ACC-02"].detalles[0]  # creada hace tiempo y sin entrar nunca


def test_reenvio_externo_y_alias(catalogo):
    datos = base(**{
        f"{ADMIN}/customer/my_customer/domains": {"domains": [
            {"domainName": "pyme.es", "domainAliases": [{"domainAliasName": "pyme.com"}]}]},
        f"{GMAIL}/users/ana@pyme.es/settings/autoForwarding": {"enabled": True, "emailAddress": "ana@gmail.com"},
        f"{GMAIL}/users/luis@pyme.es/settings/filters": {"filter": [
            {"action": {"forward": "luis@pyme.com"}}, {"action": {"forward": "fuera@otro.es"}}]}})
    h, _ = evaluar(catalogo, datos)
    assert h["COR-06"].estado == Estado.NO_CUMPLE
    texto = h["COR-06"].detalles[0]
    assert "ana@gmail.com" in texto and "fuera@otro.es" in texto and "pyme.com" not in texto


def test_sin_permisos(catalogo):
    h, faltan = evaluar(catalogo, base(**{f"{ADMIN}/users": ErrorGoogle("HTTP 403", 403),
                                          f"{INFORMES}/activity/users/all/applications/token": ErrorGoogle("HTTP 403", 403),
                                          f"{INFORMES}/activity/users/all/applications/login": ErrorGoogle("HTTP 403", 403)}))
    assert not h and "admin.directory.user.readonly" in faltan["usuarios"]
    assert "admin.reports.audit.readonly" in faltan["autorizaciones"]


def test_demo_recorre_paginas(catalogo):
    cliente = ClienteGoogleDemo(AHORA)
    hallazgos, faltan = evaluar_workspace(cliente, catalogo, AHORA)
    h = {x.control_id: x for x in hallazgos}
    assert not faltan
    assert any("pageToken=" in url for url, _ in cliente.peticiones)
    assert "practicas2025@gestoriademo.es" in h["ACC-02"].detalles[0]  # segunda página
    assert "antiguo.socio" not in h["ACC-02"].detalles[0]  # suspendido
    assert "recepcion@gestoriademo.com" not in h["COR-06"].detalles[0]  # alias propio
    assert any(usuario == "carlos.fiscal@gestoriademo.es" for _, usuario in cliente.peticiones)  # en su nombre


def test_delegacion_y_cli(monkeypatch, tmp_path, capsys):
    assert all("readonly" in a or a.endswith("gmail.settings.basic") for a in ALCANCES)
    assert "123" in instrucciones_delegacion("123")
    clave = tmp_path / "clave.json"
    clave.write_text('{"client_id": "1098765"}', encoding="utf-8")
    monkeypatch.setenv("AUDITORIA_GOOGLE_CLAVE", str(clave))
    assert cli.main(["google", "--delegacion"]) == 0
    assert "1098765" in capsys.readouterr().out
    assert cli.main(["google"]) == 2
    salida = tmp_path / "g.json"
    assert cli.main(["google", "--demo", "--salida", str(salida)]) == 0
    assert cli.main(["informe", "--google", str(salida), "--salida", str(tmp_path / "i.md")]) == 0
    assert (tmp_path / "i.html").exists()


def test_diagnosticar_sin_autorizacion_no_entra_en_google(monkeypatch, tmp_path):
    respuestas = iter(["Comercio", "5", "Gmail", "n", "n", "n", "n", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    codigo = cli.main(["diagnosticar", "pyme.es", "--carpeta", str(tmp_path), "--sin-ia",
                       "--google-admin", "admin@pyme.es"])
    assert codigo == 2
