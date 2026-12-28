"""Los resúmenes que llegan al informe concuerdan en número cuando solo hay una cosa (pymes con un solo equipo,
una sola cuenta o un solo servicio expuesto): nada de «Las 1 cuentas» ni «1 equipos»."""

from datetime import datetime, timezone
from types import SimpleNamespace

from auditoria.escaneo import publicas
from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.filtraciones import evaluar
from auditoria.recolector import reglas

FECHA = datetime(2026, 12, 9, tzinfo=timezone.utc)
D = "empresa.es"


class _Inst:
    def __init__(self, usuarios):
        self.dir = SimpleNamespace(datos={"usuarios": usuarios}, recogida=FECHA)

    def buscar(self, tipo=None, **_):
        return [self.dir] if tipo == "directorio_activo" else []


def _admin(**k):
    return {"cuenta": "admin", "activa": True, "privilegiada": True, "clave_cambiada": "2026-06-01T00:00:00Z",
            "ultimo_inicio": "2026-12-01T00:00:00Z", **k}


def test_una_cuenta_del_dominio():
    inst = _Inst([_admin()])
    assert reglas.pocos_admins_dominio([], inst).resumen == "1 cuenta con privilegios de administrador del dominio."
    assert reglas.clave_admins([], inst).resumen == ("La única cuenta privilegiada ha cambiado la contraseña "
                                                    "en el último año.")
    assert reglas.cuentas_sin_clave([], inst).resumen == "La única cuenta del dominio exige contraseña."
    assert reglas._cuentas_inactivas(inst).resumen == "La única cuenta activa del dominio se usa."


def test_varias_cuentas_del_dominio():
    inst = _Inst([_admin(), _admin(cuenta="otra")])
    assert reglas.pocos_admins_dominio([], inst).resumen.startswith("2 cuentas con privilegios")
    assert reglas.clave_admins([], inst).resumen.startswith("Las 2 cuentas privilegiadas han cambiado")
    assert reglas.cuentas_sin_clave([], inst).resumen == "Las 2 cuentas del dominio exigen contraseña."
    assert reglas._cuentas_inactivas(inst).resumen == "Las 2 cuentas activas del dominio se usan."


def test_un_equipo_sin_dato():
    res = reglas._agregado([("PC1", True), ("PC2", True), ("PC3", True), ("PC4", True), ("PC5", None)],
                           "antivirus", "tienen antivirus", "Sin antivirus")
    assert "1 equipo sin dato de antivirus." in res.detalles


class _Expo:
    def __init__(self, datos):
        self.datos = datos

    def host(self, ip):
        return self.datos


def test_un_servicio_y_una_vulnerabilidad(falso):
    zona = {(D, "A"): ["192.0.2.10"]}
    rdp = _Expo({"ports": [443, 3389], "vulns": [], "tags": []})
    res = publicas.comprobar_servicios(Contexto(resolutor=falso(zona), exposicion=rdp), D)
    assert res.resumen == "Hay 1 servicio delicado expuesto a internet."
    cve = _Expo({"ports": [443], "vulns": ["CVE-2023-1"], "tags": []})
    res = publicas.comprobar_servicios(Contexto(resolutor=falso(zona), exposicion=cve), D)
    assert res.resumen == "No hay servicios delicados, pero consta 1 vulnerabilidad conocida en las IP del dominio."


def test_una_cuenta_en_filtraciones_antiguas():
    class Antigua:
        def dominio(self, dominio):
            return {"ana": ["Vieja"]}

        def filtracion(self, nombre):
            return {"Name": "Vieja", "Title": "Vieja", "BreachDate": "2015-01-01", "DataClasses": ["Email addresses"]}

    res = evaluar(Antigua(), D)
    assert res.resumen == f"1 cuenta de @{D} en filtraciones antiguas o sin contraseña."
