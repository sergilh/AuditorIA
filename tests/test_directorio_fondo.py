"""Directorio Activo a fondo (ACC-08 a ACC-15): solo lectura de LDAP y SYSVOL."""

import copy
from datetime import datetime, timezone
from types import SimpleNamespace

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector import reglas
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector

FECHA = datetime(2026, 12, 9, tzinfo=timezone.utc)


class _Inst:
    def __init__(self, fondo, sistemas=()):
        self.dir = SimpleNamespace(datos={"a_fondo": fondo}, recogida=FECHA) if fondo is not None else None
        self.sistemas = [SimpleNamespace(datos={"equipo": {"unido_a_dominio": u}}) for u in sistemas]

    def buscar(self, tipo=None, **_):
        if tipo == "directorio_activo":
            return [self.dir] if self.dir else []
        return self.sistemas if tipo == "equipo_sistema" else []


def _cuenta(**k):
    return {"cuenta": "svc", "activa": True, "con_spn": False, "sin_preautenticacion": False,
            "delegacion_total": False, "clave_reversible": False, "solo_des": False, "privilegiada": False,
            "clave_cambiada": "2026-06-01T00:00:00Z", **k}


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["ACC-08"].estado == Estado.NO_CUMPLE and "svc-backup (privilegiada)" in h["ACC-08"].detalles[0]
    assert h["ACC-09"].estado == Estado.CUMPLE
    assert h["ACC-10"].estado == Estado.NO_CUMPLE
    assert h["ACC-11"].estado == Estado.PARCIAL
    assert h["ACC-12"].estado == Estado.CUMPLE
    assert h["ACC-13"].estado == Estado.NO_CUMPLE and h["ACC-13"].severidad.value == "critica"
    assert h["ACC-14"].estado == Estado.PARCIAL
    assert h["ACC-15"].estado == Estado.PARCIAL
    datos = inst.obtener("recolector/servidor/directorio").datos["a_fondo"]
    assert datos["cuentas_riesgo"][0]["cuenta"].startswith("usuario-")  # seudónimo para la IA
    assert datos["grupos_privilegiados"]["grupos"]["Operadores de copia de seguridad"][0].startswith("usuario-")


def test_cuentas_servicio():
    f = reglas.cuentas_servicio
    assert f([], _Inst({"cuentas_riesgo": []})).estado == Estado.CUMPLE
    assert f([], _Inst({"cuentas_riesgo": [_cuenta(con_spn=True, clave_cambiada="2024-01-01T00:00:00Z")]})).estado == Estado.PARCIAL
    assert f([], _Inst({"cuentas_riesgo": [_cuenta(sin_preautenticacion=True)]})).estado == Estado.NO_CUMPLE
    assert f([], _Inst({"cuentas_riesgo": [_cuenta(sin_preautenticacion=True, activa=False)]})).estado == Estado.CUMPLE
    assert f([], _Inst({})) is None


def test_delegacion_krbtgt_grupos():
    assert reglas.delegacion_total([], _Inst({"equipos_delegacion": "APP01"})).estado == Estado.NO_CUMPLE  # PS: suelto
    assert reglas.delegacion_total([], _Inst({"cuentas_riesgo": [_cuenta(delegacion_total=True)]})).estado == Estado.NO_CUMPLE
    assert reglas.clave_krbtgt([], _Inst({"krbtgt": {"clave_cambiada": "2026-10-01T00:00:00Z"}})).estado == Estado.CUMPLE
    assert reglas.clave_krbtgt([], _Inst({"krbtgt": {"clave_cambiada": "2025-10-01T00:00:00Z"}})).estado == Estado.PARCIAL
    g = {"grupos_privilegiados": {"grupos": {"Administradores de esquema": ["x"]}}}
    assert reglas.grupos_ocultos([], _Inst(g)).estado == Estado.NO_CUMPLE
    assert reglas.grupos_ocultos([], _Inst({"grupos_privilegiados": {"grupos": {"DnsAdmins": []}}})).estado == Estado.CUMPLE


def test_certificados_gpo_dcs_cuota():
    abierta = {"plantillas_certificado": {"hay_entidad_certificadora": True,
                                          "vulnerables": [{"plantilla": "Usuario2", "cualquiera_puede_pedirla": True}]}}
    assert reglas.plantillas_certificado([], _Inst(abierta)).estado == Estado.NO_CUMPLE
    cerrada = copy.deepcopy(abierta)
    cerrada["plantillas_certificado"]["vulnerables"][0]["cualquiera_puede_pedirla"] = False
    assert reglas.plantillas_certificado([], _Inst(cerrada)).estado == Estado.PARCIAL
    assert reglas.contrasenas_gpo([], _Inst({"contrasenas_gpo": {"revisado": False, "ficheros": []}})) is None
    assert reglas.contrasenas_gpo([], _Inst({"contrasenas_gpo": {"revisado": True, "ficheros": []}})).estado == Estado.CUMPLE
    dc = {"controladores": [{"nombre": "DC1", "sistema": "Windows Server 2012 R2 Standard"}], "niveles": {"dominio": 6}}
    assert reglas.controladores([], _Inst(dc)).estado == Estado.NO_CUMPLE
    dc = {"controladores": {"nombre": "DC1", "sistema": "Windows Server 2022 Standard"}, "niveles": {"dominio": 7}}
    assert reglas.controladores([], _Inst(dc)).estado == Estado.CUMPLE
    dc = _Inst({"controladores": {"nombre": "DC1", "sistema": "Windows Server 2016 Standard"}, "niveles": {"dominio": 7}})
    for dia, estado in ((12, Estado.PARCIAL), (13, Estado.NO_CUMPLE)):  # soporte hasta el 12-1-2027 incluido
        dc.dir.recogida = datetime(2027, 1, dia, 12, tzinfo=timezone.utc)
        assert reglas.controladores([], dc).estado == estado
    assert reglas.unir_y_anonimo([], _Inst({"niveles": {"cuota_unir_equipos": 0},
                                            "grupos_privilegiados": {"pre2000_anonimo": False}})).estado == Estado.CUMPLE


def test_sin_dominio_no_aplica():
    regla = reglas.COMPROBACIONES["ACC-10"][0]
    assert regla([], _Inst(None, sistemas=[False, False])).estado == Estado.NO_APLICA
    assert regla([], _Inst(None, sistemas=[True])) is None  # está en dominio pero no se leyó: sin evaluar
    assert regla([], _Inst(None)) is None
