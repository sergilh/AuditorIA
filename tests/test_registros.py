"""Registros, vigilancia y EDR: PRO-14, INC-05 e INC-06."""

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import (AUDITORIA_WINDOWS, edr, evaluar_recolector, registros_centralizados,
                                          registros_equipos)
from auditoria.recolector.vigilancia import de_linux, de_windows

TODO = {guid: 3 for guid in AUDITORIA_WINDOWS}


def _reg(**cambios):
    base = {"diarios": [{"nombre": "Security", "max_mb": 1024}], "dias_seguridad": 120, "auditoria": dict(TODO),
            "reenvio_eventos": False, "defender_endpoint": None, "servicios_vigilancia": [], "hora_origen": "DC01.empresa.local"}
    base.update(cambios)
    base["vigilancia"] = de_windows(base)
    return base


def _eq(nombre="PC1", tipo="sobremesa", so="windows", **reg):
    return {"nombre": nombre, "tipo": tipo, "so": so, "registros": _reg(**reg)}


def test_clasificacion():
    v = de_windows({"servicios_vigilancia": [
        {"nombre": "Sense", "mostrar": "Windows Defender Advanced Threat Protection Service", "estado": "Running"},
        {"nombre": "SplunkForwarder", "mostrar": "SplunkForwarder Service", "estado": "Running"},
        {"nombre": "Sysmon64", "mostrar": "Sysmon64", "estado": "Running"},
        {"nombre": "CSFalconService", "mostrar": "CrowdStrike Falcon Sensor Service", "estado": "Stopped"}],
        "defender_endpoint": 1, "reenvio_eventos": True})
    assert v["edr"] == ["Microsoft Defender for Endpoint"]  # Falcon parado no cuenta
    assert v["agentes_registros"] == ["Splunk Universal Forwarder", "Reenvío de eventos de Windows (WEF)"]
    assert v["sysmon"] is True
    # Sense sin alta en Defender for Endpoint (OnboardingState) no es EDR: el servicio viene con Windows.
    assert de_windows({"servicios_vigilancia": [{"nombre": "Sense", "estado": "Running"}]})["edr"] == []
    assert de_windows(None) is None
    seguridad_windows = {"nombre": "SecurityHealthService", "mostrar": "Servicio de Seguridad de Windows", "estado": "Running"}
    assert de_windows({"servicios_vigilancia": [seguridad_windows]})["agentes_registros"] == []
    mma = {"nombre": "HealthService", "mostrar": "Microsoft Monitoring Agent", "estado": "Running"}
    assert de_windows({"servicios_vigilancia": [mma]})["agentes_registros"] == ["Microsoft Monitoring Agent"]
    lin = de_linux(["CrowdStrike Falcon", "ClamAV"], {"agentes": ["Wazuh", "CrowdStrike Falcon"], "reenvio_syslog": True})
    assert lin["edr"] == ["CrowdStrike Falcon"] and lin["agentes_registros"] == ["Wazuh", "Reenvío de syslog"]


def test_pro14():
    assert edr([{"nombre": "a", "edr": None}], None) is None
    assert edr([{"nombre": "a", "edr": ["SentinelOne"]}], None).estado == Estado.CUMPLE
    r = edr([{"nombre": "a", "edr": ["SentinelOne"]}, {"nombre": "b", "edr": []}], None)
    assert r.estado == Estado.PARCIAL and "EDR" in r.resumen
    assert edr([{"nombre": "b", "edr": []}], None).estado == Estado.NO_CUMPLE


def test_inc05():
    assert registros_equipos([_eq()], None).estado == Estado.CUMPLE
    corto = _eq("PC2", dias_seguridad=10)
    r = registros_equipos([_eq(), _eq("PC3"), corto], None)
    assert r.estado == Estado.PARCIAL and "10 días" in r.detalles[0]
    sin_procesos = dict(TODO)
    sin_procesos["{0CCE922B-69AE-11D9-BED3-505054503030}"] = 0
    r = registros_equipos([_eq(auditoria=sin_procesos, hora_origen="Local CMOS Clock")], None)
    assert r.estado == Estado.NO_CUMPLE and "creación de procesos" in r.detalles[0] and "hora" in r.detalles[0]
    # Los registros enviados fuera cubren la conservación local corta.
    enviado = _eq(dias_seguridad=5, servicios_vigilancia=[{"nombre": "WazuhSvc", "mostrar": "Wazuh", "estado": "Running"}])
    assert registros_equipos([enviado], None).estado == Estado.CUMPLE
    # Sin permisos de administrador y sin otros problemas: no se concluye.
    assert registros_equipos([_eq(auditoria=None, dias_seguridad=None)], None) is None


def test_inc06():
    wazuh = [{"nombre": "WazuhSvc", "mostrar": "Wazuh", "estado": "Running"}]
    assert registros_centralizados([_eq()], None).estado == Estado.NO_CUMPLE
    srv = _eq("SRV", "servidor", servicios_vigilancia=wazuh)
    assert registros_centralizados([srv, _eq()], None).estado == Estado.CUMPLE  # cuentan los servidores
    r = registros_centralizados([srv, _eq("SRV2", "servidor")], None)
    assert r.estado == Estado.PARCIAL and "SRV2" in r.detalles[-1]


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["PRO-14"].estado == Estado.PARCIAL and "Defender for Endpoint" in h["PRO-14"].detalles[0]
    assert h["INC-05"].estado == Estado.NO_CUMPLE
    assert h["INC-06"].estado == Estado.NO_CUMPLE
