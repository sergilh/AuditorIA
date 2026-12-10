import json

from auditoria.cli import main
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector import vulnerabilidades_red as v
from auditoria.recolector.importar import ficheros_demo, importar
from auditoria.recolector.reglas import evaluar_recolector


def test_identificar_marca_tipo_y_version():
    d = {"ip": "192.168.1.1", "puertos": [22, 80], "es_puerta_enlace": True, "servicios": {
        "22": {"banner": "SSH-2.0-OpenSSH_7.4p1"}, "80": {"server": "lighttpd/1.4.35", "titulo": "TP-LINK Archer C6"}}}
    info = v.identificar(d)
    assert info["marca"] == "TP-Link" and info["tipo"] == "router"
    assert [(p["producto"], p["version"]) for p in info["productos"]] == [("OpenSSH", "7.4p1"), ("lighttpd", "1.4.35")]
    assert v.identificar({"puertos": [554], "servicios": {}})["tipo"] == "camara"


def test_comparar_versiones_y_criterios():
    assert v.comparar("7.4p1", "7.4") == 0 and v.comparar("1.4.35", "1.4.50") < 0 and v.comparar("2.4.10", "2.4.9") > 0
    rango = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "6.0", "versionEndExcluding": "8.5"}
    assert v.afecta(rango, "openbsd:openssh", "7.4p1")
    assert not v.afecta(rango, "openbsd:openssh", "8.5") and not v.afecta(rango, "openbsd:openssh", "5.9")
    assert not v.afecta(rango, "f5:nginx", "7.4")  # otro producto
    exacta = {"vulnerable": True, "criteria": "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*"}
    assert v.afecta(exacta, "beasts:vsftpd", "2.3.4") and not v.afecta(exacta, "beasts:vsftpd", "3.0.3")
    todas = {"vulnerable": True, "criteria": "cpe:2.3:a:boa:boa:*:*:*:*:*:*:*:*"}
    assert not v.afecta(todas, "boa:boa", "0.94.13")  # sin rango: demasiado genérico


class FuenteFalsa:
    def __init__(self, cves, kev=()):
        self._cves, self._kev, self.consultas = cves, set(kev), []

    def cves(self, producto):
        self.consultas.append(producto)
        return self._cves.get(producto, [])

    def kev(self):
        return self._kev


def _cve(ident, producto, cvss, **rango):
    return {"cve": {"id": ident, "descriptions": [{"lang": "en", "value": "x"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": cvss}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria":
                                                                 f"cpe:2.3:a:{producto}:*:*:*:*:*:*:*:*", **rango}]}]}]}}


def _inst():
    inst = Instantanea(dominio="gestoria-demo.es")
    importar(inst, ficheros_demo(), demostracion=True)
    return inst


def test_demo_y_control_red11(catalogo, tmp_path):
    inst = _inst()
    datos = v.actualizar(inst, tmp_path, v.FuenteDemo())
    router = next(d for d in datos["dispositivos"] if d["ip"] == "192.168.1.1")
    assert {c["id"] for p in router["productos"] for c in p["cves"]} == {"CVE-2018-19052", "CVE-2018-15599"}
    assert (tmp_path / v.FICHERO).exists() and inst.obtener("red/vulnerabilidades")
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}["RED-11"]
    assert h.estado == Estado.PARCIAL and "CVE-2018-19052" in " ".join(h.detalles)
    assert any("Hikvision" in d and "contraseña de fábrica" in d for d in h.detalles)
    assert "red/vulnerabilidades" in h.evidencia["citas"]
    assert not inst.citas_invalidas(h.evidencia["citas"], "red")


def test_explotada_es_no_cumple_y_fallo_de_red(catalogo, tmp_path):
    inst = _inst()
    fuente = FuenteFalsa({"lighttpd:lighttpd": [_cve("CVE-2099-0001", "lighttpd:lighttpd", 6.1,
                                                     versionEndExcluding="1.4.60")]}, kev={"CVE-2099-0001"})
    v.actualizar(inst, tmp_path, fuente)
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}["RED-11"]
    assert h.estado == Estado.NO_CUMPLE and "(explotada)" in h.detalles[0]

    class Rota(FuenteFalsa):
        def cves(self, producto):
            raise v.ErrorNVD("sin conexión")

    datos = v.actualizar(inst, tmp_path, Rota({}))
    assert datos["avisos"] == ["sin conexión"]  # sigue sin romper el resto


def test_el_analisis_entra_en_la_instantanea_desde_la_carpeta(tmp_path, catalogo):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    carpeta = tmp_path / "recolector" / "gestoria-demo.es"
    assert json.loads((carpeta / v.FICHERO).read_text(encoding="utf-8"))["formato"] == v.FORMATO
    inst = Instantanea.cargar(tmp_path / "gestoria-demo.es.instantanea.json")
    assert inst.obtener("red/vulnerabilidades")
    hallazgos = json.loads((tmp_path / "gestoria-demo.es.recolector.json").read_text(encoding="utf-8"))
    assert any(h["control_id"] == "RED-11" for h in hallazgos)


def test_routers_de_operadora():
    from auditoria.recolector.vulnerabilidades_red import identificar

    casos = [
        ({"titulo": "Livebox Fibra", "modelo": "PRV3399B"}, "Orange / Jazztel", "PRV3399B"),
        ({"titulo": "Router Movistar", "texto": "Smart WiFi GPT-2541GNAC"}, "Movistar", "GPT-2541GNAC"),
        ({"titulo": "ZXHN F6640", "server": "Mini web server"}, "ZTE", "ZXHN F6640"),
        ({"realm": "HG8245H"}, "Huawei", "HG8245H"),
        ({"titulo": "Vodafone Station"}, "Vodafone", ""),
    ]
    for servicio, marca, modelo in casos:
        info = identificar({"ip": "192.168.1.1", "servicios": {"80": servicio}, "es_puerta_enlace": True})
        assert (info["marca"], info["tipo"], info["modelo"]) == (marca, "router", modelo), servicio


def test_red11_router_de_operadora_sin_version(catalogo):
    from auditoria.instantanea import Evidencia, Instantanea
    from auditoria.recolector.reglas import vulnerabilidades_dispositivos

    inst = Instantanea(dominio="x.es")
    inst.agregar(Evidencia(id="red/vulnerabilidades", fuente="recolector", agente="red", sujeto="red",
                           tipo="vulnerabilidades_red", datos={"dispositivos": [
                               {"ip": "192.168.1.1", "marca": "Movistar", "tipo": "router", "modelo": "GPT-2541GNAC",
                                "productos": []}]}))
    r = vulnerabilidades_dispositivos([], inst)
    texto = " ".join(r.detalles)
    assert "192.168.1.1 (router Movistar GPT-2541GNAC)" in texto and "lo actualiza la operadora" in texto


def test_red11_sin_version_mira_lo_publicado_para_el_modelo():
    """El router no enseña su versión, pero su modelo sí: se busca lo publicado para ese modelo."""
    from auditoria.instantanea import Evidencia, Instantanea
    from auditoria.recolector.reglas import vulnerabilidades_dispositivos

    class Fuente:
        def kev(self):
            return {"CVE-2026-1"}

        def cves(self, producto):
            return []

        def cves_modelo(self, modelo):
            return [{"cve": {"id": "CVE-2026-1", "descriptions": [{"lang": "en", "value": f"The {modelo} router allows RCE"}],
                             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
                    # otro modelo parecido que la búsqueda por palabra también trae: no cuenta
                    {"cve": {"id": "CVE-2026-2", "descriptions": [{"lang": "en", "value": f"{modelo}X overflow"}]}}]

    router = {"ip": "192.168.1.1", "es_puerta_enlace": True,
              "servicios": {"80": {"titulo": "SGP200W"}, "upnp": {"modelo": "SGP200W", "firmware": "1.2.3", "igd": True,
                                                                 "server": "Linux UPnP/1.0 MiniUPnPd/2.3.7"}}}
    datos = v.analizar([router], Fuente())
    d = datos["dispositivos"][0]
    assert d["modelo"] == "SGP200W" and d["upnp_internet"] and d["firmware"] == "1.2.3"
    # MiniUPnPd con versión: ya hay un producto con versión, así que no hace falta buscar por modelo
    assert d["productos"][0]["producto"] == "MiniUPnPd" and d["cves_modelo"] is None

    sin_upnp = {"ip": "192.168.1.1", "es_puerta_enlace": True, "servicios": {"80": {"titulo": "SGP200W"}}}
    d = v.analizar([sin_upnp], Fuente())["dispositivos"][0]
    assert d["cves_modelo"]["total"] == 1 and d["cves_modelo"]["graves"][0]["id"] == "CVE-2026-1"

    inst = Instantanea(dominio="x.es")
    inst.agregar(Evidencia(id="red/vulnerabilidades", fuente="recolector", agente="red", sujeto="red",
                           tipo="vulnerabilidades_red", datos={"dispositivos": [{**d, "upnp_internet": True}]}))
    r = vulnerabilidades_dispositivos([], inst)
    texto = " ".join(r.detalles)
    assert r.estado == Estado.PARCIAL and "CVE-2026-1 (explotada)" in texto and "UPnP activado" in texto

    class Limpia(Fuente):
        def cves_modelo(self, modelo):
            return []

    d = v.analizar([sin_upnp], Limpia())["dispositivos"][0]
    inst = Instantanea(dominio="x.es")
    inst.agregar(Evidencia(id="red/vulnerabilidades", fuente="recolector", agente="red", sujeto="red",
                           tipo="vulnerabilidades_red", datos={"dispositivos": [d]}))
    assert vulnerabilidades_dispositivos([], inst).estado == Estado.CUMPLE
