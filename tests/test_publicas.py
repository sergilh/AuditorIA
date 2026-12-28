from datetime import date, datetime, timedelta, timezone

from auditoria.escaneo import publicas
from auditoria.escaneo.contexto import Contexto, RespuestaHTTP
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.modelos import Estado

D = "empresa.es"


class RDAPFalso:
    def __init__(self, dias):
        self.dias = dias

    def caducidad(self, dominio):
        if self.dias is None:
            return None
        return datetime.now(timezone.utc) + timedelta(days=self.dias, hours=1)


class ExposicionFalsa:
    def __init__(self, hosts):
        self.hosts = hosts
        self.consultadas = []

    def host(self, ip):
        self.consultadas.append(ip)
        return self.hosts.get(ip)


class WebFalsa:
    def __init__(self, cabeceras):
        self.cabeceras = cabeceras

    def obtener(self, url):
        return RespuestaHTTP(200, self.cabeceras)

    def certificado(self, host):
        raise AssertionError


def test_caducidad(falso):
    for dias, estado in [(400, Estado.CUMPLE), (30, Estado.PARCIAL), (5, Estado.NO_CUMPLE), (None, Estado.NO_EVALUADO)]:
        ctx = Contexto(resolutor=falso({}), rdap=RDAPFalso(dias))
        assert publicas.comprobar_caducidad(ctx, D).estado == estado


def test_versiones(falso):
    casos = [({"server": "nginx"}, Estado.CUMPLE),
             ({"server": "nginx/1.26.2"}, Estado.PARCIAL),
             ({"server": "Apache/2.4.62", "x-powered-by": "PHP/7.4.33"}, Estado.NO_CUMPLE)]
    for cabeceras, estado in casos:
        ctx = Contexto(resolutor=falso({}), web=WebFalsa(cabeceras))
        res = publicas.comprobar_versiones(ctx, D)
        assert res.estado == estado, cabeceras
    assert "PHP" in res.resumen


def test_php_pierde_el_soporte_en_su_fecha(falso):
    ctx = Contexto(resolutor=falso({}), web=WebFalsa({"x-powered-by": "PHP/8.2.30"}))
    assert publicas.comprobar_versiones(ctx, D, date(2026, 12, 31)).estado == Estado.PARCIAL
    res = publicas.comprobar_versiones(ctx, D, date(2027, 1, 1))
    assert res.estado == Estado.NO_CUMPLE and "anterior a 8.3" in res.resumen
    nuevo = Contexto(resolutor=falso({}), web=WebFalsa({"x-powered-by": "PHP/8.10.1"}))
    assert publicas.comprobar_versiones(nuevo, D, date(2027, 1, 1)).estado == Estado.PARCIAL


def test_servicios_rdp_expuesto(falso):
    zona = {(D, "A"): ["192.0.2.10"], (f"www.{D}", "A"): ["192.0.2.10"]}
    fuente = ExposicionFalsa({"192.0.2.10": {"ports": [443, 3389], "vulns": ["CVE-2019-0708"], "tags": []}})
    res = publicas.comprobar_servicios(Contexto(resolutor=falso(zona), exposicion=fuente), D)
    assert res.estado == Estado.NO_CUMPLE
    assert any("3389" in d for d in res.detalles)
    assert fuente.consultadas == ["192.0.2.10"]  # una consulta por IP


def test_servicios_solo_cves_y_limpio(falso):
    zona = {(D, "A"): ["192.0.2.10"]}
    sucio = ExposicionFalsa({"192.0.2.10": {"ports": [80, 443], "vulns": ["CVE-2023-1"]}})
    assert publicas.comprobar_servicios(Contexto(resolutor=falso(zona), exposicion=sucio), D).estado == Estado.PARCIAL
    limpio = ExposicionFalsa({})  # 404: Shodan no tiene datos de la IP
    assert publicas.comprobar_servicios(Contexto(resolutor=falso(zona), exposicion=limpio), D).estado == Estado.CUMPLE


def test_sin_fuentes_no_evaluado(falso, catalogo):
    hallazgos = {h.control_id: h for h in escanear_dominio(D, Contexto(resolutor=falso({})), catalogo)}
    for cid in ("DNS-04", "WEB-04", "EXT-03"):
        assert hallazgos[cid].estado == Estado.NO_EVALUADO


def test_entrevista_cubre_lo_que_el_escaneo_no_pudo(catalogo):
    from auditoria.entrevista.entrevistador import controles_de_entrevista
    from auditoria.informe import combinar_hallazgos
    from auditoria.modelos import Hallazgo, Respaldo

    ids = {c.id for c in controles_de_entrevista(catalogo)}
    assert "DNS-04" not in ids
    assert "DNS-04" in {c.id for c in controles_de_entrevista(catalogo, incluir={"DNS-04"})}

    escaneo = Hallazgo(control_id="DNS-04", estado=Estado.NO_EVALUADO, respaldo=Respaldo.VERIFICADO, severidad="alta",
                       resumen="Sin RDAP")
    declarado = Hallazgo(control_id="DNS-04", estado=Estado.CUMPLE, respaldo=Respaldo.DECLARADO, severidad="alta",
                         resumen="Renovación automática")
    assert combinar_hallazgos(catalogo, [escaneo], [declarado])["DNS-04"].estado == Estado.CUMPLE
