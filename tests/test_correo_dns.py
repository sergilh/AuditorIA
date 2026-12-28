import pytest

from auditoria.escaneo import correo_dns as cd
from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.escaneo.resolutor import ErrorDNS
from auditoria.modelos import Estado, Respaldo, Severidad

D = "empresa.es"


# ---------- normalización

@pytest.mark.parametrize("entrada", ["Empresa.es", "https://www.empresa.es/contacto", "ana@empresa.es", "empresa.es."])
def test_normalizar_dominio(entrada):
    assert cd.normalizar_dominio(entrada) == D


@pytest.mark.parametrize("entrada", ["", "empresa", "-mal.es", "a b.es"])
def test_normalizar_dominio_invalido(entrada):
    with pytest.raises(ValueError):
        cd.normalizar_dominio(entrada)


def test_normalizar_dominio_idn():
    assert cd.normalizar_dominio("españa.es") == "xn--espaa-rta.es"


# ---------- SPF

def test_spf_ausente(falso):
    assert cd.comprobar_spf(falso({}), D).estado == Estado.NO_CUMPLE


def test_spf_correcto(falso):
    r = falso({
        (D, "TXT"): ["v=spf1 include:spf.protection.outlook.com -all", "google-site-verification=x"],
        ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 -all"],
    })
    res = cd.comprobar_spf(r, D)
    assert res.estado == Estado.CUMPLE
    assert res.evidencia["consultas_dns"] == 1


def test_spf_dos_registros(falso):
    r = falso({(D, "TXT"): ["v=spf1 -all", "v=spf1 mx -all"]})
    assert cd.comprobar_spf(r, D).estado == Estado.NO_CUMPLE


def test_spf_mas_de_10_consultas(falso):
    zona = {(D, "TXT"): ["v=spf1 " + " ".join(f"include:i{n}.es" for n in range(6)) + " -all"]}
    for n in range(6):
        zona[(f"i{n}.es", "TXT")] = ["v=spf1 a mx -all"]
    res = cd.comprobar_spf(falso(zona), D)
    assert res.evidencia["consultas_dns"] == 18
    assert res.estado == Estado.NO_CUMPLE


def test_spf_include_sin_registro_es_error(falso):
    r = falso({(D, "TXT"): ["v=spf1 include:noexiste.es -all"]})
    assert cd.comprobar_spf(r, D).estado == Estado.NO_CUMPLE


def test_spf_bucle(falso):
    r = falso({(D, "TXT"): ["v=spf1 include:otro.es -all"], ("otro.es", "TXT"): [f"v=spf1 include:{D} -all"]})
    res = cd.comprobar_spf(r, D)
    assert res.estado == Estado.NO_CUMPLE
    assert any("Bucle" in d for d in res.detalles)


@pytest.mark.parametrize("final,estado", [
    ("-all", Estado.CUMPLE), ("~all", Estado.CUMPLE), ("?all", Estado.PARCIAL),
    ("+all", Estado.NO_CUMPLE), ("all", Estado.NO_CUMPLE), ("", Estado.PARCIAL),
])
def test_spf_calificador_all(falso, final, estado):
    r = falso({(D, "TXT"): [f"v=spf1 mx {final}".strip()]})
    assert cd.comprobar_spf(r, D).estado == estado


def test_spf_redirect_hereda_all(falso):
    r = falso({(D, "TXT"): ["v=spf1 redirect=_spf.proveedor.es"], ("_spf.proveedor.es", "TXT"): ["v=spf1 mx -all"]})
    res = cd.comprobar_spf(r, D)
    assert res.estado == Estado.CUMPLE
    assert res.evidencia["consultas_dns"] == 2


def test_spf_ptr_avisa(falso):
    r = falso({(D, "TXT"): ["v=spf1 ptr -all"]})
    assert any("ptr" in d for d in cd.comprobar_spf(r, D).detalles)


# ---------- DMARC

def test_dmarc_ausente(falso):
    assert cd.comprobar_dmarc(falso({}), D).estado == Estado.NO_CUMPLE


@pytest.mark.parametrize("p,estado", [("reject", Estado.CUMPLE), ("quarantine", Estado.CUMPLE), ("none", Estado.PARCIAL)])
def test_dmarc_politicas(falso, p, estado):
    r = falso({(f"_dmarc.{D}", "TXT"): [f"v=DMARC1; p={p}; rua=mailto:dmarc@{D}"]})
    assert cd.comprobar_dmarc(r, D).estado == estado


def test_dmarc_pct_obsoleto_y_sin_rua(falso):
    r = falso({(f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=quarantine; pct=50"]})
    res = cd.comprobar_dmarc(r, D)
    assert res.estado == Estado.CUMPLE
    assert any("pct" in d for d in res.detalles)
    assert any("rua" in d for d in res.detalles)


def test_dmarc_sin_p_equivale_a_none(falso):
    r = falso({(f"_dmarc.{D}", "TXT"): ["v=DMARC1; rua=mailto:x@empresa.es"]})
    assert cd.comprobar_dmarc(r, D).estado == Estado.PARCIAL


def test_dmarc_duplicado(falso):
    r = falso({(f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]})
    assert cd.comprobar_dmarc(r, D).estado == Estado.NO_CUMPLE


def test_dmarc_subdominio_hereda_sp(falso):
    r = falso({(f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
    res = cd.comprobar_dmarc(r, f"ventas.{D}")
    assert res.estado == Estado.PARCIAL
    assert res.evidencia["origen"] == D


def test_dmarc_ignora_txt_ajenos(falso):
    r = falso({(f"_dmarc.{D}", "TXT"): ["texto cualquiera"]})
    assert cd.comprobar_dmarc(r, D).estado == Estado.NO_CUMPLE


# ---------- DKIM

def test_dkim_microsoft(falso):
    r = falso({(f"selector1._domainkey.{D}", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBg"]})
    res = cd.comprobar_dkim(r, D)
    assert res.estado == Estado.CUMPLE
    assert res.evidencia["validos"] == ["selector1"]


def test_dkim_revocada(falso):
    r = falso({(f"google._domainkey.{D}", "TXT"): ["v=DKIM1; p="]})
    assert cd.comprobar_dkim(r, D).estado == Estado.PARCIAL


def test_dkim_no_encontrado_no_se_penaliza(falso):
    assert cd.comprobar_dkim(falso({}), D).estado == Estado.NO_EVALUADO


# ---------- MTA-STS / TLS-RPT

def test_mta_sts_completo(falso):
    r = falso({(f"_mta-sts.{D}", "TXT"): ["v=STSv1; id=2026120801"],
               (f"_smtp._tls.{D}", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@empresa.es"]})
    assert cd.comprobar_mta_sts(r, D).estado == Estado.CUMPLE


def test_mta_sts_parcial(falso):
    r = falso({(f"_smtp._tls.{D}", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@empresa.es"]})
    res = cd.comprobar_mta_sts(r, D)
    assert res.estado == Estado.PARCIAL
    assert "MTA-STS" in res.resumen


# ---------- MX, DNSSEC, CAA

def test_mx_detecta_microsoft(falso):
    r = falso({(D, "MX"): ["0 empresa-es.mail.protection.outlook.com."]})
    res = cd.comprobar_mx(r, D)
    assert res.estado == Estado.CUMPLE
    assert res.evidencia["proveedores"] == ["Microsoft 365"]


def test_mx_nulo(falso):
    assert cd.comprobar_mx(falso({(D, "MX"): ["0 ."]}), D).estado == Estado.CUMPLE


def test_mx_ausente(falso):
    assert cd.comprobar_mx(falso({}), D).estado == Estado.NO_CUMPLE


def test_dnssec(falso):
    assert cd.comprobar_dnssec(falso({(D, "DS"): ["2371 13 2 ABCD"]}), D).estado == Estado.CUMPLE
    assert cd.comprobar_dnssec(falso({}), D).estado == Estado.NO_CUMPLE


def test_caa(falso):
    assert cd.comprobar_caa(falso({(D, "CAA"): ['0 issue "letsencrypt.org"']}), D).estado == Estado.CUMPLE
    assert cd.comprobar_caa(falso({(D, "CAA"): ['0 iodef "mailto:x@empresa.es"']}), D).estado == Estado.NO_CUMPLE


# ---------- orquestación

def test_escanear_dominio_completo(falso, catalogo):
    r = falso({
        (D, "TXT"): ["v=spf1 mx -all"],
        (f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=none; rua=mailto:d@empresa.es"],
        (D, "MX"): ["10 mx.empresa.es."],
    })
    hallazgos = {h.control_id: h for h in escanear_dominio("https://www.empresa.es", Contexto(r), catalogo)}
    automaticos = {c.id for c in catalogo.values() if c.comprobacion}
    # sin cliente web ni fuente CT, esos controles quedan sin evaluar
    assert hallazgos["WEB-01"].estado == Estado.NO_EVALUADO
    assert hallazgos["EXT-01"].estado == Estado.NO_EVALUADO
    assert set(hallazgos) == automaticos
    assert all(h.respaldo == Respaldo.VERIFICADO for h in hallazgos.values())
    assert hallazgos["COR-01"].estado == Estado.CUMPLE
    assert hallazgos["COR-02"].estado == Estado.PARCIAL
    assert hallazgos["COR-02"].severidad == Severidad.MEDIA  # alta rebajada un nivel por ser parcial
    assert hallazgos["DNS-02"].severidad == Severidad.BAJA
    assert hallazgos["COR-01"].evidencia["dominio"] == D


def test_error_dns_deja_no_evaluado(catalogo):
    class Caido:
        def txt(self, nombre):
            raise ErrorDNS("tiempo agotado")

        def registros(self, nombre, tipo):
            raise ErrorDNS("tiempo agotado")

    hallazgos = escanear_dominio(D, Contexto(Caido()), catalogo)
    assert hallazgos and all(h.estado == Estado.NO_EVALUADO for h in hallazgos)


# ---------- resolutor real (sin red)

def test_resolutor_dns_traduce_errores(monkeypatch):
    import dns.exception
    import dns.resolver

    from auditoria.escaneo.resolutor import ResolutorDNS

    r = ResolutorDNS()

    def nx(*a, **k):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(r._r, "resolve", nx)
    assert r.txt("noexiste.empresa.es") == []

    def timeout(*a, **k):
        raise dns.exception.Timeout()

    monkeypatch.setattr(r._r, "resolve", timeout)
    with pytest.raises(ErrorDNS):
        r.registros(D, "MX")


def test_cli_no_muestra_severidad_en_lo_que_cumple(monkeypatch, capsys, falso, tmp_path):
    from auditoria import cli

    zona = falso({(D, "TXT"): ["v=spf1 mx -all"]})
    monkeypatch.setattr(cli, "ResolutorDNS", lambda: zona)
    monkeypatch.setattr(cli, "FuenteRDAP", lambda: None)  # sin consultar RDAP de verdad
    assert cli.main(["escanear", D, "--sin-web", "--sin-subdominios", "--sin-exposicion",
                     "--carpeta", str(tmp_path)]) == 0
    salida = capsys.readouterr().out
    linea_spf = salida.split("COR-01")[1].split("\n")[1]
    assert "severidad" not in linea_spf
    assert "[severidad: alta]" in salida  # DMARC ausente
