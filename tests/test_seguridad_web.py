"""Servicio de seguridad web: salvaguardas, comprobaciones, verificador, revisión humana e importación."""

import json

import pytest

from auditoria import cli
from auditoria.escaneo.contexto import Certificado, ErrorFuente, RespuestaHTTP
from auditoria.seguridad_web import alcance as alc
from auditoria.seguridad_web import informe, motores, revision, servicio, wordpress
from auditoria.seguridad_web.demo import (KEV_DEMO, FuenteWordPressDemo, ResolutorSeguridadDemo,
                                          WebSeguridadDemo)
from auditoria.seguridad_web.modelos import EstadoRevision, nota

D = "gestoria-demo.es"


def _analizar(web=None, **kw):
    a = alc.Alcance(D)
    return servicio.analizar(D, web or WebSeguridadDemo(), a, ResolutorSeguridadDemo(),
                             fuente_wp=FuenteWordPressDemo(), kev=KEV_DEMO, dormir=lambda _s: None, **kw)


class Contador:
    def __init__(self, base):
        self.base, self.urls = base, []

    def obtener(self, url):
        self.urls.append(url)
        return self.base.obtener(url)

    def certificado(self, host):
        return self.base.certificado(host)

    def protocolos_antiguos(self, host):
        return self.base.protocolos_antiguos(host)


# --- Salvaguardas -------------------------------------------------------------------------------------------

def test_alcance_solo_dominio_www_y_subdominios_propios():
    a = alc.Alcance("pyme.es", ["tienda.pyme.es"])
    assert a.permite("https://pyme.es/x") and a.permite("http://www.pyme.es/") and a.permite("https://tienda.pyme.es/")
    assert not a.permite("https://otra.pyme.es/") and not a.permite("https://pyme.es.evil.com/")
    assert not a.permite("https://pyme.es:8080/") and not a.permite("ftp://pyme.es/")
    with pytest.raises(ValueError):
        alc.Alcance("pyme.es", ["pyme.com"])


def test_cliente_prudente_bloquea_fuera_de_alcance_ritmo_tope_y_parada(tmp_path):
    esperas = []
    c = alc.ClientePrudente(WebSeguridadDemo(), alc.Alcance(D), parada=tmp_path / "PARAR", por_segundo=2,
                            max_peticiones=3, dormir=esperas.append, reloj=lambda: 0.0)
    with pytest.raises(ErrorFuente):
        c.obtener("https://google.com/")
    assert c.registro[0]["estado"].startswith("bloqueada") and c.peticiones == 0
    c.obtener(f"https://{D}/")
    c.obtener(f"https://{D}/")
    assert esperas and esperas[0] == pytest.approx(0.5)  # 2 peticiones/s como mucho
    (tmp_path / "PARAR").write_text("x")
    with pytest.raises(alc.Parado):
        c.obtener(f"https://{D}/")
    (tmp_path / "PARAR").unlink()
    c.obtener(f"https://{D}/")
    with pytest.raises(alc.Parado):
        c.obtener(f"https://{D}/")  # tope de 3
    with pytest.raises(ValueError):
        alc.ClientePrudente(WebSeguridadDemo(), alc.Alcance(D), por_segundo=50)


def test_verificacion_por_dns(tmp_path):
    nombre, valor = alc.registro_txt(tmp_path, "pyme.es")
    assert nombre == "_auditoria.pyme.es" and valor.startswith("auditoria-verificacion=")
    assert alc.registro_txt(tmp_path, "pyme.es")[1] == valor  # se guarda: no cambia entre llamadas
    assert not alc.dominio_verificado(ResolutorSeguridadDemo(), tmp_path, "pyme.es")
    assert alc.dominio_verificado(ResolutorSeguridadDemo(valor), tmp_path, "pyme.es")
    assert not alc.dominio_verificado(ResolutorSeguridadDemo(valor + "x"), tmp_path, "pyme.es")


# --- Revisión de la web de demostración ---------------------------------------------------------------------

def test_demo_encuentra_los_fallos_tipicos_y_no_sale_del_alcance():
    web = Contador(WebSeguridadDemo())
    res = _analizar(web)
    tipos = {h.tipo for h in res.hallazgos}
    assert {"fichero-env", "listado", "cookies", "mixto", "login-http", "libreria", "wp-plugin-vulnerable",
            "wp-core-antiguo", "wp-usuarios", "wp-xmlrpc", "base-cabeceras", "base-tls"} <= tipos
    assert all(u.split("/")[2] in (D, f"www.{D}") for u in web.urls)
    assert not any("logout" in u or "action=" in u for u in web.urls)  # no entra en «Salir»
    revs = next(h for h in res.hallazgos if h.titulo.startswith("Plugin revslider"))
    assert revs.kev and revs.severidad.value == "critica"
    assert nota([h for h in res.hallazgos if h.confirmado is not False]) == "F"
    assert len(res.manuales) == len(revision.MANUALES) and not res.parado


def test_no_guarda_secretos(tmp_path):
    res = _analizar()
    texto = servicio.guardar(tmp_path, res).read_text(encoding="utf-8")
    assert "DB_PASSWORD" in texto  # el nombre de la variable sí, como prueba
    assert "ficticia" not in texto and "sesion-secreta-demo" not in texto
    assert all(set(r) == {"metodo", "url", "estado", "hora"} for r in res.registro_peticiones)


class WebMentirosa(WebSeguridadDemo):
    """Responde 200 con la misma página a cualquier dirección (muy habitual)."""

    def obtener(self, url):
        r = super().obtener(url)
        if r.estado == 404:
            return RespuestaHTTP(200, {"content-type": "text/html"}, "<html>" + "x" * 3000 + "</html>")
        return r


def test_sin_falsos_positivos_si_la_web_responde_200_a_todo():
    res = _analizar(WebMentirosa())
    ficheros = [h for h in res.hallazgos if h.tipo == "fichero" and h.confirmado is not False]
    assert {h.url.rsplit("/", 1)[-1] for h in ficheros} <= {".env", "backup.zip"}


class WebInestable(WebSeguridadDemo):
    """El .env aparece la primera vez y luego ya no: el verificador debe descartarlo."""

    def __init__(self):
        self.vistas = 0

    def obtener(self, url):
        if "/.env" in url:
            self.vistas += 1
            if self.vistas > 1:
                return RespuestaHTTP(404, {}, "no")
        return super().obtener(url)


def test_verificador_descarta_lo_que_no_se_repite():
    res = _analizar(WebInestable())
    env = next(h for h in res.hallazgos if h.url.endswith("/.env"))
    assert env.confirmado is False and env.revision.estado == EstadoRevision.DESCARTADO
    assert "verificador" in env.revision.revisor


def test_parada_a_mitad_guarda_lo_hecho(tmp_path):
    res = _analizar(max_peticiones=10)
    assert res.parado and "tope" in res.motivo_parada and res.peticiones == 10


# --- Revisión humana e informe ------------------------------------------------------------------------------

def test_no_hay_informe_sin_revision_humana():
    res = _analizar()
    ok, motivo = revision.puede_entregarse(res)
    assert not ok and "revisar" in motivo
    for h in res.pendientes():
        revision.decidir(h, True, "Sergi")
    for m in res.manuales:
        revision.responder_manual(res, m, "no" if m.id == "doble-factor" else "si", "Sergi")
    assert revision.puede_entregarse(res)[0]
    md = informe.markdown(res, "Gestoría Demo")
    assert "El panel de administración no pide doble factor" in md and "Revisado por:** Sergi" in md
    assert "BORRADOR" not in md
    descartado = next(h for h in res.hallazgos if h.tipo == "mixto")
    revision.decidir(descartado, False, "Sergi", "ya corregido")
    assert descartado.titulo not in informe.markdown(res)
    with pytest.raises(ValueError):
        revision.decidir(descartado, True, "  ")


def test_repetir_conserva_decisiones_importados_y_respuestas():
    previo = _analizar()
    h = previo.hallazgos[0]
    revision.decidir(h, False, "Sergi", "aceptado por el cliente")
    revision.responder_manual(previo, previo.manuales[0], "si", "Sergi")
    importado, _ = motores.importar(json.dumps([{"id": "x-1", "tipo": "x", "titulo": "Externo", "severidad": "alta",
                                                 "descripcion": "d"}]), "daybreak", alc.Alcance(D))
    previo.hallazgos += importado
    nuevo = _analizar(previo=previo)
    assert next(x for x in nuevo.hallazgos if x.id == h.id).revision.nota == "aceptado por el cliente"
    assert any(x.id == "x-1" for x in nuevo.hallazgos) and nuevo.manuales[0].respuesta == "si"


# --- Motores externos ---------------------------------------------------------------------------------------

SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Codex Security", "rules": [
    {"id": "sqli", "shortDescription": {"text": "Inyección SQL"}, "properties": {"security-severity": "9.1",
                                                                                 "tags": ["CWE-89", "security"]}}]}},
    "results": [
        {"ruleId": "sqli", "level": "error", "message": {"text": "Consulta sin parametrizar"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/pedidos.php"}, "region": {"startLine": 42}}}]},
        {"ruleId": "sqli", "level": "error", "message": {"text": "Fuera"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://otra-web.com/x"}}}]}]}]}


def test_importar_sarif_pendiente_de_revision_y_rechaza_fuera_de_alcance():
    hs, avisos = motores.importar(json.dumps(SARIF), "codex-security", alc.Alcance(D))
    assert len(hs) == 1 and len(avisos) == 1 and "otra-web.com" in avisos[0]
    h = hs[0]
    assert h.severidad.value == "critica" and h.referencias == ["CWE-89"] and h.motor == "codex-security"
    assert h.revision.estado == EstadoRevision.PENDIENTE and h.confirmado is None
    assert h.evidencia["ubicacion"] == "src/pedidos.php:42"
    assert not motores.MOTORES["daybreak"].disponible
    falso, _ = motores.importar(json.dumps([{"id": "y", "tipo": "x", "titulo": "t", "severidad": "baja",
                                             "descripcion": "d", "revision": {"estado": "aprobado"}}]),
                                "auditoria", alc.Alcance(D))
    assert falso[0].motor == "externo" and falso[0].revision.estado == EstadoRevision.PENDIENTE


def test_rangos_de_wordfence():
    feed = {"a": {"cve": "CVE-1", "title": "t", "cvss": {"score": 8.1}, "software": [
        {"type": "plugin", "slug": "foo", "patched_versions": ["2.0.1"],
         "affected_versions": {"x": {"from_version": "*", "from_inclusive": True, "to_version": "2.0.0",
                                     "to_inclusive": True}}}]}}
    assert wordpress.vulnerabilidades_wordfence(feed, "plugin", "foo", "1.9")[0]["corregida"] == "2.0.1"
    assert wordpress.vulnerabilidades_wordfence(feed, "plugin", "foo", "2.0.0")
    assert not wordpress.vulnerabilidades_wordfence(feed, "plugin", "foo", "2.0.1")
    assert not wordpress.vulnerabilidades_wordfence(feed, "tema", "foo", "1.0")


# --- Línea de órdenes ---------------------------------------------------------------------------------------

def test_cli_real_exige_autorizacion_y_dns(tmp_path, monkeypatch, alta_firmada, capsys):
    carpeta = str(tmp_path)
    assert cli.main(["seguridad-web", "analizar", "pyme.es", "--carpeta", carpeta]) == 2
    assert "autorización" in capsys.readouterr().err
    alta_firmada(tmp_path, "pyme.es")
    from auditoria.escaneo import resolutor

    monkeypatch.setattr(resolutor, "ResolutorDNS", lambda: ResolutorSeguridadDemo())
    assert cli.main(["seguridad-web", "analizar", "pyme.es", "--carpeta", carpeta]) == 2
    assert "_auditoria.pyme.es" in capsys.readouterr().err
    assert cli.main(["seguridad-web", "analizar", "pyme.es", "--carpeta", carpeta, "--hosts", "tienda.pyme.es"]) == 2
    assert "alcance firmado" in capsys.readouterr().err


def test_cli_demo_revisar_e_informe(tmp_path):
    c = str(tmp_path)
    assert cli.main(["seguridad-web", "analizar", "--demo", "--carpeta", c]) == 0
    assert cli.main(["seguridad-web", "informe", D, "--carpeta", c]) == 2
    res = servicio.abrir(tmp_path, D)
    ids = ",".join(h.id for h in res.pendientes())
    respuestas = ",".join(f"{m.id}=si" for m in res.manuales)
    assert cli.main(["seguridad-web", "revisar", D, "--carpeta", c, "--revisor", "Sergi", "--aprobar", ids,
                     "--respuestas", respuestas]) == 0
    assert cli.main(["seguridad-web", "informe", D, "--carpeta", c]) == 0
    html = (tmp_path / f"{D}.seguridad-web.html").read_text(encoding="utf-8")
    assert "Revisión de seguridad web" in html and "Sergi" in html
    assert cli.main(["seguridad-web", "parar", D, "--carpeta", c]) == 0
    assert alc.ruta_parada(tmp_path, D).exists()


def test_cliente_real_envia_la_consulta(monkeypatch):
    """?author=1 y el parámetro anticaché tienen que llegar al servidor."""
    from auditoria.escaneo import fuentes

    pedidas = []

    class Conexion:
        def __init__(self, *a, **k):
            pass

        def request(self, metodo, ruta, headers):
            pedidas.append((ruta, headers["User-Agent"]))
            raise OSError("sin red")

        def close(self):
            pass

    monkeypatch.setattr(fuentes, "_ConexionHTTPS", Conexion)
    with pytest.raises(ErrorFuente):
        fuentes.ClienteWebReal(agente="X").obtener("https://pyme.es/?author=1")
    assert pedidas == [("/?author=1", "X")]


def test_certificado_y_tls_respetan_el_alcance():
    c = alc.ClientePrudente(WebSeguridadDemo(), alc.Alcance(D), dormir=lambda _s: None)
    assert isinstance(c.certificado(D), Certificado)
    with pytest.raises(ErrorFuente):
        c.protocolos_antiguos("otra.com")
