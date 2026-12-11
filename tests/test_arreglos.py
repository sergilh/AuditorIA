"""Arreglos listos para copiar (estilo AutoFix de Aikido)."""

from __future__ import annotations

from auditoria import arreglos
from auditoria.html import markdown_a_html
from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad


def _h(cid, estado=Estado.NO_CUMPLE, **evidencia):
    return Hallazgo(control_id=cid, estado=estado, respaldo=Respaldo.VERIFICADO, severidad=Severidad.ALTA,
                    resumen="x", evidencia=evidencia)


def test_spf_con_proveedor_y_lo_que_ya_tenia():
    todos = {"DNS-01": _h("DNS-01", Estado.CUMPLE, proveedores=["Google Workspace"]),
             "COR-01": _h("COR-01", Estado.PARCIAL, registro="v=spf1 include:servicio.example ptr ?all")}
    a = arreglos.arreglo("empresa.es", todos["COR-01"], todos)
    assert a.bloques[0].contenido == "v=spf1 include:servicio.example include:_spf.google.com ~all"


def test_spf_sin_proveedor_deja_hueco():
    a = arreglos.arreglo("empresa.es", _h("COR-01"), {})
    assert "<proveedor-de-correo>" in a.bloques[0].contenido and "No se ha reconocido" in a.aviso


def test_spf_ignora_terminos_raros_del_dns():
    h = _h("COR-01", Estado.PARCIAL, registro='v=spf1 include:ok.example <script>alert(1)</script> "x" ?all')
    contenido = arreglos.arreglo("empresa.es", h, {}).bloques[0].contenido
    assert "<script>" not in contenido and '"' not in contenido and "include:ok.example" in contenido


def test_dmarc_por_etapas_y_desde_none():
    nuevo = arreglos.arreglo("empresa.es", _h("COR-02"), {})
    assert [b.contenido.split(";")[1].strip() for b in nuevo.bloques] == ["p=none", "p=quarantine", "p=reject"]
    assert all("rua=mailto:dmarc@empresa.es" in b.contenido for b in nuevo.bloques)
    desde_none = arreglos.arreglo("empresa.es", _h("COR-02", Estado.PARCIAL, politica="none"), {})
    assert "p=quarantine" in desde_none.bloques[0].contenido


def test_cabeceras_solo_las_que_faltan():
    h = _h("WEB-03", Estado.PARCIAL, faltan=["X-Content-Type-Options: nosniff", "Referrer-Policy"])
    a = arreglos.arreglo("empresa.es", h, {})
    apache = a.bloques[0].contenido
    assert "nosniff" in apache and "Referrer-Policy" in apache and "Strict-Transport-Security" not in apache


def test_huerfanos_lista_solo_nombres_validos_del_dominio():
    h = _h("EXT-02", huerfanos=[{"subdominio": "viejo.empresa.es", "cname": "app.azurewebsites.net"},
                                {"subdominio": "otro.ajeno.com", "cname": "x.azurewebsites.net"},
                                {"subdominio": "<b>.empresa.es", "cname": "y"}])
    a = arreglos.arreglo("empresa.es", h, {})
    assert a.bloques[0].contenido == "viejo.empresa.es  CNAME  app.azurewebsites.net"


def test_solo_si_falla_y_hay_plantilla():
    assert arreglos.arreglo("empresa.es", _h("COR-01", Estado.CUMPLE), {}) is None
    assert arreglos.arreglo("empresa.es", _h("MFA-01"), {}) is None
    assert arreglos.arreglo("no valido", _h("COR-01"), {}) is None


def test_html_escapa_los_bloques():
    md = "\n".join(["## 1. Prueba", ""] + arreglos.markdown(arreglos.Arreglo(
        control_id="WEB-03", titulo="t", pasos=["p"],
        bloques=[arreglos.Bloque(etiqueta="e", contenido="<IfModule x>\n**no negrita**")])))
    pagina = markdown_a_html(md, "t")
    assert '<pre class="copiar"><code>&lt;IfModule x&gt;\n**no negrita**</code></pre>' in pagina


def test_informe_demo_lleva_arreglos(tmp_path):
    from auditoria import cli
    assert cli.main(["demo", "--sin-web", "--carpeta", str(tmp_path)]) == 0
    md = (tmp_path / "gestoria-demo.es.md").read_text(encoding="utf-8")
    assert "Arreglo listo · Política DMARC por etapas" in md
