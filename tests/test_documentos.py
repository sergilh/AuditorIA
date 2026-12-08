from datetime import date

from auditoria import documentos
from auditoria.modelos import Estado, Hallazgo, Respaldo
from auditoria.perfil import Autorizacion, Perfil


def test_plan_con_autorizacion(catalogo):
    perfil = Perfil(sector="Clínica", empleados=12, factores={"datos_sensibles": True},
                    autorizacion=Autorizacion(firmada=True, firmante="Ana", cargo="Gerente", fecha="2026-12-01",
                                              alcance="clinica.es, red interna y equipos"))
    md = documentos.plan_auditoria(catalogo, "clinica.es", "Clínica Sol", perfil, hoy=date(2026, 12, 9))
    assert "09/12/2026" in md and "Clínica" in md and "12" in md
    assert f"**{len(catalogo)} controles" in md
    assert "firmada por Ana (Gerente) el 01/12/2026" in md and "Falta la autorización" not in md
    assert "datos especialmente sensibles" in md
    html = documentos.a_html(md, "Plan")
    assert "break-before: page" not in html and "<table>" in html


def test_acta_cobertura_y_firma(catalogo):
    h = {"COR-01": Hallazgo(control_id="COR-01", estado=Estado.CUMPLE, respaldo=Respaldo.VERIFICADO,
                            severidad="baja", resumen="SPF correcto"),
         "MFA-01": Hallazgo(control_id="MFA-01", estado=Estado.NO_CUMPLE, respaldo=Respaldo.DECLARADO,
                            severidad="alta", resumen="Sin MFA")}
    firma = {"consultor": "Sergi", "fecha": "2026-12-09T10:00:00+00:00", "huella": "ab" * 32}
    md = documentos.acta_cierre(catalogo, "pyme.es", h, "Pyme", firma=firma, hoy=date(2026, 12, 9))
    assert "| Revisados | 2 de" in md and "| Solo declarados por la empresa | 1 |" in md
    assert "firmado por Sergi el 09/12/2026" in md and "DEMOSTRACIÓN" not in md
    assert "MFA-01" in md.split("## 3. Limitaciones")[1]
