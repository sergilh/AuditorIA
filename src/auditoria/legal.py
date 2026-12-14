"""Obligaciones legales de una pyme española relacionadas con la seguridad y los datos.

Sirve para dos cosas: decidir qué controles no aplican según el perfil (tamaño, venta online, clientes
públicos...) y montar en el informe el mapa «qué leyes te afectan y cómo vas». Es orientativo: no sustituye
el análisis de un abogado. Estado de las normas revisado en diciembre de 2026.
"""

from __future__ import annotations

from dataclasses import dataclass

from auditoria.modelos import Control, Estado, Hallazgo, Respaldo, Severidad
from auditoria.perfil import EMPLEADOS_MEDIANA, Perfil

# Condiciones de `Control.aplica_si`: (texto si se cumple, texto si no se cumple).
CONDICIONES = {
    "mediana": (f"la empresa tiene {EMPLEADOS_MEDIANA} personas o más",
                f"la empresa tiene menos de {EMPLEADOS_MEDIANA} personas"),
    "venta_online": ("vende o cobra por internet", "no vende ni cobra por internet"),
    "proveedor_nis2": ("da servicio a la Administración o a sectores esenciales",
                       "no da servicio a la Administración ni a sectores esenciales"),
    "datos_sensibles": ("trata datos especialmente sensibles", "no trata datos especialmente sensibles"),
}


def cumple_condicion(perfil: Perfil | None, condicion: str) -> bool | None:
    """True o False si el perfil lo dice; None si no se sabe (entonces el control se mantiene)."""
    if perfil is None:
        return None
    if condicion == "mediana":
        return None if not perfil.empleados else perfil.es_mediana()
    if condicion not in perfil.factores:
        return None
    return bool(perfil.factores[condicion])


def aplica(control: Control, perfil: Perfil | None) -> bool:
    if not control.aplica_si:
        return True
    valores = [cumple_condicion(perfil, c) for c in control.aplica_si]
    return any(v is not False for v in valores)


def no_aplican(catalogo: dict[str, Control], perfil: Perfil | None) -> list[Hallazgo]:
    """Hallazgos «no aplica» de los controles que el perfil deja fuera (se añaden los últimos al combinar)."""
    salida = []
    for c in catalogo.values():
        if c.aplica_si and not aplica(c, perfil):
            motivo = " y ".join(CONDICIONES[x][1] for x in c.aplica_si)
            salida.append(Hallazgo(control_id=c.id, estado=Estado.NO_APLICA, respaldo=Respaldo.DECLARADO,
                                   severidad=Severidad.BAJA, resumen=f"No aplica: {motivo}.",
                                   evidencia={"fuente": "perfil del cliente"}))
    return salida


@dataclass(frozen=True)
class Ley:
    id: str
    nombre: str
    exige: str
    aplica_si: tuple[str, ...] = ()  # vacío = a cualquier pyme
    nota: str = ""
    referencia: str = ""  # campo de Referencias que también cuenta (rgpd, ens, nis2, ai_act)


LEYES = [
    Ley("rgpd", "RGPD y LOPDGDD", "Proteger los datos personales, documentar los tratamientos, informar, atender "
        "derechos y notificar brechas en 72 horas", referencia="rgpd"),
    Ley("lopdgdd_laboral", "LOPDGDD: derechos digitales de la plantilla (arts. 87 a 91)",
        "Normas sobre el uso de los dispositivos de trabajo, desconexión digital, videovigilancia y geolocalización, informadas a la plantilla"),
    Ley("lssi", "LSSI: obligaciones de la web (Ley 34/2002)",
        "En la web: aviso legal, política de privacidad y consentimiento de cookies"),
    Ley("canal", "Ley 2/2023 (canal de denuncias)",
        "Canal interno de información seguro y confidencial, con responsable", ("mediana",)),
    Ley("nis2", "NIS2", "Medidas de seguridad, notificación de incidentes en 24 y 72 horas y responsabilidad de la "
        "dirección", ("mediana", "proveedor_nis2"),
        "La ley española aún no está en el BOE; los clientes ya la piden a sus proveedores.", "nis2"),
    Ley("ens", "Esquema Nacional de Seguridad (RD 311/2022)", "Conformidad con el ENS para prestar servicios a la "
        "Administración", ("proveedor_nis2",)),
    Ley("pci", "PCI DSS", "No guardar datos de tarjetas y usar una pasarela o TPV certificado", ("venta_online",),
        "Lo exige el contrato con el banco o la pasarela de pago."),
    Ley("verifactu", "Reglamento de facturación (Verifactu)", "Programa de facturación que garantice la "
        "integridad de los registros", nota="Obligatorio desde el 6 de octubre de 2028 (Real Decreto-ley "
        "43/2026, BOE 25-11-2026, pendiente de convalidación)."),
    Ley("secretos", "Ley 1/2019 de secretos empresariales", "Medidas razonables de confidencialidad para que la "
        "información de la empresa esté protegida por la ley"),
    Ley("ia", "Reglamento europeo de IA", "Formación del personal que usa IA, ningún uso prohibido, avisar cuando "
        "se habla con una IA y, desde el 2-12-2027, obligaciones en usos de alto riesgo como la selección de "
        "personal",
        referencia="ai_act"),
]


def aplica_ley(ley: Ley, perfil: Perfil | None) -> str:
    if not ley.aplica_si:
        return "Sí"
    valores = [cumple_condicion(perfil, c) for c in ley.aplica_si]
    if any(v is True for v in valores):
        return "Sí, porque " + " y ".join(CONDICIONES[c][0] for c, v in zip(ley.aplica_si, valores) if v)
    if all(v is False for v in valores):
        return "No"
    return "Solo si " + " o ".join(CONDICIONES[c][0] for c in ley.aplica_si)


def controles_de_ley(ley: Ley, controles: list[Control]) -> list[str]:
    return [c.id for c in controles
            if ley.id in c.referencias.leyes or (ley.referencia and getattr(c.referencias, ley.referencia))]
