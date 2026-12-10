"""Perfil del cliente y autorización: se recogen en el alta, antes de empezar el diagnóstico."""

from __future__ import annotations

from collections.abc import Callable

from pydantic import BaseModel, Field

# Factores que cambian el impacto o la probabilidad de los escenarios de riesgo (ver riesgos/escenarios.yaml).
FACTORES = {
    "datos_sensibles": "¿Tratáis datos especialmente sensibles (salud, menores, datos bancarios de clientes, "
                       "expedientes legales)?",
    "venta_online": "¿Vendéis o dais servicio por internet (tienda online, reservas, portal de clientes)?",
    "pagos_frecuentes": "¿Hacéis transferencias frecuentes a proveedores o clientes a partir de correos o facturas?",
    "teletrabajo": "¿Se trabaja desde casa o fuera de la oficina con portátiles o móviles de empresa?",
    "proveedor_nis2": "¿Dais servicio a empresas grandes, hospitales, energía, transporte, banca o la "
                      "Administración (que os pueden exigir NIS2 o ENS por contrato)?",
}


class Autorizacion(BaseModel):
    firmada: bool = False
    firmante: str = ""
    cargo: str = ""
    fecha: str = ""  # AAAA-MM-DD
    alcance: str = ""  # dominios y métodos autorizados


# Desde 50 personas se considera empresa mediana (definición europea de pyme) y se exige el nivel CIS IG2.
EMPLEADOS_MEDIANA = 50


class Perfil(BaseModel):
    sector: str = ""
    empleados: int | None = None
    herramientas: str = ""  # correo, nube, programas principales
    factores: dict[str, bool] = Field(default_factory=dict)
    autorizacion: Autorizacion = Field(default_factory=Autorizacion)

    def tiene(self, factor: str) -> bool:
        return bool(self.factores.get(factor))

    def es_mediana(self) -> bool:
        return bool(self.empleados and self.empleados >= EMPLEADOS_MEDIANA)


def _si(texto: str) -> bool | None:
    t = texto.strip().lower()
    if t in ("s", "si", "sí", "y", "yes"):
        return True
    if t in ("n", "no"):
        return False
    return None


def _alcance(respuesta: str, defecto: str) -> str:
    """Una respuesta vacía o un simple «sí» acepta el alcance propuesto."""
    r = respuesta.strip()
    return defecto if r.lower() in ("", "s", "si", "sí", "ok", "vale") else r


class AltaCancelada(Exception):
    """Se escribió "salir" durante el alta: no se guarda nada."""


def preguntar_perfil(preguntar_base: Callable[[str], str], mostrar: Callable[[str], None],
                     dominio: str = "") -> Perfil:
    """Alta guiada del cliente. Las preguntas de sí/no se repiten hasta obtener una respuesta válida."""

    def preguntar(texto: str) -> str:
        r = preguntar_base(texto)
        if r.strip().lower() in ("salir", "exit", "quit"):
            raise AltaCancelada
        return r

    def si_no(pregunta: str) -> bool:
        while True:
            r = _si(preguntar(f"{pregunta} (s/n) "))
            if r is not None:
                return r
            mostrar("Responde s o n.")

    mostrar("Alta del cliente. Estos datos ajustan el análisis de riesgos y constan en el informe. "
            "Escribe \"salir\" para cancelar.")
    sector = preguntar("Sector de actividad: ").strip()
    empleados_txt = preguntar("Número de personas que usan ordenador o correo de empresa: ").strip()
    empleados = int(empleados_txt) if empleados_txt.isdigit() else None
    herramientas = preguntar("Herramientas principales (correo, nube, programas de gestión): ").strip()
    factores = {clave: si_no(texto) for clave, texto in FACTORES.items()}
    mostrar("\nAutorización. Sin autorización firmada solo se hacen consultas públicas y la entrevista: "
            "no se conecta a Microsoft 365 ni a ningún sistema del cliente.")
    autorizacion = Autorizacion()
    defecto = (f"{dominio}, escaneo pasivo, entrevista, Microsoft 365 o Google Workspace de solo lectura, "
               "recolector de equipos y red interna de la oficina (solo lectura)")
    if si_no("¿El cliente ha firmado la autorización del diagnóstico?"):
        autorizacion = Autorizacion(
            firmada=True,
            firmante=preguntar("Nombre de quien firma: ").strip(),
            cargo=preguntar("Cargo: ").strip(),
            fecha=preguntar("Fecha de la firma (AAAA-MM-DD): ").strip(),
            alcance=_alcance(preguntar(f"Alcance autorizado (dominios y métodos). Pulsa Enter para usar «{defecto}»: "),
                             defecto),
        )
    return Perfil(sector=sector, empleados=empleados, herramientas=herramientas, factores=factores,
                  autorizacion=autorizacion)
