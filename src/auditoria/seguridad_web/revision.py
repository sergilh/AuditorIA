"""Revisión humana obligatoria: el consultor aprueba o descarta cada hallazgo y contesta las comprobaciones
que solo se pueden hacer con el cliente o con un acceso de solo lectura al panel. Sin esto no hay informe."""

from __future__ import annotations

from datetime import datetime, timezone

from auditoria.modelos import Severidad
from auditoria.seguridad_web.comprobaciones import hallazgo
from auditoria.seguridad_web.modelos import EstadoRevision, HallazgoWeb, Manual, ResultadoWeb, Revision

S = Severidad

MANUALES = [
    Manual(id="doble-factor", pregunta="¿El panel de administración de la web pide doble factor a todos los "
           "administradores?", si_falla="El panel de administración no pide doble factor", severidad=S.ALTA,
           arreglo="Wordfence > Login Security > Two-Factor Authentication (o el plugin «Two Factor») para todos "
                   "los administradores y editores."),
    Manual(id="intentos", pregunta="¿Hay un límite de intentos de acceso o un cortafuegos que bloquee a quien "
           "prueba contraseñas?", si_falla="Nada frena a quien prueba contraseñas en el acceso", severidad=S.ALTA,
           arreglo="Wordfence > Brute Force Protection (5 intentos, bloqueo de 4 h) o una regla de límite en "
                   "Cloudflare para /wp-login.php."),
    Manual(id="cortafuegos", pregunta="¿Tiene la web un cortafuegos web (Cloudflare, Wordfence, Sucuri...) "
           "activo y bien configurado?", si_falla="La web no tiene cortafuegos web", severidad=S.MEDIA,
           arreglo="Poner Cloudflare (plan gratuito) delante y Wordfence dentro, con la plantilla de Almaia."),
    Manual(id="actualizaciones", pregunta="¿Alguien actualiza el núcleo, los plugins y el tema al menos una vez "
           "al mes (o están en automático)?", si_falla="Nadie se encarga de actualizar la web", severidad=S.ALTA,
           arreglo="Activar las actualizaciones automáticas o contratar un mantenimiento mensual con responsable."),
    Manual(id="copias", pregunta="¿Hay copias de la web y de su base de datos guardadas fuera del alojamiento y "
           "se ha probado a restaurarlas?", si_falla="No hay copias de la web fuera del alojamiento",
           severidad=S.ALTA, arreglo="UpdraftPlus (o similar) con copia diaria a una nube externa y una prueba de "
                                     "restauración al trimestre."),
    Manual(id="administradores", pregunta="¿Solo tienen rol de administrador las personas que lo necesitan, sin "
           "usuarios genéricos como «admin» ni cuentas de antiguos proveedores?",
           si_falla="Sobran administradores en la web", severidad=S.MEDIA,
           arreglo="Revisar Usuarios > Todos, bajar a Editor a quien no administre y borrar cuentas antiguas."),
    Manual(id="contrasenas", pregunta="¿El acceso a la web exige contraseñas de al menos 8 caracteres (mejor 15), "
           "rechaza las más comunes o filtradas y no usa preguntas secretas?",
           si_falla="La web acepta contraseñas débiles", severidad=S.MEDIA,
           arreglo="Wordfence > Login Security: «Prevent the use of passwords leaked in data breaches» y política de "
                   "contraseña mínima (plugin «Password Policy Manager» o similar)."),
    Manual(id="registros", pregunta="¿Se guardan los accesos al panel (correctos y fallidos) y alguien recibe "
           "las alertas?", si_falla="No se registran ni vigilan los accesos a la web", severidad=S.MEDIA,
           arreglo="Activar el registro de accesos de Wordfence (o WP Activity Log) y las alertas por correo; "
                   "conservar los registros al menos 6 meses."),
    Manual(id="pagos", pregunta="Si la web cobra con tarjeta: ¿el pago se hace en la pasarela del banco o de "
           "Stripe/Redsys (redirección o ventana suya), sin que la web vea los datos de la tarjeta, y está "
           "controlado qué scripts hay en la página de pago? (no aplica si no cobra)",
           si_falla="La página de pago no está controlada (PCI DSS)", severidad=S.ALTA,
           arreglo="Usar redirección o el formulario alojado de la pasarela, inventariar y autorizar los scripts de "
                   "la página de pago (PCI DSS 6.4.3) y vigilar sus cambios (11.6.1)."),
    Manual(id="plugins-sobrantes", pregunta="¿Se han borrado los plugins y temas desactivados o que no se usan?",
           si_falla="Hay plugins o temas sin usar instalados", severidad=S.BAJA,
           arreglo="Borrar (no solo desactivar) los plugins y temas que no se usan: siguen siendo atacables."),
]


def manuales_nuevos() -> list[Manual]:
    return [m.model_copy(deep=True) for m in MANUALES]


def _ahora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def decidir(h: HallazgoWeb, aprobar: bool, revisor: str, nota: str = "", severidad: Severidad | None = None) -> None:
    if not revisor.strip():
        raise ValueError("La revisión necesita el nombre de quien revisa.")
    if severidad is not None:
        h.severidad = severidad
    h.revision = Revision(estado=EstadoRevision.APROBADO if aprobar else EstadoRevision.DESCARTADO,
                          revisor=revisor.strip(), fecha=_ahora(), nota=nota.strip())


def responder_manual(res: ResultadoWeb, m: Manual, respuesta: str, revisor: str, nota: str = "") -> None:
    """Un «no» crea un hallazgo ya aprobado (lo ha comprobado el consultor)."""
    respuesta = {"s": "si", "sí": "si", "n": "no", "": "ns"}.get(respuesta.strip().lower(), respuesta.strip().lower())
    if respuesta not in ("si", "no", "ns", "no_aplica"):
        raise ValueError("Respuesta no válida: si, no, ns o no_aplica.")
    m.respuesta, m.nota = respuesta, nota
    hid = HallazgoWeb.nuevo_id(f"manual-{m.id}", res.dominio)
    res.hallazgos = [h for h in res.hallazgos if h.id != hid]
    if respuesta == "no":
        h = hallazgo(f"manual-{m.id}", res.dominio, titulo=m.si_falla, severidad=m.severidad,
                     descripcion=m.pregunta + " Respuesta: no." + (f" {nota}" if nota else ""),
                     arreglo=m.arreglo, motor="revision", confirmado=True,
                     confirmacion="Comprobado por el consultor con el cliente o en el panel.")
        decidir(h, True, revisor, nota)
        res.hallazgos.append(h)


def puede_entregarse(res: ResultadoWeb) -> tuple[bool, str]:
    faltan = len(res.pendientes())
    manuales = len(res.manuales_pendientes())
    if faltan or manuales:
        return False, (f"Faltan por revisar {faltan} hallazgo(s) y {manuales} comprobación(es) con el cliente. "
                       "Usa `seguridad-web revisar DOMINIO`.")
    return True, ""
