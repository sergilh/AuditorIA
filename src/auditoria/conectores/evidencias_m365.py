"""Datos en bruto de Microsoft 365 y Defender para los agentes.

Las comprobaciones de m365.py dan un resultado por control; aquí se guarda lo leído, equipo por equipo y
usuario por usuario, para que cada agente pueda analizarlo. Se recoge en bruto (con nombres reales) y al
pasarlo a la instantánea los usuarios se cambian por seudónimos.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from auditoria.conectores.graph import ClienteGraph, ErrorGraph
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.instantanea import Evidencia, Instantanea, Recogida
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo
from auditoria.texto import cuantos, todos

FORMATO = "auditoria-m365-crudo"
MAX_VULNERABILIDADES = 10000

_CONSULTAS = {
    # clave: (ruta, es lista, motivo si falta)
    "registro_mfa": ("/reports/authenticationMethods/userRegistrationDetails", True,
                     "Falta AuditLog.Read.All o la licencia Entra ID P1."),
    "valores_predeterminados": ("/policies/identitySecurityDefaultsEnforcementPolicy", False,
                                "Falta Policy.Read.All."),
    "acceso_condicional": ("/identity/conditionalAccess/policies", True,
                           "Falta Policy.Read.All o la licencia Entra ID P1."),
    "roles": ("/directoryRoles?$expand=members($select=id,userPrincipalName,displayName)", True,
              "Falta Directory.Read.All."),
    "equipos": ("/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,isEncrypted,"
                "complianceState,lastSyncDateTime,userPrincipalName,managedDeviceOwnerType,model",
                True, "Falta DeviceManagementManagedDevices.Read.All o la licencia de Intune."),
    "sharepoint": ("/admin/sharepoint/settings", False, "Falta SharePointTenantSettings.Read.All."),
    "licencias": ("/subscribedSkus", True, "Falta Directory.Read.All."),
    "puntuacion_seguridad": ("/security/secureScores?$top=1", False, "Falta SecurityEvents.Read.All."),
}


def _leer(cliente, ruta: str, lista: bool, motivo: str, faltan: dict, clave: str):
    try:
        return cliente.listar(ruta) if lista else cliente.obtener(ruta)
    except ErrorGraph as exc:
        faltan[clave] = motivo if exc.estado in (401, 403) else str(exc)
        return None


def recoger(graph: ClienteGraph, defender: ClienteGraph | None = None,
            ahora: datetime | None = None) -> dict:
    """Lee de Graph (y de Defender, si se da) lo que necesitan los agentes. No falla si falta un permiso."""
    faltan: dict[str, str] = {}
    crudo: dict = {"formato": FORMATO, "version": 1,
                   "recogido": (ahora or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    for clave, (ruta, lista, motivo) in _CONSULTAS.items():
        crudo[clave] = _leer(graph, ruta, lista, motivo, faltan, clave)
    for e in [e for e in crudo.get("equipos") or [] if (e.get("operatingSystem") or "").lower() == "windows"]:
        try:
            e["proteccion"] = graph.obtener(f"/deviceManagement/managedDevices/{e['id']}/windowsProtectionState")
        except ErrorGraph:
            e["proteccion"] = None
    if defender is not None:
        crudo["defender_equipos"] = _leer(defender, "/api/machines", True,
                                          "Falta Machine.Read.All en la API de Defender.", faltan, "defender_equipos")
        crudo["defender_vulnerabilidades"] = _leer(
            defender, f"/api/vulnerabilities/machinesVulnerabilities?$top={MAX_VULNERABILIDADES}", True,
            "Falta Vulnerability.Read.All o el cliente no tiene gestión de vulnerabilidades de Defender.",
            faltan, "defender_vulnerabilidades")
    crudo["faltan"] = faltan
    return crudo


def guardar(crudo: dict, ruta: Path) -> Path:
    ruta = Path(ruta)
    from auditoria import cifrado

    return cifrado.escribir_texto(ruta, json.dumps(crudo, ensure_ascii=False, indent=2))


def leer(ruta: Path) -> dict:
    from auditoria import cifrado

    datos = json.loads(cifrado.leer_texto(Path(ruta)))
    if datos.get("formato") != FORMATO:
        raise ValueError(f"{Path(ruta).name}: no son datos de Microsoft 365 recogidos por AuditorIA.")
    return datos


# --- A la instantánea ---------------------------------------------------------------------------------

def _seudonimizar(inst: Instantanea, valor):
    """Cambia, en cualquier estructura, los correos y nombres de usuario por seudónimos."""
    if isinstance(valor, dict):
        return {k: (inst.seudonimo(v) if k in ("userPrincipalName", "mail", "userDisplayName")
                    and isinstance(v, str) and v else _seudonimizar(inst, v)) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_seudonimizar(inst, v) for v in valor]
    return valor


def _resumen_vulnerabilidades(vulns: list[dict]) -> dict:
    por_equipo: dict[str, Counter] = {}
    productos: Counter = Counter()
    for v in vulns:
        por_equipo.setdefault(v.get("machineId", "?"), Counter())[v.get("severity", "?")] += 1
        if v.get("severity") in ("Critical", "High"):
            productos[f"{v.get('productName')} {v.get('productVersion')}"] += 1
    return {"total": len(vulns),
            "por_gravedad": dict(Counter(v.get("severity", "?") for v in vulns)),
            "por_equipo": {k: dict(c) for k, c in por_equipo.items()},
            "productos_criticos": productos.most_common(15),
            "parches_que_corrigen": sorted({v["fixingKbId"] for v in vulns if v.get("fixingKbId")})[:30]}


def a_evidencias(inst: Instantanea, crudo: dict, demostracion: bool = False) -> int:
    """Añade los datos de M365 a la instantánea. Devuelve cuántas evidencias se han creado."""
    fecha = datetime.fromisoformat(crudo["recogido"].replace("Z", "+00:00"))
    n = 0

    def ev(ident: str, agente: str, tipo: str, sujeto: str, datos: dict) -> None:
        nonlocal n
        inst.agregar(Evidencia(id=f"m365/{ident}", fuente="m365", agente=agente, sujeto=sujeto, tipo=tipo,
                               datos=_seudonimizar(inst, datos), recogida=fecha))
        n += 1

    if crudo.get("registro_mfa") is not None:
        ev("identidad/mfa", "identidad", "registro_mfa", "inquilino",
           {"usuarios": [{k: u.get(k) for k in ("userPrincipalName", "isAdmin", "isMfaRegistered", "isMfaCapable",
                                                 "isPasswordlessCapable", "methodsRegistered", "userType")}
                         for u in crudo["registro_mfa"]]})
    if crudo.get("valores_predeterminados") is not None or crudo.get("acceso_condicional") is not None:
        ev("identidad/directivas", "identidad", "directivas_acceso", "inquilino",
           {"valores_predeterminados": (crudo.get("valores_predeterminados") or {}).get("isEnabled"),
            "acceso_condicional": [{k: p.get(k) for k in ("displayName", "state", "conditions", "grantControls")}
                                   for p in crudo.get("acceso_condicional") or []]})
    if crudo.get("roles") is not None:
        ev("identidad/roles", "identidad", "roles_administrador", "inquilino",
           {"roles": [{"rol": r.get("displayName"),
                       "miembros": [inst.seudonimo(m["userPrincipalName"]) if m.get("userPrincipalName")
                                    else f"aplicación: {m.get('displayName')}" for m in r.get("members") or []]}
                      for r in crudo["roles"] if r.get("members")]})
    for e in crudo.get("equipos") or []:
        ident = "".join(c if c.isalnum() else "-" for c in (e.get("deviceName") or e["id"]).lower())[:40]
        while inst.obtener(f"m365/equipos/{ident}"):
            ident += "-2"
        ev(f"equipos/{ident}", "equipos", "equipo_intune", e.get("deviceName") or e["id"], e)
    if crudo.get("sharepoint") is not None:
        sp = crudo["sharepoint"]
        ev("datos/compartir", "datos", "compartir_sharepoint", "inquilino",
           {k: sp.get(k) for k in ("sharingCapability", "sharingDomainRestrictionMode", "sharingAllowedDomainList",
                                    "sharingBlockedDomainList", "isResharingByExternalUsersEnabled",
                                    "idleSessionSignOut", "isUnmanagedSyncAppForTenantRestricted")})
    if crudo.get("licencias") is not None:
        ev("ia/copilot", "ia", "licencias_ia", "inquilino",
           {"copilot": _licencias_copilot(crudo), "sharingCapability": (crudo.get("sharepoint") or {}).get(
               "sharingCapability")})
    if crudo.get("puntuacion_seguridad"):
        p = (crudo["puntuacion_seguridad"].get("value") or [crudo["puntuacion_seguridad"]])[0]
        ev("gobierno/puntuacion", "gobierno", "puntuacion_seguridad", "inquilino",
           {k: p.get(k) for k in ("currentScore", "maxScore", "createdDateTime", "averageComparativeScores")})
    if crudo.get("defender_equipos") is not None:
        ev("defender/equipos", "equipos", "defender_equipos", "inquilino",
           {"equipos": [{k: m.get(k) for k in ("id", "computerDnsName", "osPlatform", "version", "osBuild",
                                                "healthStatus", "riskScore", "exposureLevel", "onboardingStatus",
                                                "lastSeen", "avStatus")} for m in crudo["defender_equipos"]]})
    if crudo.get("defender_vulnerabilidades") is not None:
        ev("defender/vulnerabilidades", "parches", "vulnerabilidades", "inquilino",
           _resumen_vulnerabilidades(crudo["defender_vulnerabilidades"]))
    inst.registrar(Recogida(fuente="m365", alcance="Microsoft 365" + (" y Defender" if "defender_equipos" in crudo
                                                                       else ""),
                            demostracion=demostracion, faltan=crudo.get("faltan") or {}))
    return n


# --- Comprobación con Defender ------------------------------------------------------------------------

def vulnerabilidades(crudo: dict) -> Resultado | None:
    vulns = crudo.get("defender_vulnerabilidades")
    if vulns is None:
        return None
    r = _resumen_vulnerabilidades(vulns)
    graves = r["por_gravedad"].get("Critical", 0) + r["por_gravedad"].get("High", 0)
    equipos = {m.get("id"): m.get("computerDnsName") for m in crudo.get("defender_equipos") or []}
    afectados = sorted({equipos.get(v.get("machineId"), v.get("machineId")) for v in vulns
                        if v.get("severity") in ("Critical", "High")})
    detalles = []
    if r["productos_criticos"]:
        detalles.append("Software con vulnerabilidades críticas o altas: "
                        + ", ".join(f"{p} ({c})" for p, c in r["productos_criticos"][:8]))
    if afectados:
        detalles.append(f"Equipos afectados: {', '.join(map(str, afectados[:20]))}")
    evidencia = {"vulnerabilidades": r["total"], "criticas_altas": graves, "equipos_afectados": len(afectados)}
    if r["total"] == 0:
        return Resultado(Estado.CUMPLE, "Defender no encuentra vulnerabilidades de software pendientes.", detalles,
                         evidencia)
    if graves == 0:
        return Resultado(Estado.PARCIAL, f"{cuantos(r['total'], 'vulnerabilidad pendiente', 'vulnerabilidades pendientes')}, ninguna crítica ni alta.",
                         detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"{cuantos(graves, 'vulnerabilidad crítica o alta', 'vulnerabilidades críticas o altas')} sin corregir en "
                     f"{cuantos(len(afectados), 'equipo', 'equipos')}.", detalles, evidencia)


def evaluar_defender(crudo: dict, catalogo: dict[str, Control]) -> list[Hallazgo]:
    res = vulnerabilidades(crudo)
    if res is None:
        return []
    control = catalogo["PAR-02"]
    return [Hallazgo(control_id="PAR-02", estado=res.estado, respaldo=Respaldo.VERIFICADO,
                     severidad=severidad_para(control, res.estado), resumen=res.resumen, detalles=res.detalles,
                     evidencia={"fuente": "Microsoft Defender", "citas": ["m365/defender/vulnerabilidades"],
                                **res.evidencia})]


# --- Más comprobaciones con los datos en bruto ----------------------------------------------------------

ADMIN_GLOBAL = "62e90394-69f5-4237-9190-012177145e10"  # plantilla del rol Administrador global
DIAS_SIN_CONTACTO = 7


def cobertura_defender(crudo: dict) -> Resultado | None:
    maquinas = crudo.get("defender_equipos")
    if maquinas is None:
        return None
    recogido = datetime.fromisoformat(crudo["recogido"].replace("Z", "+00:00"))
    problemas = []
    for m in maquinas:
        nombre = m.get("computerDnsName") or m.get("id")
        motivos = []
        if m.get("onboardingStatus") not in (None, "Onboarded"):
            motivos.append("sin incorporar")
        if m.get("healthStatus") not in (None, "Active"):
            motivos.append(f"estado {m.get('healthStatus')}")
        if m.get("avStatus") not in (None, "Updated"):
            motivos.append("antivirus sin actualizar")
        visto = m.get("lastSeen")
        if visto:
            try:
                dias = (recogido - datetime.fromisoformat(visto.replace("Z", "+00:00"))).days
                if dias > DIAS_SIN_CONTACTO:
                    motivos.append(f"sin contacto hace {dias} días")
            except ValueError:
                pass
        if motivos:
            problemas.append(f"{nombre} ({', '.join(motivos)})")
    en_defender = {str(m.get("computerDnsName") or "").split(".")[0].lower() for m in maquinas}
    fuera = [e.get("deviceName") for e in crudo.get("equipos") or []
             if (e.get("operatingSystem") or "").lower() in ("windows", "macos")
             and str(e.get("deviceName") or "").lower() not in en_defender]
    problemas += [f"{n} (en Intune pero no en Defender)" for n in fuera]
    total = len(maquinas) + len(fuera)
    evidencia = {"equipos_defender": len(maquinas), "fuera_de_defender": len(fuera), "con_problemas": len(problemas)}
    detalles = [f"Equipos con problemas: {'; '.join(problemas)}"] if problemas else []
    if not total:
        return Resultado(Estado.NO_CUMPLE, "No hay ningún equipo dado de alta en Defender.", [], evidencia)
    if not problemas:
        return Resultado(Estado.CUMPLE, todos(total, "El único equipo está en Defender, activo y con el antivirus al día.",
                                                "Los {n} equipos están en Defender, activos y con el antivirus al día."),
                         detalles, evidencia)
    estado = Estado.NO_CUMPLE if len(problemas) * 2 >= total else Estado.PARCIAL
    return Resultado(estado, f"{len(problemas)} de {total} equipos sin incorporar, inactivos o con el antivirus "
                     "atrasado en Defender.", detalles, evidencia)


def administradores_globales(crudo: dict) -> Resultado | None:
    roles = crudo.get("roles")
    if roles is None:
        return None
    rol = next((r for r in roles if r.get("roleTemplateId") == ADMIN_GLOBAL
                or r.get("displayName") in ("Global Administrator", "Administrador global")), None)
    miembros = [m.get("userPrincipalName") or m.get("displayName") for m in (rol or {}).get("members") or []]
    n = len(miembros)
    evidencia = {"administradores_globales": n}
    detalles = [f"Administradores globales: {', '.join(map(str, miembros))}"] if miembros else []
    if 2 <= n <= 4:
        return Resultado(Estado.CUMPLE, f"{n} administradores globales en Microsoft 365.", detalles, evidencia)
    if n <= 1:
        return Resultado(Estado.PARCIAL, f"{'Un solo' if n == 1 else 'Ningún'} administrador global: si se pierde "
                         "su acceso, recuperar el control es difícil.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, f"{n} administradores globales: demasiadas personas con control total.",
                     detalles, evidencia)


NIVELES_COMPARTIR = {
    "disabled": (Estado.CUMPLE, "Solo se comparte dentro de la empresa."),
    "existingExternalUserSharingOnly": (Estado.CUMPLE, "Solo se comparte con invitados que ya existen."),
    "externalUserSharingOnly": (Estado.PARCIAL, "Se comparte con externos que inician sesión, sin enlaces "
                                                "abiertos a cualquiera."),
    "externalUserAndGuestSharing": (Estado.NO_CUMPLE, "Se permiten enlaces que abre cualquiera sin iniciar sesión."),
}


def compartir_externo(crudo: dict) -> Resultado | None:
    sp = crudo.get("sharepoint")
    if not sp or sp.get("sharingCapability") not in NIVELES_COMPARTIR:
        return None
    estado, resumen = NIVELES_COMPARTIR[sp["sharingCapability"]]
    detalles = []
    limitado = sp.get("sharingDomainRestrictionMode") == "allowList" and sp.get("sharingAllowedDomainList")
    if estado == Estado.PARCIAL and limitado:
        estado = Estado.CUMPLE
        detalles.append(f"Limitado a los dominios: {', '.join(sp['sharingAllowedDomainList'])}")
    if sp.get("isResharingByExternalUsersEnabled") and estado != Estado.CUMPLE:
        detalles.append("Los externos pueden volver a compartir lo que reciben.")
    return Resultado(estado, resumen, detalles, {"sharingCapability": sp["sharingCapability"],
                                                  "restriccion_dominios": sp.get("sharingDomainRestrictionMode")})


def _licencias_copilot(crudo: dict) -> list[dict]:
    """Licencias de Microsoft 365 Copilot en uso (Copilot Studio y Copilot Chat incluidos si tienen licencia)."""
    return [{"licencia": s.get("skuPartNumber"), "asignadas": (s.get("consumedUnits") or 0)}
            for s in crudo.get("licencias") or []
            if re.search(r"copilot", str(s.get("skuPartNumber") or ""), re.I) and (s.get("consumedUnits") or 0) > 0]


def copilot(crudo: dict) -> Resultado | None:
    """IA-11: Copilot encuentra todo lo que cada usuario puede abrir; si hay licencias, hay que revisar permisos."""
    if crudo.get("licencias") is None:
        return None
    licencias = _licencias_copilot(crudo)
    evidencia = {"copilot": licencias}
    if not licencias:
        return Resultado(Estado.NO_APLICA, "No hay licencias de Microsoft 365 Copilot asignadas: ningún asistente de "
                         "IA de Microsoft busca en el correo y los documentos de la empresa.", [], evidencia)
    usuarios = sum(x["asignadas"] for x in licencias)
    lista = ", ".join(f"{x['licencia']} ({x['asignadas']})" for x in licencias)
    detalles = [f"Licencias: {lista}.",
                "Copilot responde con todo lo que cada usuario puede abrir: revisar los sitios y carpetas abiertos a "
                "toda la empresa y aplicar etiquetas de confidencialidad (pedir el informe de sobrecompartición)."]
    if (crudo.get("sharepoint") or {}).get("sharingCapability") == "externalUserAndGuestSharing":
        detalles.append("Además están permitidos los enlaces que abre cualquiera sin iniciar sesión.")
    return Resultado(Estado.PARCIAL, f"Microsoft 365 Copilot está activo para {usuarios} "
                     f"{'usuario' if usuarios == 1 else 'usuarios'}: falta comprobar que no ve lo que no debe.",
                     detalles, evidencia)


# control → (comprobación, evidencias que cita, fuente)
COMPROBACIONES_CRUDO = {
    "PAR-02": (vulnerabilidades, ["m365/defender/vulnerabilidades"], "Microsoft Defender"),
    "PRO-11": (cobertura_defender, ["m365/defender/equipos"], "Microsoft Defender"),
    "ACC-06": (administradores_globales, ["m365/identidad/roles"], "Microsoft 365"),
    "DAT-03": (compartir_externo, ["m365/datos/compartir"], "Microsoft 365"),
    "IA-11": (copilot, ["m365/ia/copilot"], "Microsoft 365"),
}


def evaluar_crudo(crudo: dict, catalogo: dict[str, Control]) -> list[Hallazgo]:
    """Comprobaciones sobre los datos en bruto (Defender, roles, SharePoint) que no hace m365.py."""
    hallazgos = []
    for control_id, (funcion, citas, fuente) in COMPROBACIONES_CRUDO.items():
        res = funcion(crudo)
        if res is None:
            continue
        control = catalogo[control_id]
        hallazgos.append(Hallazgo(control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
                                  severidad=severidad_para(control, res.estado), resumen=res.resumen,
                                  detalles=res.detalles, evidencia={"fuente": fuente, "citas": citas, **res.evidencia}))
    return hallazgos
