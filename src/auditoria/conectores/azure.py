"""Comprobaciones de Microsoft Azure con Azure Resource Manager (solo lectura).

Usa la misma aplicación de Entra que el conector de Microsoft 365. El administrador del cliente le da el rol
«Lector» (Reader) en sus suscripciones; con eso se leen máquinas, reglas de red, almacenamiento, copias y
Defender for Cloud sin poder cambiar nada. Ver docs/azure.md.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from auditoria.conectores.graph import ClienteGraphReal, ErrorGraph
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo

ARM = "https://management.azure.com"
MAX_PAGINAS = 50
VERSIONES = {
    "suscripciones": "2022-12-01",
    "Microsoft.Compute/virtualMachines": "2024-07-01",
    "Microsoft.Network/networkSecurityGroups": "2024-05-01",
    "Microsoft.Network/publicIPAddresses": "2024-05-01",
    "Microsoft.Storage/storageAccounts": "2023-05-01",
    "Microsoft.Sql/servers": "2023-08-01",
    "Microsoft.RecoveryServices/vaults": "2024-04-01",
    "Microsoft.Security/pricings": "2024-01-01",
    "Microsoft.Security/secureScores": "2020-01-01",
}
# Puertos de administración o de datos que no deberían estar abiertos a todo internet.
PUERTOS_DELICADOS = {22: "SSH", 3389: "escritorio remoto", 445: "SMB", 5985: "WinRM", 5986: "WinRM",
                     1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 23: "Telnet", 21: "FTP"}
ORIGENES_ABIERTOS = {"*", "internet", "0.0.0.0/0", "any", "::/0"}
HORAS_COPIA = 48  # una copia diaria que lleva más de dos días sin hacerse ha fallado
PLANES_DEFENDER = ("VirtualMachines", "SqlServers", "StorageAccounts")


class ClienteAzureReal(ClienteGraphReal):
    """Azure Resource Manager con credenciales de aplicación. Paginación con `nextLink`."""

    BASE = ARM
    ALCANCE = "https://management.azure.com/.default"

    def listar(self, ruta: str) -> list[dict]:
        elementos, siguiente = [], ruta
        for _ in range(MAX_PAGINAS):
            pagina = self.obtener(siguiente)
            elementos.extend(pagina.get("value", []))
            siguiente = pagina.get("nextLink")
            if not siguiente:
                break
        return elementos


def _grupo(recurso_id: str) -> str:
    partes = recurso_id.split("/")
    i = [p.lower() for p in partes].index("resourcegroups") if "resourcegroups" in recurso_id.lower() else -1
    return partes[i + 1] if i >= 0 else ""


@dataclass
class DatosAzure:
    arm: object
    ahora: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    faltan: dict[str, str] = field(default_factory=dict)
    _cache: dict[str, object] = field(default_factory=dict)

    def _consultar(self, clave: str, funcion: Callable[[], object]):
        if clave not in self._cache:
            try:
                self._cache[clave] = funcion()
            except ErrorGraph as exc:
                self._cache[clave] = None
                self.faltan[clave] = ("La aplicación no tiene el rol Lector en la suscripción." if exc.estado in (401, 403)
                                      else str(exc))
        return self._cache[clave]

    def suscripciones(self) -> list[dict]:
        r = self._consultar("suscripciones", lambda: [
            s for s in self.arm.listar(f"/subscriptions?api-version={VERSIONES['suscripciones']}")
            if s.get("state", "Enabled") == "Enabled"])
        return r or []

    def recursos(self, tipo: str) -> list[dict]:
        """Recursos de un tipo en todas las suscripciones (cada uno con `_suscripcion`)."""
        def leer():
            salida = []
            for s in self.suscripciones():
                for r in self.arm.listar(f"/subscriptions/{s['subscriptionId']}/providers/{tipo}"
                                         f"?api-version={VERSIONES[tipo]}"):
                    salida.append({**r, "_suscripcion": s.get("displayName") or s["subscriptionId"]})
            return salida
        return self._consultar(tipo, leer) or []

    def protegidos(self, almacen: dict) -> list[dict]:
        ruta = f"{almacen['id']}/backupProtectedItems?api-version={VERSIONES['Microsoft.RecoveryServices/vaults']}"
        return self._consultar(f"protegidos:{almacen['id']}", lambda: self.arm.listar(ruta)) or []

    def defender(self, suscripcion_id: str) -> dict:
        def leer():
            planes = self.arm.listar(f"/subscriptions/{suscripcion_id}/providers/Microsoft.Security/pricings"
                                     f"?api-version={VERSIONES['Microsoft.Security/pricings']}")
            try:
                puntuacion = self.arm.obtener(
                    f"/subscriptions/{suscripcion_id}/providers/Microsoft.Security/secureScores/ascScore"
                    f"?api-version={VERSIONES['Microsoft.Security/secureScores']}")
            except ErrorGraph:
                puntuacion = {}
            return {"planes": {p.get("name"): (p.get("properties") or {}).get("pricingTier") for p in planes},
                    "puntuacion": ((puntuacion.get("properties") or {}).get("score") or {}).get("percentage")}
        return self._consultar(f"defender:{suscripcion_id}", leer) or {}


# --- Comprobaciones -----------------------------------------------------------------------------------

def _puertos_regla(regla: dict) -> set[int] | None:
    """Puertos de una regla; None = todos."""
    p = regla.get("properties") or {}
    rangos = [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])
    puertos: set[int] = set()
    for r in [x for x in rangos if x]:
        if r == "*":
            return None
        if "-" in r:
            a, b = r.split("-", 1)
            if int(b) - int(a) > 1000:
                return None
            puertos.update(range(int(a), int(b) + 1))
        else:
            puertos.add(int(r))
    return puertos


def _abierta_a_internet(regla: dict) -> bool:
    p = regla.get("properties") or {}
    origenes = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
    return (p.get("direction") == "Inbound" and p.get("access") == "Allow"
            and any(str(o).lower() in ORIGENES_ABIERTOS for o in origenes if o))


def administracion_expuesta(datos: DatosAzure) -> Resultado | None:
    """EXT-04: reglas de red de Azure que abren administración o bases de datos a todo internet."""
    grupos = datos.recursos("Microsoft.Network/networkSecurityGroups")
    maquinas = datos.recursos("Microsoft.Compute/virtualMachines")
    if not grupos and not maquinas:
        return None
    hallados = []
    for g in grupos:
        for regla in (g.get("properties") or {}).get("securityRules") or []:
            if not _abierta_a_internet(regla):
                continue
            puertos = _puertos_regla(regla)
            nombres = (["todos los puertos"] if puertos is None else
                       sorted({PUERTOS_DELICADOS[x] for x in puertos if x in PUERTOS_DELICADOS}))
            if nombres:
                hallados.append(f"{g.get('name')} ({_grupo(g.get('id', ''))}), regla «{regla.get('name')}»: "
                                f"{', '.join(nombres)} abierto a internet")
    evidencia = {"grupos_red": len(grupos), "maquinas": len(maquinas), "reglas_expuestas": len(hallados)}
    if not hallados:
        return Resultado(Estado.CUMPLE, f"Ninguna de las {len(grupos)} reglas de red de Azure abre administración ni "
                         "bases de datos a todo internet.", [], evidencia)
    graves = [h for h in hallados if "escritorio remoto" in h or "SMB" in h or "todos los puertos" in h or "Telnet" in h]
    estado = Estado.NO_CUMPLE if graves or len(hallados) > 1 else Estado.PARCIAL
    una = len(hallados) == 1
    return Resultado(estado, f"{len(hallados)} {'regla' if una else 'reglas'} de Azure "
                     f"{'abre' if una else 'abren'} administración o bases de datos a cualquiera en internet.",
                     hallados[:20], evidencia)


def almacenamiento_publico(datos: DatosAzure) -> Resultado | None:
    """DAT-05: cuentas de almacenamiento y bases de datos de Azure sin acceso público ni conexiones sin cifrar."""
    cuentas = datos.recursos("Microsoft.Storage/storageAccounts")
    sql = datos.recursos("Microsoft.Sql/servers")
    if not cuentas and not sql:
        return None
    problemas, graves = [], 0
    for c in cuentas:
        p = c.get("properties") or {}
        malos = []
        if p.get("allowBlobPublicAccess") is not False:
            malos.append("permite contenedores públicos")
            graves += 1
        if p.get("supportsHttpsTrafficOnly") is False:
            malos.append("acepta HTTP sin cifrar")
        if p.get("minimumTlsVersion") in ("TLS1_0", "TLS1_1"):
            malos.append(f"admite {p['minimumTlsVersion'].replace('_', '.')}")
        if malos:
            problemas.append(f"Almacenamiento {c.get('name')}: {', '.join(malos)}")
    for s in sql:
        p = s.get("properties") or {}
        if p.get("publicNetworkAccess", "Enabled") == "Enabled":
            problemas.append(f"Servidor SQL {s.get('name')}: accesible desde internet")
        if p.get("minimalTlsVersion") in ("1.0", "1.1"):
            problemas.append(f"Servidor SQL {s.get('name')}: admite TLS {p['minimalTlsVersion']}")
    evidencia = {"almacenamiento": len(cuentas), "sql": len(sql), "con_problemas": len(problemas)}
    total = len(cuentas) + len(sql)
    if not problemas:
        return Resultado(Estado.CUMPLE, f"Los {total} almacenes de datos de Azure están cerrados al público y "
                         "cifran las conexiones.", [], evidencia)
    estado = Estado.NO_CUMPLE if graves else Estado.PARCIAL
    return Resultado(estado, f"{len(problemas)} de {total} almacenes de datos de Azure con acceso público o sin "
                     "cifrado obligatorio.", problemas[:20], evidencia)


def _fecha(texto: str | None) -> datetime | None:
    if not texto:
        return None
    try:
        return datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except ValueError:
        return None


def copias_nube(datos: DatosAzure) -> Resultado | None:
    """COP-06: máquinas de Azure con Azure Backup, copia reciente y almacén con borrado temporal o inmutable."""
    maquinas = datos.recursos("Microsoft.Compute/virtualMachines")
    if not maquinas:
        return None
    almacenes = datos.recursos("Microsoft.RecoveryServices/vaults")
    protegidas: dict[str, dict] = {}
    sin_borrado_seguro = []
    for a in almacenes:
        seg = ((a.get("properties") or {}).get("securitySettings") or {})
        borrado = ((seg.get("softDeleteSettings") or {}).get("softDeleteState") or "").lower()
        inmutable = ((seg.get("immutabilitySettings") or {}).get("state") or "").lower()
        if borrado not in ("enabled", "alwayson") and inmutable not in ("locked", "unlocked"):
            sin_borrado_seguro.append(a.get("name"))
        for item in datos.protegidos(a):
            p = item.get("properties") or {}
            origen = str(p.get("sourceResourceId") or p.get("virtualMachineId") or "").lower()
            if origen:
                protegidas[origen] = p
    detalles, sin_copia, atrasadas = [], [], []
    for m in maquinas:
        p = protegidas.get(str(m.get("id", "")).lower())
        if p is None:
            sin_copia.append(m.get("name"))
            continue
        ultima = _fecha(p.get("lastBackupTime"))
        horas = (datos.ahora - ultima).total_seconds() / 3600 if ultima else None
        if (p.get("lastBackupStatus") or "").lower() not in ("completed", "healthy") or horas is None or horas > HORAS_COPIA:
            atrasadas.append(f"{m.get('name')} (última correcta: "
                             f"{'hace ' + str(int(horas // 24)) + ' días' if horas is not None else 'nunca'})")
    if sin_copia:
        detalles.append(f"Sin Azure Backup: {', '.join(sin_copia)}")
    if atrasadas:
        detalles.append(f"Copia fallida o atrasada: {', '.join(atrasadas)}")
    if sin_borrado_seguro:
        detalles.append(f"Almacén de copias sin borrado temporal ni inmutabilidad: {', '.join(sin_borrado_seguro)}")
    evidencia = {"maquinas": len(maquinas), "con_copia": len(maquinas) - len(sin_copia), "atrasadas": len(atrasadas),
                 "almacenes": len(almacenes)}
    if not detalles:
        return Resultado(Estado.CUMPLE, f"Las {len(maquinas)} máquinas de Azure tienen copia de las últimas "
                         f"{HORAS_COPIA} horas en un almacén protegido contra borrado.", [], evidencia)
    if len(sin_copia) == len(maquinas):
        return Resultado(Estado.NO_CUMPLE, "Ninguna máquina de Azure tiene copia con Azure Backup.", detalles, evidencia)
    estado = Estado.NO_CUMPLE if sin_copia or atrasadas else Estado.PARCIAL
    partes = [f"{len(sin_copia)} {'máquina' if len(sin_copia) == 1 else 'máquinas'} sin copia"] if sin_copia else []
    if atrasadas:
        partes.append(f"{len(atrasadas)} con la última copia fallida o atrasada")
    if not partes:
        partes.append("el almacén de copias se puede borrar")
    return Resultado(estado, f"Copias de Azure incompletas: {' y '.join(partes)}.", detalles, evidencia)


def defender_nube(datos: DatosAzure) -> Resultado | None:
    """PRO-15: Defender for Cloud con los planes de servidores, SQL y almacenamiento, y su puntuación."""
    suscripciones = datos.suscripciones()
    if not suscripciones:
        return None
    detalles, sin_planes, puntuaciones = [], [], []
    for s in suscripciones:
        d = datos.defender(s["subscriptionId"])
        if not d:
            continue
        nombre = s.get("displayName") or s["subscriptionId"]
        faltan = [p for p in PLANES_DEFENDER if (d.get("planes") or {}).get(p) != "Standard"]
        if faltan:
            sin_planes.append(nombre)
            detalles.append(f"{nombre}: sin Defender para {', '.join(faltan)}")
        if isinstance(d.get("puntuacion"), (int, float)):
            pct = round(d["puntuacion"] * 100) if d["puntuacion"] <= 1 else round(d["puntuacion"])
            puntuaciones.append(pct)
            detalles.append(f"{nombre}: puntuación de seguridad de Defender for Cloud {pct} %")
    if not detalles:
        return None
    media = round(sum(puntuaciones) / len(puntuaciones)) if puntuaciones else None
    evidencia = {"suscripciones": len(suscripciones), "sin_planes": len(sin_planes), "puntuacion": media}
    if not sin_planes and (media is None or media >= 70):
        return Resultado(Estado.CUMPLE, "Defender for Cloud vigila servidores, bases de datos y almacenamiento"
                         + (f" con una puntuación del {media} %." if media is not None else "."), detalles, evidencia)
    if len(sin_planes) == len(suscripciones) and (media is None or media < 40):
        return Resultado(Estado.NO_CUMPLE, "Defender for Cloud no vigila los servidores de Azure"
                         + (f" y la puntuación es del {media} %." if media is not None else "."), detalles, evidencia)
    return Resultado(Estado.PARCIAL, "Defender for Cloud solo cubre una parte"
                     + (f"; puntuación del {media} %." if media is not None else "."), detalles, evidencia)


COMPROBACIONES_AZURE: dict[str, Callable[[DatosAzure], Resultado | None]] = {
    "EXT-04": administracion_expuesta,
    "DAT-05": almacenamiento_publico,
    "COP-06": copias_nube,
    "PRO-15": defender_nube,
}


def evaluar_azure(arm, catalogo: dict[str, Control],
                  ahora: datetime | None = None) -> tuple[list[Hallazgo], dict[str, str]]:
    datos = DatosAzure(arm, ahora=ahora or datetime.now(timezone.utc))
    if not datos.suscripciones():
        datos.faltan.setdefault("suscripciones", "La aplicación no ve ninguna suscripción: falta el rol Lector.")
        return [], dict(datos.faltan)
    hallazgos = []
    for control_id, funcion in COMPROBACIONES_AZURE.items():
        res = funcion(datos)
        if res is None:
            continue
        hallazgos.append(Hallazgo(
            control_id=control_id, estado=res.estado, respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(catalogo[control_id], res.estado), resumen=res.resumen, detalles=res.detalles,
            evidencia={"fuente": "Microsoft Azure", **res.evidencia}))
    return hallazgos, dict(datos.faltan)
