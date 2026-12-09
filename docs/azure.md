# Azure (solo lectura)

Usa la misma aplicación de Entra que Microsoft 365 (`AUDITORIA_M365_APP` y `AUDITORIA_M365_SECRETO`). Azure no se autoriza con el consentimiento de permisos sino con un **rol**:

1. El administrador del cliente da el consentimiento de la aplicación (ver docs/m365.md), si no lo ha hecho ya.
2. En el portal de Azure, en cada suscripción: **Control de acceso (IAM) → Agregar asignación de roles → Lector** (Reader) para la aplicación de AuditorIA. Con «Lector» no se puede cambiar nada.
3. Con la autorización firmada:

```
python -m auditoria.cli azure --tenant empresa.onmicrosoft.com --dominio empresa.es
python -m auditoria.cli azure --demo --dominio empresa.es     # suscripción ficticia para enseñar el resultado
```

Al terminar, el cliente puede quitar el rol.

| Control | Qué se lee |
|---|---|
| EXT-04 | Reglas de los grupos de seguridad de red que abren escritorio remoto, SSH, SMB, WinRM o bases de datos a todo internet (`*`, `Internet`, `0.0.0.0/0`). |
| DAT-05 | Cuentas de almacenamiento con contenedores públicos, sin HTTPS obligatorio o con TLS 1.0/1.1, y servidores SQL abiertos a internet. |
| COP-06 | Máquinas sin Azure Backup, última copia fallida o de hace más de 48 horas, y almacenes sin borrado temporal ni inmutabilidad. |
| PRO-15 | Planes de Defender for Cloud para servidores, SQL y almacenamiento, y la puntuación de seguridad. |

Solo se leen configuraciones: ni discos, ni ficheros, ni bases de datos.
