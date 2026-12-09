# Conector de Google Workspace (solo lectura)

Verifica desde la cuenta de Google Workspace del cliente, sin instalar nada en sus equipos:

| Control | Qué mira | API |
|---|---|---|
| MFA-01 Verificación en dos pasos | Usuarios activos con 2SV activada (`isEnrolledIn2Sv`) y obligatoria (`isEnforcedIn2Sv`) | Admin SDK Directory |
| MFA-02 Administradores | Superadministradores y administradores delegados con 2SV | Admin SDK Directory |
| ACC-02 Cuentas sin uso | Cuentas activas sin iniciar sesión en 45 días (`lastLoginTime`) | Admin SDK Directory |
| COR-06 Reenvío externo | Reenvío automático y filtros que reenvían fuera de los dominios y alias propios (solo concluye si encuentra alguno) | Gmail API |

Los usuarios suspendidos y archivados no cuentan. Lo que no se pueda leer queda para la entrevista y se avisa.

## Probar sin cuenta real

```bash
python -m auditoria.cli google --demo
python -m auditoria.cli diagnosticar empresa.es --sin-ia --google-demo
```

Usa una empresa ficticia (Gestoría Demo S.L.) con respuestas en el formato exacto de las API de Google, incluida la paginación.

## Preparación (una vez, por parte de AuditorIA)

1. En [console.cloud.google.com](https://console.cloud.google.com) crear un proyecto y activar **Admin SDK API** y **Gmail API**.
2. Crear una **cuenta de servicio** (sin roles) y una **clave JSON**. Guardar el fichero fuera del repositorio. Si la organización de Google Cloud impide crear claves (política `iam.disableServiceAccountKeyCreation`, activa por defecto en organizaciones nuevas), hay que desactivarla para ese proyecto.
3. Instalar la dependencia: `python -m pip install -e ".[google]"`.
4. Indicar dónde está la clave con una variable de entorno (nunca en la línea de órdenes ni en el chat):
   - Windows (PowerShell): `$env:AUDITORIA_GOOGLE_CLAVE = "C:\ruta\clave.json"`
   - Linux/macOS: `export AUDITORIA_GOOGLE_CLAVE=/ruta/clave.json`

## Autorización del cliente

Con la autorización firmada registrada en el alta, se le pide al superadministrador del cliente que autorice la cuenta de servicio. El texto que tiene que pegar sale con:

```bash
python -m auditoria.cli google --delegacion
```

Lo pega en admin.google.com > Seguridad > Acceso y control de datos > Controles de API > Delegación en todo el dominio > Añadir. Puede retirarlo en cualquier momento desde el mismo sitio.

Ámbitos que se piden:

- `admin.directory.user.readonly` y `admin.directory.domain.readonly`: solo lectura.
- `admin.reports.audit.readonly`: solo lectura del registro de auditoría; se usa para ver qué aplicaciones (de IA) han autorizado los usuarios con su cuenta en los últimos 180 días (IA-07) y los avisos de inicio de sesión sospechoso y las contraseñas fallidas de los últimos 7 días (INC-04).
- `admin.directory.device.mobile.readonly`: solo lectura de los móviles con la cuenta de la empresa (modelo, sistema, código de bloqueo, cifrado y si está comprometido) para PRO-12. Requiere tener activada la gestión de móviles de Google (la básica es gratuita).
- `gmail.settings.basic`: es el ámbito más estrecho que permite leer el reenvío; también permitiría cambiar ajustes, pero AuditorIA solo hace lecturas (GET). La alternativa, `gmail.readonly`, daría acceso al contenido del correo, que no se necesita.

## Ejecución

```bash
python -m auditoria.cli google --google-admin admin@empresa.es --salida informes/empresa.google.json
python -m auditoria.cli diagnosticar empresa.es --google-admin admin@empresa.es
```

Sin autorización firmada en el alta, `diagnosticar` no accede a Google Workspace.

Google no ofrece por API una puntuación de seguridad como la de Microsoft, así que GOB-05 se resuelve en la entrevista.
