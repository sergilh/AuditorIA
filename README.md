# AuditorIA

Sistema de agentes con IA que hace un diagnóstico inicial de ciberseguridad para pymes pequeñas: evalúa infraestructura, políticas, accesos, MFA, contraseñas, copias de seguridad, parches, correo, DNS del dominio, proveedores y medidas de protección, e identifica los principales riesgos.

Diseño completo: [AuditorIA: diseño del diagnóstico de ciberseguridad para pymes](https://claude.ai/artifact/MXW8mDHQZXL7EM2Z4sDkvq). Resumen en [`docs/diseno.md`](docs/diseno.md).

## Estado

Primera versión (fase 1 del MVP):

- **Catálogo de controles** (`catalogo/*.yaml`): 55 controles en 17 áreas que cubren las diez medidas del art. 21.2 de NIS2: gobierno, inventario, MFA, contraseñas, altas y bajas, copias, protección de equipos, actualizaciones, red y wifi, correo, DNS, web, exposición externa, formación, incidentes, proveedores y protección de datos. 12 se comprueban automáticamente desde fuera y 43 en la entrevista. Cada control lleva preguntas para la entrevista, criterios de cumple / parcial / no cumple, recomendación y correspondencias con CIS Controls v8.1, NIST CSF 2.0, NIS2 (art. 21), RGPD (art. 32), ENS e ISO/IEC 27001:2022.
- **Escaneo externo pasivo** (`src/auditoria/escaneo/`):
  - Correo y DNS: SPF, DMARC (RFC 9989), DKIM, MTA-STS, TLS-RPT, MX, DNSSEC y CAA.
  - Web: HTTPS y redirección, certificado (validez y caducidad) y cabeceras de seguridad. Visita solo la portada, como un navegador.
  - Exposición: subdominios publicados en los registros de transparencia de certificados (vía crt.sh) y subdominios huérfanos que apuntan a servicios en la nube dados de baja.
- **Esquema de base de datos** (`supabase/migrations/`): tablas de clientes, evaluaciones, respuestas, pruebas, hallazgos, riesgos, acciones e informes, con seguridad por filas para que cada consultor vea solo lo suyo.

- **Agente entrevistador** (`src/auditoria/entrevista/`): entrevista por terminal, en lenguaje llano y con aviso de que es una IA, sobre los controles que no se ven desde fuera (MFA, copias, contraseñas, parches, filtrado de correo). El código fija el orden, el límite de 3 repreguntas por tema y las reglas (un control crítico solo declarado no pasa de parcial); Claude redacta las preguntas y propone el estado según los criterios del catálogo. La sesión se guarda tras cada tema y se puede retomar.

Pendiente: evaluadores por área con pruebas aportadas, agente de riesgos, informe y panel de revisión.

## Uso

Requiere Python 3.11 o superior.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

auditoria catalogo                 # valida el catálogo y muestra un resumen
auditoria escanear empresa.es      # escaneo pasivo de correo y DNS
auditoria escanear empresa.es --json
auditoria escanear empresa.es --sin-web --sin-subdominios   # solo DNS
```

### Entrevista

Necesita una clave de la API de Anthropic ([console.anthropic.com](https://console.anthropic.com)) en la variable `ANTHROPIC_API_KEY` (o una sesión iniciada con `ant auth login`).

```bash
export ANTHROPIC_API_KEY=...          # Windows PowerShell: $env:ANTHROPIC_API_KEY="..."
auditoria entrevistar --sesion sesiones/pyme-x.sesion.json --empresa "Pyme X"
auditoria entrevistar --sesion sesiones/pyme-x.sesion.json --areas mfa,copias   # solo esas áreas
auditoria entrevistar --sesion sesiones/prueba.sesion.json --areas mfa --sin-ia   # sin IA ni créditos: preguntas del catálogo y elección por número
```

Si se vuelve a lanzar con el mismo fichero de sesión, retoma donde se quedó. Las sesiones contienen datos del cliente: la carpeta `sesiones/` está excluida de git.

### Diagnóstico completo en un comando

```bash
auditoria diagnosticar empresa.es --empresa "Pyme X"            # escaneo + entrevista con IA + informe
auditoria diagnosticar empresa.es --empresa "Pyme X" --sin-ia   # igual, sin créditos de API
```

Guarda en `informes/` el escaneo, la sesión de la entrevista y el informe en HTML (se abre con doble clic y se puede imprimir a PDF) y en Markdown. Si se escribe "salir" en la entrevista, el informe se genera con lo respondido hasta entonces, y al relanzar el comando se retoma.

### Microsoft 365 (solo lectura)

Con un clic de consentimiento del administrador del cliente, verifica MFA, administradores, cuentas inactivas, antivirus, cifrado, versiones de Windows y reenvíos externos sin tocar sus equipos. La entrevista se salta lo ya verificado. Instrucciones: [docs/m365.md](docs/m365.md).

### Riesgos e informe

```bash
auditoria escanear empresa.es --salida informes/empresa.escaneo.json
auditoria informe --escaneo informes/empresa.escaneo.json --sesion sesiones/pyme-x.sesion.json --salida informes/pyme-x.md
```

Une escaneo y entrevista (si un control sale en los dos, gana el verificado), calcula los diez escenarios de riesgo de `riesgos/escenarios.yaml` (MAGERIT simplificado: probabilidad × impacto, de 1 a 25), propone el plan a 30, 90 y 180 días y genera el informe en Markdown: resumen ejecutivo, estado por área, riesgos, plan, mapa de cumplimiento (NIS2 art. 21.2, NIST CSF 2.0, RGPD, ENS, ISO 27001) y anexo técnico, en Markdown y en HTML. No usa IA ni créditos. Es un borrador que revisa un consultor. La carpeta `informes/` está excluida de git.

Reglas del cálculo: un control sin evaluar cuenta como no protegido; un «cumple» solo declarado protege al 75 %; los controles críticos pesan el doble.

En Windows con Control de aplicaciones activo, usar `python -m pip ...`, `python -m auditoria.cli ...` y `python -m pytest`.

crt.sh es un servicio público gratuito y a veces tarda o no responde; en ese caso los controles de subdominios quedan como no evaluados.

Leyenda del escaneo: `OK` cumple, `~~` parcial, `XX` no cumple, `??` no evaluado.

## Pruebas

```bash
pytest                             # catálogo y comprobaciones (sin red: DNS simulado)
scripts/probar_esquema.sh          # aplica la migración en un PostgreSQL temporal y prueba la RLS
```

## Avisos

- Las correspondencias normativas del catálogo son una primera propuesta y debe validarlas un consultor.
- El escaneo es pasivo. Cualquier comprobación activa (escaneo de puertos, pruebas de intrusión) queda fuera y exigiría autorización escrita del cliente.
- El uso comercial de CIS Controls requiere membresía CIS SecureSuite o licencia Supporter.
