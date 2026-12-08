# AuditorIA

Sistema de agentes con IA que hace un diagnóstico inicial de ciberseguridad para pymes pequeñas: evalúa infraestructura, políticas, accesos, MFA, contraseñas, copias de seguridad, parches, correo, DNS del dominio, proveedores y medidas de protección, e identifica los principales riesgos.

Diseño completo: [AuditorIA: diseño del diagnóstico de ciberseguridad para pymes](https://claude.ai/artifact/MXW8mDHQZXL7EM2Z4sDkvq). Resumen en [`docs/diseno.md`](docs/diseno.md).

## Estado

Primera versión (fase 1 del MVP):

- **Catálogo de controles** (`catalogo/*.yaml`): 24 controles de correo, DNS, MFA, contraseñas, copias de seguridad y parches. Cada control lleva preguntas para la entrevista, criterios de cumple / parcial / no cumple, recomendación y correspondencias con CIS Controls v8.1, NIST CSF 2.0, NIS2 (art. 21), RGPD (art. 32), ENS e ISO/IEC 27001:2022.
- **Escaneo pasivo de correo y DNS** (`src/auditoria/escaneo/`): SPF, DMARC (RFC 9989), DKIM, MTA-STS, TLS-RPT, MX, DNSSEC y CAA. Solo hace consultas DNS públicas.
- **Esquema de base de datos** (`supabase/migrations/`): tablas de clientes, evaluaciones, respuestas, pruebas, hallazgos, riesgos, acciones e informes, con seguridad por filas para que cada consultor vea solo lo suyo.

Pendiente: agente entrevistador, evaluadores por área, agente de riesgos, informe y panel de revisión.

## Uso

Requiere Python 3.11 o superior.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

auditoria catalogo                 # valida el catálogo y muestra un resumen
auditoria escanear empresa.es      # escaneo pasivo de correo y DNS
auditoria escanear empresa.es --json
```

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
