# Auditoría multiagente

Diseño aprobado el 8-12-2026: https://claude.ai/artifact/D8MPCmNSA8C7ja7NxCpH6m

- Los datos llegan por APIs de solo lectura (escaneo, Microsoft 365, Google Workspace, Intune y Defender si los hay) y por un **recolector de una vez** para Windows y Mac, que ejecuta el consultor o el informático del cliente.
- Todo se guarda en una **instantánea de evidencias** (`src/auditoria/instantanea.py`). Los agentes nunca tocan la red del cliente: leen la instantánea, así que el análisis se puede repetir y revisar.
- Hay **diez agentes**, uno por área: identidad, equipos, parches, red interna, correo y dominio, exposición externa, copias, datos y nube, gobierno y personas, y uso de IA. Cada uno ve solo sus evidencias (`AGENTES` asigna las áreas del catálogo).
- Después actúan el analista de riesgos, el verificador independiente (recomprueba cada riesgo con sus evidencias y quita lo que no se sostiene), el redactor y el revisor de calidad. La firma es del consultor.

## Orden de construcción

1. Instantánea de evidencias (hecho)
2. Recolector Windows y Mac + empresa de demostración (hecho, ver docs/recolector.md)
3. Conector Intune/Defender y enlaces compartidos de SharePoint/OneDrive (hecho: datos en bruto de M365 y Defender, ver docs/m365.md)
4. Motor de agentes y 10 agentes por área (`agentes.yaml`) (hecho: `auditoria auditar`, sin probar con la API real)
5. Analista de riesgos, verificador, redactor y revisor de calidad (hecho: `agentes/cierre.py`)
6. Panel con hallazgos y evidencias
7. Catálogo ampliado de equipos y red
