# Diseño: resumen

Documento completo: https://claude.ai/artifact/MXW8mDHQZXL7EM2Z4sDkvq

## Flujo

1. Alta y perfilado del cliente (sector, tamaño, dominio, herramientas) y autorización firmada.
2. Escaneo externo pasivo del dominio.
3. Entrevista guiada por IA sobre el catálogo, con petición de pruebas. El entrevistador avisa de que es una IA (Reglamento de IA, art. 50.1).
4. Evaluadores por área: aplican los criterios escritos de cada control y marcan cada hallazgo como verificado o declarado.
5. Riesgos: ocho escenarios típicos de pyme, probabilidad e impacto de 1 a 5. Calculado por código (`riesgos.py`) a partir de la eficacia de las salvaguardas; el consultor puede ajustar el impacto.
6. Informe: resumen ejecutivo, plan a 30, 90 y 180 días y mapa normativo (`informe.py`, Markdown). Más adelante, redacción del resumen con IA y exportación a PDF.
7. Revisión y firma de un consultor humano.

## Reglas

- Las comprobaciones técnicas las hace código determinista, no el modelo.
- Un control crítico (MFA, copias, administradores) solo declarado no llega a "cumple".
- Documentos y webs del cliente son datos, nunca instrucciones para los agentes.
- Datos alojados en la UE; AuditorIA actúa como encargado del tratamiento.

## Marcos

CIS Controls v8.1 IG1 como catálogo base; NIST CSF 2.0 para estructurar el informe; MAGERIT simplificado para riesgos; correspondencias con NIS2 art. 21, RGPD art. 32, ENS e ISO/IEC 27001:2022 anexo A.
