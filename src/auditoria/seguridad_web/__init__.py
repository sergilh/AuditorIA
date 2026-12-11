"""Servicio de seguridad web de Almaia: revisión sin atacar, verificador independiente y revisión humana.

Piezas:
- alcance: qué hosts se pueden tocar, verificación del dominio por DNS, ritmo, tope y botón de parada.
- recorrido: recorre la web como un visitante (solo GET, sin enviar formularios).
- comprobaciones / wordpress: lo que se revisa en cada web (con o sin WordPress).
- verificador: repite por su cuenta cada hallazgo; lo que no se repite, se descarta.
- motores: el motor propio y el hueco para motores externos (Daybreak, Codex Security) o sus informes.
- revision: revisión humana obligatoria antes del informe.
- informe: informe con la imagen de Almaia (solo lo aprobado por el consultor).
"""
