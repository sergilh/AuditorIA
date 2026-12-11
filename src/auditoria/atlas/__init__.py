"""ATLAS: núcleo de confianza de Almaia. Es código, no IA.

Decide qué servicio puede ejecutarse, con qué cliente, con qué datos, con qué presupuesto y si una acción
intrusiva tiene aprobación humana. Los servicios (web, diagnóstico, escáner, IA) se registran aquí y solo
reciben lo que ATLAS les concede: un contexto con capacidades acotadas. Ningún agente de IA ve claves ni
llama a otros servicios directamente.

Piezas:
- politica: autorización del cliente, alcance y reglas por servicio.
- zonas: flujo permitido de datos (Z0 pública, Z1 entrada, Z2 análisis seudonimizado, Z3 salida aprobada).
- aprobaciones: una acción intrusiva exige la aprobación de una persona, guardada en el registro.
- presupuesto: tope de gasto en IA por ejecución.
- salida: filtro de lo que sale hacia el cliente (secretos y datos de otros clientes).
- secretos: las claves se entregan solo a los servicios que las tienen declaradas.
- red: lista blanca de destinos de red por servicio.
- nucleo: el orquestador que une todo.
"""
