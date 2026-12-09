# Cuentas en filtraciones de datos (web oscura)

CON-07 consulta [Have I Been Pwned](https://haveibeenpwned.com/API/v3) (HIBP): qué direcciones del dominio aparecen en bases de datos robadas que circulan por internet y si esas filtraciones incluían contraseñas.

- Hace falta una **suscripción de HIBP** (para varios clientes, una con dominios de clientes) y la clave en `AUDITORIA_HIBP_CLAVE`.
- HIBP solo deja buscar un dominio **verificado**: el cliente añade un registro TXT en su DNS, una etiqueta en su web o aprueba un correo enviado a admin@, security@, etc. Esa verificación es además su consentimiento.
- HIBP devuelve solo el alias (lo que va antes de la @) y el nombre de cada filtración. Nunca contraseñas.

```
python -m auditoria.cli filtraciones empresa.es
python -m auditoria.cli filtraciones empresa.es --demo    # filtraciones ficticias para enseñar el resultado
```

No cumple si alguna cuenta aparece en una filtración con contraseñas de los últimos 3 años; parcial si solo en filtraciones antiguas o sin contraseña (listas de spam excluidas).
