# Oráculo BBOG — consulta por documento

Variante independiente de `consulta-bbog-portable.exe` para consultar el oráculo pre-auth:

```
POST https://mb-api-bogota.avaldigitallabs.com/api-gateway/register-unchecked/get-register-basic-data
```

## Ejecutable

```
D:\istrito capiál\consulta-bbog\consulta-oraculo-portable.exe
```

No abre el portal, no usa token/sesión, no pide licencia y no valida OTP. Solo construye el sobre AES-256-CBC + `stat_ref` RSA-OAEP que usa el cliente móvil y muestra la respuesta descifrada.

## Uso

1. Abrir el ejecutable.
2. Pegar uno o varios documentos (uno por línea, o separados por coma).
3. Elegir tipo (`CC` por defecto), pausa entre consultas y pulsar **Consultar oráculo**.
4. Cada fila muestra: HTTP, `isCustomer`, `hasSecureKey`, `hasProducts`, nombre, últimos 4 del teléfono, correo, `statusKey`, código de negocio y mensaje.
5. Clic en una fila para ver el JSON completo devuelto por el servidor.
6. **Exportar JSON** / **Exportar CSV**.

## Lectura de resultados

- `200`: el documento existe con perfil/productos. Devuelve `name`, `email` completo, `phone` (últimos 4), `hasSecureKey`, `hasProducts`, `statusKey`.
- `409` + `businessErrorCode: 70015`: no se encontraron productos/registros. No distingue por sí solo entre “sin productos” y “documento inexistente”.
- `409` + `1251` (en `get-otp`): no hay dato seguro/celular registrado o el documento no existe.
- `504`: fallo/timeout de un servicio interno (`customer-basic-data`), no es bloqueo WAF.

## Compilar desde el código fuente

```bat
npm install
npm run dist:oraculo
```

El ejecutable queda en `dist-oraculo\consulta-oraculo-portable.exe`.

## Límite de CloudFront (HTTP 403)

Prueba real con 50 documentos y pausa de 800 ms:

- Las primeras **20 consultas** pasaron.
- La consulta **21** devolvió `403` con cuerpo `{"message":"Forbidden"}` y cabecera `x-cache: Error from cloudfront`.
- El `403` responde en ~0,1-0,2 s (antes de llegar al backend), no es un `429` y no trae `Retry-After`.
- No se liberó a los 30 s ni a los 60 s; en la prueba volvió a responder `200` alrededor de los 2-3 minutos.

La herramienta ahora **detiene el lote en el primer 403** para no alargar el bloqueo y conserva las filas ya consultadas. El valor por defecto de pausa quedó en **4000 ms**.

Recomendación: usar pausas de 4000 ms o más, o lotes de máximo 20 documentos con 2-3 minutos de espera entre lotes. No usar pausas de 800 ms para lotes grandes.

## Límites

- Máximo 500 documentos por lote.
- Pausa por defecto: 4000 ms; se puede bajar, pero aumenta el riesgo de `403`.
- Los datos usados en la auditoría fueron sembrados para este entorno de pruebas.
- No se completa recuperación de clave ni se cambia ningún credential desde esta herramienta.
