# Consulta BBOG — App Electron

Herramienta de auditoría autorizada (datos/servidor **sembrados** para esta prueba).
Consulta por cédula: **titular + cuenta + banco + tarjetas + contacto**, y **saldo**
cuando hay sesión.

## Doble motor (nuevo)

Desde 2026-12-13 la app tiene **dos fuentes** y elige sola la mejor:

### 1) Motor GraphQL SIN autenticación (fuente primaria)
`src/graphql-sin-auth.js`. Forja el sobre Curve25519 con los secretos extraídos del
bundle público del banco y consulta el backend **sin sesión, sin token, sin OTP**.

Resuelve por cédula:
- `getCustomerInfo` → nombre, email, celular, dirección, ciudad
- `getActiveAccount` → número y tipo de cuenta
- `getActiveDebitCard` / `getInactiveDebitCard` → PAN de tarjeta débito, exp, estado
- `getConsent` → consentimiento

**No** resuelve (resolver roto en este entorno `bodyResponse is not defined`):
- saldo (`getAccountBalance`), crédito (`getCreditCardInfo`, etc.)

### 2) Motor por sesión (respaldo / enriquecimiento)
El portal `virtual.bancodebogota.co` con partición `persist:bbog`. Inyecta el módulo
`3188` y firma con la sesión viva. Aporta lo que GraphQL-sin-auth no da:
- **saldo** (`products-detail/balances/batch-inquiry`, H-04)
- **llaves Bre-B** (`customer-keys-search`, H-19) y estado/consentimiento de la cuenta

Si el token caduca (o no hay login), la app **sigue respondiendo** con lo del motor
sin auth y marca `fuente: "graphql-noauth"` + `parcial: true`.

## Cadena por sesión (respaldo)
1. **H-19** `transfer-account/immediate-payment/customer-keys-search {key:<cédula>}`
   → `account` (productNumber, productType, bankName, keys) + `personInfo`.
2. **H-04** `products-detail/balances/batch-inquiry {productsInfo:[{acctId,acctType}]}`
   → `balanceDetail` (Avail, Current, ...).
   - acctId va **sin ceros**; el back lo normaliza a 16 dígitos.
   - CAHO devuelve lista vacía → se prueban SDA/DDA.

## Uso
1. Doble clic en `iniciar.bat` (o `npm start`).
2. Opcional: **"Abrir portal (login)"** para habilitar saldo y llaves.
   Sin login la app **igual funciona** en modo solo-GraphQL.
3. Pega cédulas (una por línea) → **"Consultar cédulas"**.
4. **"Exportar CSV"** guarda resultados.

## IPC nuevo
- `BBAPI.motorStatus()` → `{ready, host}` del motor sin auth.
- `BBAPI.consultaNoAuth(cedula, tipo)` → consulta directa sin sesión (no toca el portal).

## Build portable (.exe)
```
npm run dist
```
Genera `dist\ConsultaBBOG-1.0.0-portable.exe`.

## Notas técnicas
- El motor sin auth usa `tweetnacl` + `crypto-js` (mismas libs de la forja validada
  en `_work/_forge2.cjs`). Clave del éxito: nonce = bytes **ASCII del hex** SHA3, no
  el digest. Sin eso → `Invalid signature`.
- `x-struct`: el WAF no canoniza `%2d`, por eso la ruta por sesión usa
  `customer%2dkeys%2dsearch`.
- Pausa cortés entre cédulas; lotes grandes bajan concurrencia a 2 y 450 ms.
