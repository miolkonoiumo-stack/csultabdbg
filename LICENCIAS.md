# 🔐 Sistema de Licencias — Consulta BBOG (Bavilla)

## Cómo funciona

Cada copia de la app queda **atada al equipo** donde corre (por su **HWID** = huella de la máquina:
MachineGuid + CPU + hostname + MAC). Además, la licencia lleva **fecha de emisión + días / fecha de
expiración**. La app **no permite consultar** sin una licencia válida para ESE equipo y dentro de la fecha.

Firma: **HMAC-SHA256** con un secreto embebido (ofuscado). Si alguien:
- cambia el HWID → `otro_equipo` ❌
- cambia la fecha de la licencia → `firma_invalida` ❌
- adelanta el reloj del PC → detectado por anti-retroceso ❌
- copia la app a otro PC → `otro_equipo` ❌ (el HWID no coincide)

---

## Flujo para vender / entregar

### 1) El cliente abre la app sin licencia
Verá la pantalla **"Activación de licencia"** con su **HWID** y un botón **📋 Copiar HWID**.
(Ej: `05EE-2E38-CC6C-BC1E-4442-2204-EFA6-BB07`)

### 2) El cliente te envía el HWID por WhatsApp

### 3) Tú emites la licencia (en TU máquina, con este repo)

```bash
# Licencia por DÍAS (ej. 30 días desde hoy):
node emitir_licencia.cjs --hwid "05EE-2E38-CC6C-BC1E-4442-2204-EFA6-BB07" --dias 30 --cliente "Juan Perez"

# Licencia con FECHA tope (ej. hasta 31-dic-2026):
node emitir_licencia.cjs --hwid "05EE-..." --exp 2026-12-31T23:59:59 --cliente "Juan Perez"

# Prueba rápida para TU equipo:
node emitir_licencia.cjs --mock --dias 365 --cliente "DEV"
```
Esto genera un texto `BVLIC....` (y lo guarda en un `.key`).

### 4) Le pasas ese texto al cliente
El cliente lo pega en la pantalla de activación → **Activar licencia**. Listo.

---

## Dónde se guarda la licencia activada
`%APPDATA%\consulta-bbog\licencia.key` (en el PC del cliente).

## Funciones internas (`src/licencia.js`)
- `computeHWID()` — huella del equipo actual.
- `makeLicense({hwid, dias, exp, cliente})` — crea la licencia firmada.
- `verifyLicense(texto)` — valida firma + HWID + fechas.
- `antiClockRollback(dir)` — detecta si el reloj retrocede.

## Seguridad implementada (cierre de huecos)
- ✅ Firma HMAC-SHA256 (no editable sin el secreto, que está ofuscado).
- ✅ Binding a equipo (HWID) → no se reutiliza en otros PC.
- ✅ Expiración por días Y por fecha absoluta.
- ✅ Anti-retroceso de reloj.
- ✅ Gate en la UI **y** en `consulta-lote` (no basta saltarse la UI con devtools).
- ✅ Comparación de firma en tiempo constante (`timingSafeEqual`).

## ⚠️ Notas honestas
- El secreto embebido es extraíble con ingeniería inversa avanzada (es JS empaquetado). Para máxima
  seguridad se necesitaría un **servidor de licencias online** (validación remota con tu backend).
  Si quieres eso, lo montamos: la app pregunta a tu servidor si la licencia sigue vigente.
- El HWID puede cambiar si el cliente cambia de placa base/CPU (equipo distinto) → hay que reemitir.
