'use strict';
// Emisor de licencia (ejecutado como app Electron minima, sin depender de una shell)
// Usa EXACTAMENTE src/licencia.js:makeLicense -> mismo secreto y mismo formato que la app.
const { app, BrowserWindow } = require('electron');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');
const lic = require(path.join(ROOT, 'src', 'licencia.js'));

const TARGET_HWID = '0740-3937-2392-2D19-9B7C-268C-A0CB-2E11';
const DIAS = 30;
const CLIENTE = 'Equipo 0740';

// --- Reconstruccion INDEPENDIENTE del secreto, solo para contrastar con .key historicos ---
const _S1 = 'ajKkE4TGLCEtCOs=', _S2 = 'cHlR7964Z+DCGjw=', _S3 = 'Fz246rnFTZb9ow==';
const _K1 = [0x13,0x7a,0x2c,0x5e,0x91,0x3d,0x66,0x08,0xb4,0x27,0x4f,0x8a,0x1e,0x65,0x2b,0x70];
const _K2 = [0xe1,0x02,0x55,0x9c,0x30,0x7f,0x18,0xa3,0x44,0x6b,0xdd,0x09,0x82,0x5a,0x37,0xce];
const _K3 = [0x5b,0x94,0x21,0x6e,0xc7,0x03,0x89,0x4a,0x12,0xf5,0x60,0x2d,0x7b,0xa8,0x3e,0x15];
function deobf(s, key, idx) {
  const b = Buffer.from(s, 'base64');
  const o = Buffer.alloc(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b[i] ^ key[i % key.length] ^ (idx + 1);
  return o;
}
function secretCopy() {
  const d0 = deobf(_S1, _K1, 0), d1 = deobf(_S2, _K2, 1), d2 = deobf(_S3, _K3, 2);
  const out = Buffer.alloc(d0.length + d1.length + d2.length);
  let r0 = 0, r1 = 0, r2 = 0;
  for (let i = 0; i < out.length; i++) {
    if (i % 3 === 0) out[i] = d0[r0++];
    else if (i % 3 === 1) out[i] = d1[r1++];
    else out[i] = d2[r2++];
  }
  return out;
}
function signCopy(payloadStr) {
  return crypto.createHmac('sha256', secretCopy()).update(payloadStr).digest('base64url');
}

const out = { generatedAt: new Date().toISOString(), target: TARGET_HWID, dias: DIAS, crossCheck: [], license: null, keyFile: null, verify: null, payload: null };

// 1) Contrastar el secreto contra licencias ya emitidas (prueba de que firmamos igual que la app)
for (const f of ['licencia_Prueba.key', 'licencia_Esta_PC.key', 'licencia_Equipo_C057.key']) {
  try {
    const txt = fs.readFileSync(path.join(ROOT, f), 'utf8').trim();
    const parts = txt.split('.');
    if (parts.length !== 3) { out.crossCheck.push({ file: f, ok: false, why: 'formato' }); continue; }
    const recomputed = signCopy(parts[1]);
    out.crossCheck.push({ file: f, ok: recomputed === parts[2], storedSig: parts[2], recomputedSig: recomputed });
  } catch (e) {
    out.crossCheck.push({ file: f, ok: false, why: String(e.message) });
  }
}

// 2) Emitir la licencia de 30 dias
const now = new Date();
const expDate = new Date(now.getTime() + DIAS * 86400000);
const key = lic.makeLicense({
  hwid: TARGET_HWID,
  dias: DIAS,
  exp: expDate.toISOString(),
  emitida: now.toISOString(),
  cliente: CLIENTE,
});
const keyName = 'licencia_0740_3937_2392_2D19_9B7C_268C_A0CB_2E11.key';
fs.writeFileSync(path.join(ROOT, keyName), key, 'utf8');
out.license = key;
out.keyFile = keyName;
out.issuedAt = now.toISOString();
out.expiresAt = expDate.toISOString();
try { out.payload = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8')); } catch (e) {}

// 3) Verificar con la MISMA funcion que usa la app.
//    En este PC dara 'otro_equipo' (firma OK, HWID distinto) => confirma que la firma valida.
try {
  const v = lic.verifyLicense(key);
  out.verify = { ok: v.ok, motivo: v.motivo, hwidLic: v.hwidLic || null, hwidActual: v.hwidActual || null };
} catch (e) { out.verify = { ok: false, motivo: 'error:' + e.message }; }

fs.writeFileSync(path.join(__dirname, 'reporte.json'), JSON.stringify(out, null, 2), 'utf8');
console.log(JSON.stringify(out, null, 2));

app.whenReady().then(() => {
  const win = new BrowserWindow({ width: 900, height: 600, show: true });
  const html = `<html><body style="font-family:Consolas,monospace;font-size:12px;white-space:pre-wrap;padding:12px">
LICENCIA ${TARGET_HWID}
${key}
CROSS-CHECK: ${out.crossCheck.map(c => c.file + '=' + c.ok).join(' | ')}
VERIFY: ${JSON.stringify(out.verify)}
</body></html>`;
  win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html));
  setTimeout(() => { try { app.quit(); } catch (e) {} }, 7000);
});
