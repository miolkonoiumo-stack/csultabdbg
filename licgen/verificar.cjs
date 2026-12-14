'use strict';
// Verificacion de compatibilidad de la licencia emitida (no modifica nada).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const ROOT = path.join(__dirname, '..');
process.chdir(ROOT);
const lic = require(path.join(ROOT, 'src', 'licencia'));

const out = {};
const KEYFILE = process.argv[2] || 'licencia_Equipo_0740.key';
out.archivo = KEYFILE;
const txt = fs.readFileSync(KEYFILE, 'utf8').trim();
out.licencia = txt;
out.partes = txt.split('.').length;
const p = JSON.parse(Buffer.from(txt.split('.')[1], 'base64url').toString('utf8'));
out.payload = p;
const em = Date.parse(p.emitida);
const lim = em + p.dias * 86400000;
out.calculado = {
  emitida: new Date(em).toISOString(),
  dias: p.dias,
  limite: new Date(lim).toISOString(),
  ahora: new Date().toISOString(),
  dias_restantes_aprox: Math.round((lim - Date.now()) / 86400000),
};

// 1) La propia app valida la firma. En este PC debe dar 'otro_equipo' (firma OK, HWID distinto).
const v = lic.verifyLicense(txt);
out.verifyLicense = { ok: v.ok, motivo: v.motivo, hwidLic: v.hwidLic || null, hwidActual: v.hwidActual || null };
out.hwidLocal = lic.computeHWID();
out.hwidCoincideEstePC = out.hwidLocal === p.hwid;

// 2) Controles negativos reales: firma alterada y payload alterado -> firma_invalida
out.control_firma_alterada = lic.verifyLicense(txt.slice(0, -1) + (txt.slice(-1) === 'A' ? 'B' : 'A')).motivo;
{
  const parts = txt.split('.');
  const raw = Buffer.from(parts[1], 'base64url');
  raw[0] = raw[0] ^ 0x01;
  out.control_payload_alterado = lic.verifyLicense('BVLIC.' + raw.toString('base64url') + '.' + parts[2]).motivo;
}

// 3) Confirmar que el binario empaquetado usa el MISMO secreto que src/licencia.js
try {
  const asar = require('@electron/asar');
  const arch = path.join(ROOT, 'dist', 'win-unpacked', 'resources', 'app.asar');
  const bin = asar.extractFile(arch, 'src\\licencia.js');
  const src = fs.readFileSync(path.join(ROOT, 'src', 'licencia.js'));
  out.asar = {
    ruta: arch,
    licencia_js_en_asar: true,
    sha256_asar: crypto.createHash('sha256').update(bin).digest('hex'),
    sha256_src: crypto.createHash('sha256').update(src).digest('hex'),
    identico: crypto.createHash('sha256').update(bin).digest('hex') === crypto.createHash('sha256').update(src).digest('hex'),
    secretosIguales: bin.includes(Buffer.from('ajKkE4TGLCEtCOs=')) && bin.includes(Buffer.from('Fz246rnFTZb9ow==')),
  };
} catch (e) { out.asar = { error: String(e && e.message || e) }; }

// 4) Las licencias antiguas tambien validan firma con este mismo modulo (prueba del secreto)
try {
  const viejo = fs.readFileSync('licencia_Prueba.key', 'utf8').trim();
  const vv = lic.verifyLicense(viejo);
  out.licenciaAntigua = { motivo: vv.motivo, firmaOK: vv.motivo === 'otro_equipo' };
} catch (e) { out.licenciaAntigua = { error: String(e.message) }; }

console.log(JSON.stringify(out, null, 2));
