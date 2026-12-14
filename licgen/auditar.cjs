'use strict';
const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, '..');
process.chdir(ROOT);
const lic = require(path.join(ROOT, 'src', 'licencia'));
const globs = fs.readdirSync(ROOT).filter(f => f.toLowerCase().endsWith('.key'));
const res = [];
for (const f of globs) {
  const txt = fs.readFileSync(f, 'utf8').trim();
  const v = lic.verifyLicense(txt);
  let p = null; try { p = JSON.parse(Buffer.from(txt.split('.')[1], 'base64url').toString('utf8')); } catch (e) {}
  res.push({ file: f, motivo: v.motivo, exp: v.datos && v.datos.exp, dias: v.datos && v.datos.dias, emitida: v.datos && v.datos.emitida, hwid: p && p.hwid });
}
// control de manipulacion correcto: cambiar el ULTIMO caracter de la firma
const good = fs.readFileSync('licencia_Equipo_0740.key', 'utf8').trim();
const badSig = good.slice(0, -1) + (good.slice(-1) === 'A' ? 'B' : 'A');
const ctrl = lic.verifyLicense(badSig).motivo;
// control de manipulacion del payload: cambiar un digito del hwid en el JSON y re-firmar NO se puede;
// en su lugar alteramos un byte del payload y mantenemos la firma:
const parts = good.split('.');
const raw = Buffer.from(parts[1], 'base64url');
raw[0] = raw[0] ^ 0x01;
const tampered = 'BVLIC.' + raw.toString('base64url') + '.' + parts[2];
const ctrl2 = lic.verifyLicense(tampered).motivo;
const mt = (p) => { try { return fs.statSync(p).mtime.toISOString(); } catch (e) { return null; } };
console.log(JSON.stringify({
  keys: res,
  control_firma_alterada: ctrl,
  control_payload_alterado: ctrl2,
  hwid_local: lic.computeHWID(),
  mtimes: {
    src_licencia: mt('src/licencia.js'),
    asar: mt('dist/win-unpacked/resources/app.asar'),
    exe: mt('dist/win-unpacked/ConsultaBBOG.exe'),
    emitir_script: mt('emitir_licencia.cjs'),
  },
  exe_list: fs.readdirSync('dist/win-unpacked').filter(f => f.toLowerCase().endsWith('.exe')),
}, null, 2));
