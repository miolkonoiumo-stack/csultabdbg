// EMISOR DE LICENCIAS - solo para el desarrollador (Bavilla)
// Uso:
//   node emitir_licencia.cjs --hwid "XXXX-XXXX-..." --dias 30 --cliente "Juan"
//   node emitir_licencia.cjs --hwid "XXXX-..." --exp 2026-12-31T23:59:59
//   node emitir_licencia.cjs --mock               (genera licencia para ESTE equipo, prueba)
const { makeLicense, computeHWID } = require('./src/licencia');
const fs = require('fs');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 ? process.argv[i + 1] : def;
}
const mock = process.argv.includes('--mock');
const hwid = mock ? computeHWID() : arg('hwid', '');
const dias = arg('dias', null);
const exp = arg('exp', null);
const cliente = arg('cliente', '');

if (!hwid) {
  console.log('Falta --hwid. HWID de este equipo:', computeHWID());
  process.exit(1);
}
const lic = makeLicense({ hwid, dias: dias ? parseInt(dias, 10) : null, exp, cliente });
console.log('==== LICENCIA GENERADA ====');
console.log('HWID    :', hwid);
console.log('Cliente :', cliente || '(sin nombre)');
console.log('Dias    :', dias || '(sin limite por dias)');
console.log('Expira  :', exp || '(sin fecha absoluta)');
console.log('----------------------------------------');
console.log(lic);
console.log('----------------------------------------');
const fname = 'licencia_' + (cliente || hwid).replace(/[^a-zA-Z0-9]/g, '_').slice(0, 24) + '.key';
fs.writeFileSync(fname, lic);
console.log('Guardada en:', fname);
