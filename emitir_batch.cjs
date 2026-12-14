// EMISOR BATCH de licencias - Bavilla
// Uso: crea un archivo clientes.txt con una linea por cliente:
//   HWID | Cliente | Dias
//   C604-C120-7AA5-8FB9-C0E0-C905-C454-48DE | Juan Perez | 365
// (Dias opcional; si no se pone, usa --dias por defecto o ilimitado)
// Luego: node emitir_batch.cjs clientes.txt [diasPorDefecto]
const { makeLicense } = require('./src/licencia');
const fs = require('fs');

const file = process.argv[2];
const diasDef = process.argv[3] ? parseInt(process.argv[3], 10) : null;
if (!file || !fs.existsSync(file)) {
  console.log('Uso: node emitir_batch.cjs clientes.txt [diasPorDefecto]');
  process.exit(1);
}
const outDir = 'licencias_emitidas';
if (!fs.existsSync(outDir)) fs.mkdirSync(outDir);
const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
let n = 0;
const resumen = [];
for (const line of lines) {
  const [hwid, cliente, diasStr] = line.split('|').map(s => (s || '').trim());
  if (!hwid) continue;
  const dias = diasStr ? parseInt(diasStr, 10) : diasDef;
  const lic = makeLicense({ hwid, dias: dias || null, exp: null, cliente: cliente || '' });
  const safe = (cliente || hwid).replace(/[^a-zA-Z0-9]/g, '_').slice(0, 30);
  const fname = `${outDir}/licencia_${safe}.key`;
  fs.writeFileSync(fname, lic);
  n++;
  resumen.push({ hwid, cliente: cliente || '(sin nombre)', dias: dias || '(ilimitado)', file: fname });
  console.log(`[OK] ${cliente || hwid} -> ${fname}`);
}
console.log(`\n=== ${n} licencias generadas en ./${outDir}/ ===`);
fs.writeFileSync(`${outDir}/RESUMEN.txt`, resumen.map(r => `${r.cliente} | ${r.hwid} | dias:${r.dias} | ${r.file}`).join('\n'));
