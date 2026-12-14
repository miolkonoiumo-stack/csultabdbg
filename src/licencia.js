'use strict';
// ============================================================================
// SISTEMA DE LICENCIAS - ConsultaBBOG / Bavilla
// Vinculado a EQUIPO (HWID) + fecha de expiracion. Firmado con HMAC-SHA256.
// Anti-reuso: una licencia solo vale en el equipo cuyo HWID incluye.
// ============================================================================
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

// ---- Secreto embebido ofuscado (XOR con clave fija + base64) ----------------
// NUNCA en claro. Se reconstruye en runtime. Ofuscacion partida en 3 trozos entrelazados,
// cada uno XOR con su propia clave + indice. Dificulta la extraccion estatica.
const _S1 = 'ajKkE4TGLCEtCOs=';
const _S2 = 'cHlR7964Z+DCGjw=';
const _S3 = 'Fz246rnFTZb9ow==';
const _K1 = [0x13,0x7a,0x2c,0x5e,0x91,0x3d,0x66,0x08,0xb4,0x27,0x4f,0x8a,0x1e,0x65,0x2b,0x70];
const _K2 = [0xe1,0x02,0x55,0x9c,0x30,0x7f,0x18,0xa3,0x44,0x6b,0xdd,0x09,0x82,0x5a,0x37,0xce];
const _K3 = [0x5b,0x94,0x21,0x6e,0xc7,0x03,0x89,0x4a,0x12,0xf5,0x60,0x2d,0x7b,0xa8,0x3e,0x15];
function _deobf(s, key, idx) {
  const b = Buffer.from(s, 'base64');
  const o = Buffer.alloc(b.length);
  for (let i = 0; i < b.length; i++) o[i] = b[i] ^ key[i % key.length] ^ (idx + 1);
  return o;
}
let _secretCache = null;
function _secret() {
  if (_secretCache) return _secretCache;
  const d0 = _deobf(_S1, _K1, 0), d1 = _deobf(_S2, _K2, 1), d2 = _deobf(_S3, _K3, 2);
  const out = Buffer.alloc(d0.length + d1.length + d2.length);
  let r0 = 0, r1 = 0, r2 = 0;
  for (let i = 0; i < out.length; i++) {
    if (i % 3 === 0) out[i] = d0[r0++];
    else if (i % 3 === 1) out[i] = d1[r1++];
    else out[i] = d2[r2++];
  }
  // Sin fallback a un secreto conocido: si la deobfuscacion se rompe, la firma
  // no debe poder falsificarse con una cadena adivinable. Mejor fallar cerrado.
  if (out.length < 16) throw new Error('licencia: secreto no disponible');
  _secretCache = out;
  return out;
}

// ---- HWID: identificador estable del equipo ---------------------------------
function _machineGuid() {
  try {
    const out = execFileSync('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], { encoding: 'utf8', windowsHide: true });
    const m = out.match(/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]+)/);
    if (m) return m[1].trim();
  } catch (e) {}
  return '';
}
function _primaryMac() {
  const ifs = os.networkInterfaces();
  const macs = [];
  for (const k in ifs) for (const a of ifs[k]) {
    if (!a.internal && a.mac && a.mac !== '00:00:00:00:00:00') macs.push(a.mac.toLowerCase());
  }
  macs.sort();
  return macs[0] || '';
}

// HWID ROBUSTO: base = MachineGuid (dificil de falsificar, requiere admin+reinstalar OS).
// CPU y placa (disk serial si se puede) como refuerzo. NO dependemos de hostname ni MAC
// (ambos trivialmente cambiables por el usuario) como base principal.
function _diskSerial() {
  try {
    const out = execFileSync('wmic', ['diskdrive', 'get', 'SerialNumber'], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
    const lines = out.split(/\r?\n/).map(s => s.trim()).filter(Boolean).filter(s => s.toUpperCase() !== 'SERIALNUMBER');
    return (lines[0] || '').trim();
  } catch (e) { return ''; }
}
function _biosSerial() {
  try {
    const out = execFileSync('wmic', ['bios', 'get', 'SerialNumber'], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
    const lines = out.split(/\r?\n/).map(s => s.trim()).filter(Boolean).filter(s => s.toUpperCase() !== 'SERIALNUMBER');
    return (lines[0] || '').trim();
  } catch (e) { return ''; }
}
function computeHWID() {
  const guid = _machineGuid();
  const cpu = (os.cpus()[0] && os.cpus()[0].model || '').trim();
  const disk = _diskSerial();
  const bios = _biosSerial();
  // Base = MachineGuid PRIMARIO + CPU + disk serial + BIOS serial (todos dificiles de clonar sin reemplazar HW).
  // Si por alguna razon no hay MachineGuid, caemos a disk+bios+cpu (no hostname ni MAC).
  let base;
  if (guid) base = 'G:' + guid + '|C:' + cpu + '|D:' + disk + '|B:' + bios;
  else base = 'C:' + cpu + '|D:' + disk + '|B:' + bios; // fallback sin hostname/MAC
  const h = crypto.createHash('sha256').update(base).digest('hex').toUpperCase();
  return h.match(/.{1,4}/g).slice(0, 8).join('-');
}

// Huella de "componentes blandos" (hostname+MAC) solo para detectar si el equipo cambia de red/nombre.
// NO forma parte del HWID principal, pero ayuda a detectar clonacion/VM.
function softFingerprint() {
  try {
    const host = os.hostname() || '';
    const mac = _primaryMac();
    const h = crypto.createHash('sha256').update(host + '|' + mac).digest('hex').toUpperCase();
    return h.match(/.{1,4}/g).slice(0, 4).join('-');
  } catch (e) { return ''; }
}

// ---- Codificacion/verificacion de licencia ----------------------------------
function _sign(payloadStr) {
  return crypto.createHmac('sha256', _secret()).update(payloadStr).digest('base64url');
}
function _safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// Version de esquema de licencia. 1 = licencias antiguas (sin campo ver), 2 = nuevas.
// Las licencias v2 son las UNICAS validas en la version actual del programa (v2+).
const LIC_VER = 2;

// Crea el texto de licencia (para firmar/emitir). payload = {hwid, exp, dias, emitida, id}
function makeLicense(payload) {
  const p = {
    ver: LIC_VER,                    // version del esquema (v1 no lo tenia -> queda INVALIDO)
    hwid: payload.hwid,
    exp: payload.exp || null,        // ISO date (fin de licencia) o null = sin fecha tope pero con dias
    dias: payload.dias || null,      // numero de dias desde emitida
    emitida: payload.emitida || new Date().toISOString(),
    id: payload.id || crypto.randomBytes(6).toString('hex'),
    cliente: payload.cliente || '',
  };
  const payloadStr = Buffer.from(JSON.stringify(p)).toString('base64url');
  const sig = _sign(payloadStr);
  return 'BVLIC.' + payloadStr + '.' + sig;
}

// Verifica una licencia contra el equipo actual. Devuelve {ok, motivo, datos, restanteMs}
function verifyLicense(licText) {
  try {
    if (!licText || typeof licText !== 'string') return { ok: false, motivo: 'sin_licencia' };
    const parts = licText.trim().split('.');
    if (parts.length !== 3 || parts[0] !== 'BVLIC') return { ok: false, motivo: 'formato' };
    const [, payloadStr, sig] = parts;
    const expectSig = _sign(payloadStr);
    if (!_safeEqual(sig, expectSig)) return { ok: false, motivo: 'firma_invalida' };
    let p;
    try { p = JSON.parse(Buffer.from(payloadStr, 'base64url').toString('utf8')); }
    catch (e) { return { ok: false, motivo: 'payload_corrupto' }; }
    if (Number(p.ver || 1) < LIC_VER) return { ok: false, motivo: 'version_antigua', ver: Number(p.ver || 1), verRequerida: LIC_VER };

    const hwidActual = computeHWID();
    if (p.hwid !== hwidActual) return { ok: false, motivo: 'otro_equipo', hwidActual, hwidLic: p.hwid };

    const now = Date.now();
    // 0) reloj atrasado respecto a la emision -> manipulacion evidente
    if (clockBeforeIssue(p.emitida)) return { ok: false, motivo: 'reloj_alterado' };
    // 1) expiracion absoluta
    if (p.exp) {
      const expMs = Date.parse(p.exp);
      if (isNaN(expMs)) return { ok: false, motivo: 'fecha_invalida' };
      if (now > expMs) return { ok: false, motivo: 'expirada', exp: p.exp };
    }
    // 2) expiracion por dias desde emision
    if (p.dias) {
      const emMs = Date.parse(p.emitida);
      if (!isNaN(emMs)) {
        const lim = emMs + p.dias * 86400000;
        if (now > lim) return { ok: false, motivo: 'expirada_dias', exp: new Date(lim).toISOString() };
      }
    }
    const restMs = p.exp ? (Date.parse(p.exp) - now) : (p.dias ? (Date.parse(p.emitida) + p.dias * 86400000 - now) : null);
    return { ok: true, motivo: 'ok', datos: p, restanteMs: restMs };
  } catch (e) {
    return { ok: false, motivo: 'error:' + (e && e.message) };
  }
}

// ---- Anti-retroceso de reloj -----------------------------------------------
// Guarda el ultimo timestamp visto; si el reloj retrocede mucho -> sospecha.
function antiClockRollback(userDataDir) {
  try {
    const f = path.join(userDataDir, '.lic_state');
    // Estados redundantes: archivo principal + espejo en otra ubicacion (AppData\Roaming\.bstate)
    const f2 = path.join(os.homedir(), 'AppData', 'Roaming', '.bstate');
    let prev = 0, prev2 = 0;
    try { prev = parseInt(fs.readFileSync(f, 'utf8'), 10) || 0; } catch (e) {}
    try { prev2 = parseInt(fs.readFileSync(f2, 'utf8'), 10) || 0; } catch (e) {}
    const maxPrev = Math.max(prev, prev2);
    const now = Date.now();
    // AUTO-SANABLE: un prev en el FUTURO es dato corrupto (o un test), NO un ataque util.
    // Solo 'sospecha' si el reloj esta ATRASADO respecto al maximo visto (>5min); es informativo.
    // El gate real lo decide clockBeforeIssue() + expiracion, no este valor.
    let sospecha = false;
    if (maxPrev && now < maxPrev - 5 * 60 * 1000) sospecha = true;
    // Si prev esta en el futuro (>5min adelante), tratarlo como corrupto y NO propagarlo.
    const prevUtil = (maxPrev && maxPrev > now + 5 * 60 * 1000) ? now : maxPrev;
    const nuevo = Math.max(now, prevUtil);
    try { fs.writeFileSync(f, String(nuevo)); } catch (e) {}
    try { fs.mkdirSync(path.dirname(f2), { recursive: true }); fs.writeFileSync(f2, String(nuevo)); } catch (e) {}
    return { tampered: false, sospecha, prev: prevUtil, now };
  } catch (e) { return { tampered: false, sospecha: false }; }
}

// Detecta reloj claramente atrasado vs emision de licencia (now muy anterior a emitida)
function clockBeforeIssue(emitidaISO) {
  try {
    const em = Date.parse(emitidaISO);
    if (!isNaN(em) && Date.now() < em - 24 * 3600 * 1000) return true; // >1 dia antes de emision = sospecha
  } catch (e) {}
  return false;
}

// Reloj adelantado respecto al maximo visto por el anti-retroceso: si el usuario
// adelanta el reloj para "pasar" una expiracion, el monótono guardado delata.
function clockAheadOfSeen(userDataDir) {
  try {
    const f = path.join(userDataDir, '.lic_state');
    const f2 = path.join(os.homedir(), 'AppData', 'Roaming', '.bstate');
    let prev = 0, prev2 = 0;
    try { prev = parseInt(fs.readFileSync(f, 'utf8'), 10) || 0; } catch (e) {}
    try { prev2 = parseInt(fs.readFileSync(f2, 'utf8'), 10) || 0; } catch (e) {}
    const maxPrev = Math.max(prev, prev2);
    if (!maxPrev) return { ahead: false };
    const now = Date.now();
    // Si el reloj actual va > 24h por delante del ultimo visto, es sospechoso de adelanto.
    if (now > maxPrev + 24 * 3600 * 1000) return { ahead: true, seen: maxPrev, now };
    return { ahead: false, seen: maxPrev, now };
  } catch (e) { return { ahead: false }; }
}

module.exports = { LIC_VER, computeHWID, softFingerprint, makeLicense, verifyLicense, antiClockRollback, clockBeforeIssue, clockAheadOfSeen };
