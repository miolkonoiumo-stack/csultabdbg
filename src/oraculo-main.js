'use strict';
// Entrada independiente: solo oráculo + operador, sin portal, sin licencia y sin sesión.
//
// Flujo por fila (documento, número):
//   - Operador (Ding): se lanza en PARALELO con varias pestañas. No consume cupo
//     de CloudFront. Tarda 8-18 s, por eso arranca de una vez en segundo plano.
//   - Oráculo BBOG: secuencial con rate limit de 3 s (19 req / 60 s medido en
//     CloudFront). El operador se va resolviendo mientras tanto.
//   - Si el oráculo recibe un 403, espera 65 s y REANUDA la misma fila, sin
//     perder el lote.
const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const oracle = require('./oracle');
const lic = require('./licencia');
const { Operador } = require('./operador');

let win = null;
let operador = null;

// Gate de licencia: este entry es un acceso alterno al oraculo, no puede saltarse la licencia.
function _licPath() { return path.join(app.getPath('userData'), 'licencia.key'); }
function oraculoGate() {
  try {
    const f = _licPath();
    if (!fs.existsSync(f)) return { ok: false, code: 'LICENCIA', error: 'LICENCIA_INVALIDA:sin_licencia' };
    const v = lic.verifyLicense(fs.readFileSync(f, 'utf8').trim());
    if (!v.ok) return { ok: false, code: 'LICENCIA', error: 'LICENCIA_INVALIDA:' + (v.motivo || '') };
    // anti-reloj igual que el gate principal (H-01)
    try {
      const r = lic.antiClockRollback(app.getPath('userData'));
      if (r && r.sospecha && lic.clockBeforeIssue((v.datos && v.datos.emitida) || '')) return { ok: false, code: 'RELOJ', error: 'RELOJ_ALTERADO' };
      const ahead = lic.clockAheadOfSeen(app.getPath('userData'));
      if (ahead && ahead.ahead) return { ok: false, code: 'RELOJ', error: 'RELOJ_ALTERADO' };
    } catch (e2) { /* best-effort */ }
    return null;
  } catch (e) { return { ok: false, code: 'LICENCIA', error: 'LICENCIA_INVALIDA:error' }; }
}

function getOperador() {
  if (!operador) operador = new Operador((m) => { try { console.log('[op]', m); } catch (_) {} });
  return operador;
}

// Normaliza una línea "documento numero" / "documento,numero" / "documento;numero".
function parsePair(line) {
  const parts = String(line || '').split(/[\s,;\t|]+/).map((s) => s.replace(/[^\dA-Za-z]/g, '')).filter(Boolean);
  return { doc: parts[0] || '', numero: parts[1] || '' };
}

function createWindow() {
  win = new BrowserWindow({
    width: 1280,
    height: 880,
    minWidth: 960,
    minHeight: 640,
    title: 'Oráculo BBOG + Operador',
    icon: path.join(__dirname, '..', 'assets', 'icon.ico'),
    webPreferences: {
      preload: path.join(__dirname, 'oraculo-preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.loadFile(path.join(__dirname, 'oraculo.html'));
  win.on('closed', () => { win = null; });
}

function parseRows(rawInput) {
  let rows = [];
  if (Array.isArray(rawInput) && rawInput.length && typeof rawInput[0] === 'object') {
    rows = rawInput.map((r) => ({
      doc: String(r.doc || '').replace(/[^\dA-Za-z]/g, ''),
      numero: String(r.numero || '').replace(/[^\d]/g, ''),
    }));
  } else {
    const lines = Array.isArray(rawInput) ? rawInput : String(rawInput || '').split(/\r?\n/);
    for (const line of lines) {
      if (!String(line || '').trim()) continue;
      const p = parsePair(line);
      if (p.doc || p.numero) rows.push(p);
    }
  }
  return rows.filter((r) => r.doc || r.numero);
}

// Consulta combinada. El oráculo va en primer plano con rate limit; el operador
// corre en paralelo en segundo plano y se va adjuntando a cada fila.
ipcMain.handle('oracle-query', async (e, rawInput, opts) => {
  const g1 = oraculoGate(); if (g1) return Object.assign({ resultados: [] }, g1);
  const w = BrowserWindow.fromWebContents(e.sender);
  const o = opts || {};
  let rows = parseRows(rawInput);
  if (!rows.length) return { ok: false, error: 'No hay filas para consultar.' };
  if (rows.length > oracle.MAX_DOCS) return { ok: false, error: 'Máximo ' + oracle.MAX_DOCS + ' filas por lote (recibidas ' + rows.length + ').' };

  const type = String(o.type || 'CC').toUpperCase();
  const rawDelay = Number(o.delay);
  const delay = Number.isFinite(rawDelay) ? Math.max(oracle.MIN_DELAY, rawDelay) : oracle.MIN_DELAY;
  const conOperador = o.conOperador !== false;
  const cooldownMs = Number(o.cooldownMs) || oracle.COOLDOWN_MS;

  const send = (data) => { try { if (w && !w.isDestroyed()) w.webContents.send('oracle-progress', data); } catch (_) {} };

  const results = rows.map((r, i) => ({
    index: i + 1, doc: r.doc, numero: r.numero, type,
    status: null, response: null, operator: null,
  }));

  // --- Operador: SOLO para filas con registro existente (HTTP 200) ---
  // OJO: esto se lanza DESPUÉS del bucle del oráculo. Si se lanza antes, ninguna
  // fila tiene status todavía (todas null) y no se consulta ningún operador.
  const correrOperador = async () => {
    if (!conOperador) return;
    const idxs = [];
    for (let i = 0; i < results.length; i++) {
      if (results[i].doc && results[i].numero && results[i].status === 200) idxs.push(i);
    }
    if (!idxs.length) { send({ phase: 'operador-start', total: 0 }); return; }
    send({ phase: 'operador-start', total: idxs.length });
    const numeros = idxs.map((i) => results[i].numero);
    const salida = await getOperador().consultarLote(numeros, (k, r) => {
      const i = idxs[k];
      if (i == null) return;
      results[i].operator = r || null;
      send({ phase: 'operador', index: i + 1, result: results[i] });
    });
    for (let k = 0; k < idxs.length; k++) {
      results[idxs[k]].operator = salida[k] || null;
      send({ phase: 'operador', index: idxs[k] + 1, result: results[idxs[k]] });
    }
  };

  // --- Oráculo secuencial con rate limit + enfriamiento adaptativo ---
  let cfg = null;
  try { cfg = await oracle.getCfg(); } catch (_) {}
  let cooldowns = 0;
  let blockedFinal = false;
  let hecho = 0;
  for (let i = 0; i < rows.length; i++) {
    if (!rows[i].doc) { results[i].error = 'Sin documento'; send({ phase: 'result', index: i + 1, result: results[i] }); continue; }
    let r;
    try { r = await oracle.queryOne(rows[i].doc, type, cfg || undefined); }
    catch (err) { r = { doc: rows[i].doc, type, status: 0, error: String((err && err.message) || err) }; }

    if (r.status === 403 && cooldowns < 5) {
      cooldowns++;
      send({ phase: 'cooldown', index: i + 1, total: rows.length, ms: cooldownMs, cooldown: cooldowns });
      await new Promise((res) => setTimeout(res, cooldownMs));
      try { cfg = await oracle.getCfg(); } catch (_) {}
      i--; // reintentar la misma fila
      continue;
    }
    if (r.status === 403) { blockedFinal = true; break; }

    Object.assign(results[i], {
      status: r.status, ms: r.ms, response: r.response || null,
      plain: r.plain, raw: r.raw, decryptNote: r.decryptNote,
      error: r.error, request: r.request, headers: r.headers,
    });
    hecho++;
    send({ phase: 'result', index: i + 1, result: results[i] });
    if (i < rows.length - 1) await new Promise((res) => setTimeout(res, delay));
  }

  // Esperar a que el operador termine lo que falte (puede seguir corriendo).
  try { await correrOperador(); } catch (err) {
    console.log('[op] operador falló: ' + String((err && err.message) || err));
  }

  const counts = { total: results.length, ok: 0, conflicto: 0, error: 0, operador_ok: 0 };
  for (const r of results) {
    const code = r.response ? String(r.response.businessErrorCode || '') : '';
    if (r.status === 200) counts.ok++;
    else if (r.status === 409 && (code === '70015' || code === '404')) counts.conflicto++; // sin registro
    else counts.error++;
    if (r.operator && r.operator.operadora) counts.operador_ok++;
  }

  if (blockedFinal) {
    return {
      ok: false, blocked: true, blockedAt: hecho + 1, cooldowns,
      error: 'CloudFront siguió bloqueando tras ' + cooldowns + ' enfriamientos. Se detuvo el lote; reanude en unos minutos desde la fila ' + (hecho + 2) + '.',
      type, delay, counts, results,
    };
  }
  return { ok: true, type, delay, cooldowns, counts, results };
});

ipcMain.handle('oracle-save', async (e, payload) => {
  const g2 = oraculoGate(); if (g2) return g2;
  try {
    const p = payload || {};
    const defaultName = String(p.defaultName || 'oraculo_bbog.json');
    const filters = Array.isArray(p.filters) && p.filters.length ? p.filters : [{ name: 'Todos', extensions: ['*'] }];
    const res = await dialog.showSaveDialog(win || undefined, {
      title: 'Guardar exportación del oráculo',
      defaultPath: path.join(app.getPath('documents'), defaultName),
      filters,
    });
    if (!res || res.canceled || !res.filePath) return { ok: false, canceled: true };
    const content = String(p.content == null ? '' : p.content);
    fs.writeFileSync(res.filePath, content, 'utf8');
    return { ok: true, path: res.filePath, bytes: Buffer.byteLength(content, 'utf8') };
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err) };
  }
});

app.whenReady().then(async () => {
  app.setAppUserModelId('co.auditoria.consultabbog.oraculo');
  // Autodiagnóstico del operador sobre el .exe empaquetado:
  //   set ORACULO_SELFTEST=3146959639  -> consulta, escribe el resultado y sale.
  if (process.env.ORACULO_SELFTEST) {
    const num = String(process.env.ORACULO_SELFTEST);
    try {
      const r = await getOperador().consultarOperador(num);
      const linea = JSON.stringify({ numero: r.numero, operadora: r.operadora, confianza: r.confianza, fuente: r.fuente || null, error: r.error || null });
      console.log('SELFTEST ' + linea);
      try { fs.writeFileSync(path.join(app.getPath('temp'), 'oraculo-selftest.json'), linea, 'utf8'); } catch (_) {}
    } catch (err) {
      console.log('SELFTEST ERROR ' + String((err && err.message) || err));
    }
    try { await getOperador().dispose(); } catch (_) {}
    app.exit(0);
    return;
  }
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

app.on('window-all-closed', () => { app.quit(); });
app.on('before-quit', async () => { try { if (operador) await operador.dispose(); } catch (_) {} });
