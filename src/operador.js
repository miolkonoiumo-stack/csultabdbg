'use strict';
// operador.js — puente entre el Oráculo BBOG y el motor Ding (consulta de operador).
// Reutiliza el motor oficial de `operador` (motor.js + respaldo.js) pero
// gestiona su propio navegador Playwright (Edge/Chrome) para resolver el
// operador de cada número de celular.
//
// IMPORTANTE: Ding NO tiene relación con CloudFront, así que no consume cupo del
// oráculo. Como tarda 8-18 s por número (vs ~1.2 s el oráculo), es el cuello de
// botella real: se paraleliza con varias pestañas para no frenar el lote.

const path = require('path');
const fs = require('fs');

const CANDIDATOS_MOTOR = [
  path.join(__dirname, 'motor-ding'),
  'D:\\bavilla\\Herramientas\\operador\\_extract',
];

function cargarMotor() {
  for (const dir of CANDIDATOS_MOTOR) {
    const m = path.join(dir, 'motor.js');
    if (fs.existsSync(m)) {
      try {
        const MOTOR = require(m);
        let RESPALDO = null;
        try { RESPALDO = require(path.join(dir, 'respaldo.js')); } catch (_) {}
        return { ok: true, MOTOR, RESPALDO, dir };
      } catch (err) {
        return { ok: false, error: 'No se pudo cargar el motor Ding: ' + err.message };
      }
    }
  }
  return { ok: false, error: 'No se encontró motor.js de Ding en ' + CANDIDATOS_MOTOR.join(' , ') };
}

let PW = null;
function cargarPlaywright() {
  if (PW) return PW;
  try { PW = require('playwright'); return PW; }
  catch (e) { return null; }
}

const RECICLAR_CADA = 12;
const TABS_POR_DEFECTO = 3;
const UMBRAL_RESPALDO_MS = 3000;

function uaReal(canal, version) {
  const base = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
    '(KHTML, like Gecko) Chrome/' + version + ' Safari/537.36';
  return canal === 'msedge' ? base + ' Edg/' + version : base;
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

// Gestor de navegador (mismo patrón que main.js de operador: Edge primero, Chrome de respaldo).
class Operador {
  constructor(logger) {
    this.log = typeof logger === 'function' ? logger : () => {};
    this.browser = null;
    this.tabs = [];       // [{ id, context, consultas, busy }]
    this.canalPreferido = null;
    this.pending = [];    // cola de trabajos { num, resolve, reject }
    this.draining = false;
    const m = cargarMotor();
    this.ok = m.ok;
    this.error = m.error || null;
    this.MOTOR = m.MOTOR;
    this.RESPALDO = m.RESPALDO;
    this.motorDir = m.dir;
    this.tabsDeseadas = TABS_POR_DEFECTO;
  }

  async ensureBrowser() {
    const pw = cargarPlaywright();
    if (!pw) return { ok: false, error: 'Falta Playwright. Ejecute: npm install playwright' };
    if (this.browser && this.browser.isConnected()) return { ok: true };
    const todos = ['msedge', 'chrome'];
    const channels = this.canalPreferido
      ? [this.canalPreferido].concat(todos.filter((c) => c !== this.canalPreferido))
      : todos;
    let lastErr = null;
    for (const ch of channels) {
      try {
        const cleanEnv = { ...process.env };
        delete cleanEnv.ELECTRON_RUN_AS_NODE;
        delete cleanEnv.ELECTRON_NO_ATTACH_CONSOLE;
        delete cleanEnv.ELECTRON_ENABLE_LOGGING;
        delete cleanEnv.ELECTRON_ENABLE_STACK_DUMPING;
        delete cleanEnv.NODE_OPTIONS;
        delete cleanEnv.ELECTRON_RENDERER_URL;
        const b = await pw.chromium.launch({
          channel: ch, headless: true, env: cleanEnv,
          args: [
            '--disable-blink-features=AutomationControlled',
            '--disable-dev-shm-usage',
            '--no-sandbox',
            '--disable-gpu',
            '--window-position=-2400,-2400',
          ],
        });
        const version = b.version();
        const ua = uaReal(ch, version);
        // Reciclar pestañas viejas si se cambia de navegador
        this.tabs = [];
        this.browser = b;
        this.canalPreferido = ch;
        for (let k = 0; k < this.tabsDeseadas; k++) {
          const context = await b.newContext({ viewport: { width: 1366, height: 900 }, userAgent: ua });
          this.tabs.push({ context, consultas: 0, busy: false, canal: ch });
        }
        this.log('operador: navegador OK ' + ch + ' ' + version + ' con ' + this.tabs.length + ' pestañas');
        return { ok: true, canal: ch, tabs: this.tabs.length };
      } catch (e) {
        lastErr = e;
        try { if (this.browser) await this.browser.close(); } catch (_) {}
        this.browser = null; this.tabs = [];
      }
    }
    return { ok: false, error: 'No se pudo iniciar Edge/Chrome: ' + (lastErr ? lastErr.message : '') };
  }

  async closeBrowser() {
    for (const t of this.tabs) { try { await t.context.close(); } catch (_) {} }
    this.tabs = [];
    try { if (this.browser) await this.browser.close(); } catch (_) {}
    this.browser = null;
  }

  async recycleTab(tab) {
    const idx = this.tabs.indexOf(tab);
    try { await tab.context.close(); } catch (_) {}
    if (!this.browser || !this.browser.isConnected()) {
      if (idx >= 0) this.tabs.splice(idx, 1);
      return false;
    }
    try {
      const context = await this.browser.newContext({ viewport: { width: 1366, height: 900 }, userAgent: uaReal(tab.canal, this.browser.version()) });
      const nuevo = { context, consultas: 0, busy: false, canal: tab.canal };
      if (idx >= 0) this.tabs[idx] = nuevo;
      return true;
    } catch (_) {
      if (idx >= 0) this.tabs.splice(idx, 1);
      return false;
    }
  }

  // Un ciclo completo para un número en una pestaña concreta.
  async runOnTab(tab, num) {
    const { MOTOR, RESPALDO } = this;
    let ultimo = null;
    const t0 = Date.now();
    for (let intento = 0; intento < 3; intento++) {
      if (!this.browser || !this.browser.isConnected()) {
        const lz = await this.ensureBrowser();
        if (!lz.ok) return { ok: false, motivo: 'SIN_NAVEGADOR', detalle: lz.error, intentos: intento + 1 };
        // la pestaña pudo cambiar: reasignamos
        const libre = this.tabs.find((x) => !x.busy) || this.tabs[0];
        if (libre) tab = libre;
      }
      if (!tab || !tab.context) return { ok: false, motivo: 'SIN_CONTEXTO', intentos: intento + 1 };
      ultimo = await MOTOR.consultarEnPestana(tab.context, num, { timeoutResp: 25000 });
      if (ultimo && ultimo.ok) return { ...ultimo, intentos: intento + 1, ms: Date.now() - t0 };
      this.log('operador retry ' + num + ' intento ' + (intento + 1) + ' motivo=' + ((ultimo && ultimo.motivo) || '?'));
      if (ultimo && ultimo.motivo === 'TURNSTILE') break;
      if (ultimo && (ultimo.motivo === 'RED' || ultimo.motivo === 'ESCRITURA' || ultimo.motivo === 'SIN_CONTEXTO')) {
        await this.recycleTab(tab);
        const libre = this.tabs.find((x) => !x.busy) || tab;
        tab = libre;
      }
      if (intento < 2) await sleep(900 + intento * 1600);
    }
    // Respaldo portabilidad oficial (solo si tarda demasiado o falló)
    const transcurrido = Date.now() - t0;
    if ((!ultimo || !ultimo.ok) && RESPALDO && transcurrido > UMBRAL_RESPALDO_MS) {
      try {
        const rp = await RESPALDO.consultarPortabilidad(tab && tab.context, num, { timeoutResp: 30000 });
        if (rp && rp.ok && rp.operadora) {
          return {
            ok: true, raw: null, status: null, fuente: 'portabilidad-oficial',
            operadoraRespaldo: rp.operadora, portado: rp.portado, nrn: rp.nrn,
            donante: rp.donante, estado: rp.estado, intentos: (ultimo && ultimo.intentos) || 3, ms: Date.now() - t0,
          };
        }
      } catch (e) { this.log('operador respaldo EXC ' + e.message); }
    }
    return { ...(ultimo || { ok: false, motivo: 'SIN_RESPUESTA' }), intentos: (ultimo && ultimo.intentos) || 3, ms: Date.now() - t0 };
  }

  // Coordinador: arranca el navegador si hace falta y reparte trabajos entre pestañas libres.
  async drain() {
    if (this.draining) return;
    this.draining = true;
    try {
      // El navegador se crea AQUÍ, antes de consumir la cola. Antes se llamaba
      // desde runOnTab, que ya había sacado el trabajo: la cola se vaciaba con
      // tabs=[] y todo fallaba con «Sin navegador disponible».
      if (!this.browser || !this.browser.isConnected() || !this.tabs.length) {
        const lz = await this.ensureBrowser();
        if (!lz.ok) {
          const err = new Error(lz.error || 'Sin navegador disponible');
          while (this.pending.length) this.pending.shift().reject(err);
          return;
        }
      }
      // Lanza hasta N trabajos en paralelo (una pestaña por trabajo).
      const enCurso = [];
      while (this.pending.length) {
        const tab = this.tabs.find((t) => !t.busy);
        if (!tab) break;
        const job = this.pending.shift();
        tab.busy = true;
        const p = (async () => {
          try {
            if (tab.consultas >= RECICLAR_CADA) {
              const okRec = await this.recycleTab(tab);
              if (!okRec) throw new Error('No se pudo reciclar la pestaña');
            }
            tab.consultas++;
            const raw = await this.runOnTab(tab, job.num);
            job.resolve(this.MOTOR.extract(job.num, raw));
          } catch (err) {
            job.reject(err);
          } finally {
            tab.busy = false;
          }
        })();
        enCurso.push(p);
      }
      if (enCurso.length) await Promise.allSettled(enCurso);
    } finally {
      this.draining = false;
      // Si quedaron trabajos pendientes (más de los que caben en las pestañas), seguir.
      if (this.pending.length) { setImmediate(() => this.drain()); }
    }
  }

  // Devuelve una promesa con el resultado del operador para este número.
  consultarOperador(num) {
    if (!this.ok) {
      return Promise.resolve({ numero: String(num), operadora: null, confianza: 'SinDatos', error: this.error, candidatos: [], tipos: [] });
    }
    const norm = this.MOTOR.norm(num);
    return new Promise((resolve, reject) => {
      this.pending.push({ num: norm, resolve, reject });
      this.drain();
    });
  }

  // Consulta en lote: devuelve un array en el mismo orden de entrada.
  // onEach(k, resultado) se invoca en cuanto cada número termina (progreso en vivo).
  async consultarLote(numeros, onEach) {
    const list = Array.from(numeros);
    const promesas = list.map((n, k) => this.consultarOperador(n).catch((e) => ({
      numero: String(n), operadora: null, confianza: 'SinDatos',
      error: String((e && e.message) || e), candidatos: [], tipos: [],
    })).then((r) => {
      if (typeof onEach === 'function') { try { onEach(k, r); } catch (_) {} }
      return r;
    }));
    const out = [];
    for (let k = 0; k < promesas.length; k++) out.push(await promesas[k]);
    return out;
  }

  async dispose() { this.pending = []; await this.closeBrowser(); }
}

module.exports = { Operador, TABS_POR_DEFECTO };
