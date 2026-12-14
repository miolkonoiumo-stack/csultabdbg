// motor.js - motor de consulta de operador (Ding) para pcol-ding
const fs = require('fs');
const path = require('path');

const HOME_URL = 'https://www.ding.com/';

// Selectores candidatos del campo de numero, del mas al menos especifico.
// Ding ha cambiado el placeholder mas de una vez; se prueban todos.
const INPUT_SELS = [
  'input[placeholder="Enter number"]',
  'input[placeholder*="number" i]',
  'input[placeholder*="n\u00famero" i]',
  'input[type="tel"]',
  'input[name="phoneNumber"]',
  'input[inputmode="tel"]',
];

// ---------------------------------------------------------------------------
// Normalizacion (identica a la del resto de la app)
// ---------------------------------------------------------------------------
function norm(n) {
  n = String(n || '').replace(/[^0-9]/g, '');
  if (n.startsWith('57') && n.length === 12) n = n.slice(2);
  return n;
}

const soloDigitos = (s) => String(s || '').replace(/[^0-9]/g, '');

/**
 * Encuentra el campo de numero. Devuelve un ElementHandle o null.
 * No espera: para esperar se usa esperarCampo().
 */
async function buscarCampo(page) {
  for (const sel of INPUT_SELS) {
    try {
      const el = await page.$(sel);
      if (el && (await el.isVisible()) && (await el.isEnabled())) return el;
    } catch (e) { /* el puede quedar detached: probar el siguiente */ }
  }
  return null;
}

/**
 * Espera a que el campo exista, sea visible y NO este deshabilitado.
 * Devuelve el handle o null si se agoto el tiempo.
 */
async function esperarCampo(page, timeoutMs = 20000) {
  const t0 = Date.now();
  let pausa = 150;
  while (Date.now() - t0 < timeoutMs) {
    const el = await buscarCampo(page);
    if (el) return el;
    try { await page.waitForTimeout(pausa); } catch (e) { return null; }
    pausa = Math.min(600, Math.round(pausa * 1.4));
  }
  return null;
}

/**
 * Escribe `num` en el campo y CONFIRMA que quedo exactamente ese numero.
 * Devuelve { ok, valor }.
 */
async function escribirNumero(page, num) {
  const campo = await esperarCampo(page, 12000);
  if (!campo) return { ok: false, valor: null, motivo: 'SIN_CAMPO' };

  for (let intento = 0; intento < 3; intento++) {
    try {
      // 1) Limpiar SIEMPRE antes de escribir: evita la duplicacion.
      await campo.click({ force: true }).catch(() => {});
      await campo.fill('').catch(async () => {
        await campo.evaluate((el) => { el.value = ''; el.dispatchEvent(new Event('input', { bubbles: true })); });
      });

      // 2) fill() dispara los eventos que React escucha (input/change).
      let escritoOk = true;
      try {
        await campo.fill(num);
      } catch (e) {
        escritoOk = false;
      }

      let valor = soloDigitos(await campo.evaluate((el) => el.value).catch(() => ''));

      // 3) Respaldo: si fill() no dejo el valor (componentes controlados que
      //    ignoran el evento), se teclea. Se vuelve a limpiar antes.
      if (valor !== num) {
        await campo.fill('').catch(() => {});
        await campo.click({ force: true }).catch(() => {});
        await page.keyboard.type(num, { delay: 45 });
        valor = soloDigitos(await campo.evaluate((el) => el.value).catch(() => ''));
      }

      // 4) IGUALDAD EXACTA. `includes()` fue el bug original.
      if (valor === num) return { ok: true, valor };

      // A veces Ding normaliza a "+573146959639": aceptar si CONTIENE una sola
      // vez el numero como sufijo y no hay otros digitos de mas.
      const limpio = soloDigitos(valor);
      if (limpio === num || limpio === '57' + num) return { ok: true, valor };

      await page.waitForTimeout(400);
    } catch (e) {
      // campo detached (React lo remonto): buscarlo de nuevo
      const nuevo = await esperarCampo(page, 6000);
      if (!nuevo) return { ok: false, valor: null, motivo: 'CAMPO_PERDIDO' };
    }
  }
  const final = await page.$(INPUT_SELS[0]).then((el) => el && el.evaluate((e) => e.value)).catch(() => null);
  return { ok: false, valor: final, motivo: 'NO_ESCUCHADO' };
}

/**
 * Espera la respuesta de operatorlookup. Se resuelve con el JSON si llega
 * antes del timeout, o con { tipo: 'TIMEOUT' }.
 */
function esperarRespuesta(page, timeoutMs) {
  return new Promise((resolve) => {
    let hecho = false;
    const terminar = (v) => { if (!hecho) { hecho = true; limpiar(); resolve(v); } };

    const onResp = async (r) => {
      try {
        if (!/operatorlookup/i.test(r.url())) return;
        if (r.request().method() !== 'POST') return;
        const status = r.status();
        let json = null;
        try { json = await r.json(); } catch (e) { json = null; }
        terminar({ tipo: 'RESP', status, json });
      } catch (e) { /* ignorar */ }
    };
    const onFail = (r) => {
      if (/operatorlookup/i.test(r.url())) terminar({ tipo: 'FALLO', error: (r.failure() || {}).errorText });
    };
    const timer = setTimeout(() => terminar({ tipo: 'TIMEOUT' }), timeoutMs);

    function limpiar() {
      clearTimeout(timer);
      try { page.off('response', onResp); } catch (e) {}
      try { page.off('requestfailed', onFail); } catch (e) {}
    }

    page.on('response', onResp);
    page.on('requestfailed', onFail);
  });
}

/**
 * Una sola consulta en una pestana NUEVA (que el llamador cierra).
 * Devuelve { ok, raw, status, motivo }.
 */
async function consultarEnPestana(context, num, opts) {
  const timeoutResp = (opts && opts.timeoutResp) || 25000;
  // TOPE DURO: sin esto, un fallo de red encadenaba esperarCampo(12s) x 3
  // intentos internos x 3 intentos externos y la consulta podia quedarse
  // minutos "colgada" sin devolver nada. Pasado este tope se corta y se
  // informa SIN_RESPUESTA para que el reintento o el respaldo tomen el relevo.
  const TOPE_MS = 60000;
  const t0 = Date.now();
  let page = null;
  const vencido = () => Date.now() - t0 > TOPE_MS;
  try {
    page = await context.newPage();
    let navResp = null;
    try {
      navResp = await page.goto(HOME_URL, { waitUntil: 'domcontentloaded', timeout: 45000 });
    } catch (e) {
      return { ok: false, status: null, motivo: 'NAVEGACION' };
    }
    // Cloudflare puede reemplazar el sitio por "Attention Required!" (403) o
    // "Just a moment...". Sin esto se reportaba SIN_CAMPO y parecia que Ding
    // habia cambiado; en realidad es un bloqueo temporal de la IP/sesion.
    try {
      const st = navResp ? navResp.status() : 0;
      const titulo = await page.title();
      if (st >= 400 && /attention required|just a moment|cloudflare/i.test(titulo)) {
        return { ok: false, status: st, motivo: 'CLOUDFLARE' };
      }
    } catch (e) {}
    if (vencido()) return { ok: false, status: null, motivo: 'SIN_RESPUESTA' };

    // CRITICO (medido 2026-11-20): con domcontentloaded el JS de Ding todavia
    // NO esta listo en la PRIMERA pestana de un contexto nuevo. Si se escribe
    // el numero en ese momento, el sitio nunca dispara operatorlookup y la
    // consulta termina en SIN_RESPUESTA tras 26s. En la segunda pestana ya
    // hay cache y funciona en ~5s. Por eso se espera a que el campo exista
    // ANTES de pedir la respuesta: si no, el primer numero de cada lote falla.
    const campoListo = await esperarCampo(page, 20000);
    if (!campoListo) return { ok: false, status: null, motivo: 'SIN_CAMPO' };
    if (vencido()) return { ok: false, status: null, motivo: 'SIN_RESPUESTA' };

    // Aceptar cookies una sola vez por visita (Ding lo pide siempre).
    try {
      const b = await page.$('#onetrust-accept-btn-handler');
      if (b && (await b.isVisible())) { await b.click(); await page.waitForTimeout(300); }
      await page.evaluate(() => {
        document.querySelectorAll('#onetrust-consent-sdk,.onetrust-pc-dark-filter').forEach((x) => x.remove());
      }).catch(() => {});
    } catch (e) {}

    // Armar la escucha ANTES de escribir, para no perder una respuesta rapida.
    const promResp = esperarRespuesta(page, timeoutResp);

    const escritura = await escribirNumero(page, num);
    if (!escritura.ok) {
      // No se pudo dejar el numero correcto: no se pulsa Enter (evita consultar
      // otro numero y devolver un resultado equivocado, que es peor que fallar).
      promResp.catch(() => {});
      return { ok: false, status: null, motivo: 'ESCRITURA', detalle: escritura.valor };
    }

    // Dar tiempo a que la validacion del formulario habilite el envio.
    await page.waitForTimeout(450);
    await page.keyboard.press('Enter');

    // Tope duro alrededor de la espera de respuesta: si la promesa no se
    // resuelve (navegador degradado, peticion que nunca llega) se corta aqui
    // en vez de dejar el lote colgado indefinidamente.
    const r = await Promise.race([
      promResp,
      new Promise((res) => setTimeout(() => res({ tipo: 'TIMEOUT', motivo: 'SIN_RESPUESTA' }), timeoutResp + 5000)),
    ]);

    if (r.tipo === 'RESP') {
      // 403 = Cloudflare corto la peticion. Puede ser Turnstile (bloqueo real,
      // mata toda la sesion) o el filtro puntual del endpoint operatorlookup
      // (se pasa reintentando). Se distinguen por el cuerpo de la respuesta.
      if (r.status === 403) {
        const esTurnstile = r.json && /turnstile/i.test(JSON.stringify(r.json));
        return { ok: false, raw: r.json, status: 403, motivo: esTurnstile ? 'TURNSTILE' : 'HTTP403' };
      }
      if (r.status && r.status >= 400) {
        return { ok: false, raw: r.json, status: r.status, motivo: 'HTTP' + r.status };
      }
      return { ok: !!r.json, raw: r.json, status: r.status, motivo: r.json ? null : 'VACIO' };
    }
    if (r.tipo === 'FALLO') return { ok: false, status: null, motivo: 'RED', detalle: r.error };
    return { ok: false, status: null, motivo: 'SIN_RESPUESTA' };
  } catch (e) {
    return { ok: false, status: null, motivo: 'EXCEPCION', detalle: String(e.message || e).slice(0, 160) };
  } finally {
    if (page) { try { await page.close(); } catch (e) {} }
  }
}

// ---------------------------------------------------------------------------
// Mapeo de la respuesta de Ding -> fila para la UI
// ---------------------------------------------------------------------------
function extract(num, resp) {
  const r = {
    numero: norm(num), operadora: null, confianza: null, candidatos: [],
    tipos: [], tiene_pin: null, auto_topup: null, normalizado: null,
    productos: [], error: null,
  };

  if (!resp || !resp.raw) {
    // El respaldo (portabilidad oficial) no devuelve el JSON de Ding pero si
    // trae el operador ya resuelto. Se marca con confianza CountryOnly para
    // distinguirlo de un "Exact" de Ding.
    if (resp && resp.ok && resp.operadoraRespaldo) {
      r.operadora = resp.operadoraRespaldo;
      r.confianza = 'Respaldo';
      r.fuente = 'portabilidad-oficial';
      r.portado = !!resp.portado;
      r.nrn = resp.nrn || null;
      r.donante = resp.donante || null;
      r.estado = resp.estado || null;
      if (r.portado) r.tipos = ['PORTADO']; else r.tipos = ['SIN_PORTABILIDAD'];
      return r;
    }
    r.confianza = 'SinDatos';
    const motivo = (resp && resp.motivo) || null;
    if (motivo === 'TURNSTILE') {
      r.error = 'BLOQUEO: Ding pidio captcha (Turnstile). Espera unos minutos y reintenta';
    } else if (motivo === 'CLOUDFLARE') {
      r.error = 'BLOQUEO: Cloudflare corto el acceso (403). Espera unos minutos o cambia de red';
    } else if (motivo === 'SIN_CAMPO') {
      r.error = 'No aparecio el campo de numero en Ding (posible bloqueo o cambio del sitio)';
    } else if (motivo === 'HTTP403') {
      r.error = 'Ding rechazo la consulta (403) tras 3 intentos';
    } else if (motivo === 'SIN_NAVEGADOR') {
      r.error = 'No se pudo abrir el navegador: ' + ((resp && resp.detalle) || 'sin detalle');
    } else if (motivo === 'SIN_RESPUESTA') {
      r.error = 'Ding no respondio tras 3 intentos';
    } else if (motivo === 'ESCRITURA') {
      r.error = 'No se pudo escribir el numero en Ding (3 intentos)';
    } else if (motivo === 'NAVEGACION') {
      r.error = 'No cargo la pagina de Ding (red o bloqueo)';
    } else if (motivo === 'RED') {
      r.error = 'Fallo de red al consultar Ding';
    } else if (motivo === 'VACIO') {
      r.error = 'Ding respondio sin datos';
    } else if (resp && resp.status != null) {
      r.error = 'HTTP ' + resp.status;
    } else {
      r.error = 'Ding no devolvio resultado';
    }
    return r;
  }

  const d = resp.raw;
  const nrm = d.normalizedPhoneNumber || {};
  r.normalizado = nrm.normalizedNumber || nrm.internationalFormattedNumber || null;
  r.confianza = d.confidence || null;

  const ops = Array.isArray(d.operators) ? d.operators : [];
  r.candidatos = ops.map((o) => o.name).filter(Boolean);

  if (r.confianza === 'Exact' && ops.length === 1) {
    const o = ops[0];
    r.operadora = o.name || null;
    r.tipos = o.productTypes || [];
    r.tiene_pin = o.hasPinProducts;
    r.auto_topup = o.hasAutoTopup;
    r.productos = (o.products || []).map((p) => ({
      tipo: p.productType,
      codigo: p.productCode,
      recibe_cop: p.receive ? p.receive.primary : null,
      costo_usd: p.cost ? p.cost.total : null,
      texto: (p.displayText || '').trim(),
      descripcion: (p.description || []).join('; '),
    }));
  } else if (ops.length > 1 && r.confianza === 'Exact') {
    // Varias operadoras para un numero Exacto no es fiable: se marca ambiguo.
    r.confianza = 'CountryOnly';
  }
  if (!r.tipos.length && ops.length) r.tipos = ops[0].productTypes || [];
  return r;
}

module.exports = {
  HOME_URL, INPUT_SELS, norm, soloDigitos,
  buscarCampo, esperarCampo, escribirNumero, esperarRespuesta,
  consultarEnPestana, extract,
};
