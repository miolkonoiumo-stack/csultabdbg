// respaldo.js — segunda fuente de consulta: portabilidad oficial de Colombia.
//
// POR QUE EXISTE
//   Ding acierta el operador, pero en lotes largos se degrada (medido: los
//   ultimos 5 de 20 numeros fallaban con RED/ESCRITURA). Esta fuente cubre
//   justo esos huecos, y ademas dice si el numero fue PORTADO (desde que
//   operador y cuando), dato que Ding no da.
//
// FUENTE
//   https://www.portabilidadcolombia.com.co/  (MEDIAFON, administrador oficial
//   de la portabilidad numerica movil en Colombia). Consulta publica.
//
// MEDIDO (headless, 20 numeros): 80% de exito, mediana 7,7 s. Cuando ambos
// motores responden, coinciden siempre (11/11 en la comparativa).
//
// OJO: protegido con Cloudflare Turnstile. Hay que esperar el token real antes
// de enviar el formulario; si se envia sin token responde "Captcha incorrecto".

const URL_PORT = 'https://www.portabilidadcolombia.com.co/';
const ESPERA_TURNSTILE_MS = 45000;

// Traduce el nombre legal del prestador al nombre comercial que usa la app.
const ALIAS = [
  [/COMCEL/i, 'Claro'],
  [/COLOMBIA\s+M[OÓ]VIL/i, 'Tigo'],
  [/TELECOMUNICACIONES/i, 'Movistar'],
  [/VIRGIN/i, 'Virgin Mobile'],
  [/ETB/i, 'ETB'],
  [/AVANTEL/i, 'Avantel'],
  [/WOM|WOM\s*S\.?A/i, 'WOM'],
  [/MOVISTAR/i, 'Movistar'],
  [/CLARO/i, 'Claro'],
  [/TIGO/i, 'Tigo'],
];

function comercial(nombre) {
  if (!nombre) return '';
  for (const [re, alias] of ALIAS) if (re.test(nombre)) return alias;
  return String(nombre).trim();
}

/** Espera a que Cloudflare Turnstile entregue el token del formulario. */
async function esperarTurnstile(page, maxMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < maxMs) {
    const tok = await page
      .evaluate(() => {
        const el = document.querySelector('[name="cf-turnstile-response"]');
        return el ? el.value : null;
      })
      .catch(() => null);
    if (tok && tok.length > 40) return true;
    await page.waitForTimeout(400);
  }
  return false;
}

/**
 * Consulta un numero en la fuente oficial de portabilidad.
 * Devuelve { ok, operadora, legal, portado, nrn, donante, estado, motivo }.
 */
async function consultarPortabilidad(contexto, numero, opts) {
  const timeoutResp = (opts && opts.timeoutResp) || 30000;
  let page = null;
  try {
    // `contexto` es un BrowserContext (asi lo pasa main.js). Antes se llamaba
    // pagina.context(), que no existe en un contexto -> ERROR en el respaldo.
    page = await contexto.newPage();
    await page.goto(URL_PORT, { waitUntil: 'domcontentloaded', timeout: timeoutResp });

    if (!(await esperarTurnstile(page, ESPERA_TURNSTILE_MS))) {
      return { ok: false, motivo: 'TURNSTILE', detalle: 'no resolvio el captcha a tiempo' };
    }

    await page.fill('#hf-number', String(numero));
    await page.waitForTimeout(250);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: timeoutResp }).catch(() => null),
      page.click('button[type="submit"]'),
    ]);
    await page.waitForTimeout(1200);

    const info = await page.evaluate(() => {
      const filas = [...document.querySelectorAll('table tr')]
        .map((tr) => [...tr.querySelectorAll('td,th')].map((c) => c.innerText.trim()))
        .filter((f) => f.length >= 4);
      return { filas, captchaMal: /Captcha incorrecto/i.test(document.body.innerText) };
    });

    if (info.captchaMal) return { ok: false, motivo: 'TURNSTILE', detalle: 'captcha incorrecto' };

    const dato = info.filas.find((f) => /^\d+$/.test(f[0] || ''));
    if (!dato) return { ok: false, motivo: 'SIN_TABLA', detalle: 'la pagina no devolvio filas' };

    const nrn = dato[1] || '';
    const receptor = dato[2] || '';
    const donante = dato[3] || '';
    const estado = dato[5] || '';
    const sinRegistros = /no existen registros/i.test(estado);

    return {
      ok: true,
      operadora: comercial(receptor),
      legal: receptor,
      portado: !!nrn && !sinRegistros,
      nrn,
      donante: comercial(donante),
      estado,
      fuente: 'portabilidad-oficial',
    };
  } catch (e) {
    return { ok: false, motivo: 'ERROR', detalle: String(e && e.message).slice(0, 120) };
  } finally {
    if (page) await page.close().catch(() => {});
  }
}

module.exports = { consultarPortabilidad, comercial, esperarTurnstile, URL_PORT };
