'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('BBAPI', {
  status: () => ipcRenderer.invoke('status'),
  openOracle: () => ipcRenderer.invoke('open-oracle'),
  init: () => ipcRenderer.invoke('init'),
  showBank: () => ipcRenderer.invoke('open-bank'),
  reloadBank: () => ipcRenderer.invoke('reload-bank'),
  setToken: (t) => ipcRenderer.invoke('set-token', t),
  raw: (route, body) => ipcRenderer.invoke('raw-call', route, body),
  consultaLote: (cedulas, opts) => ipcRenderer.invoke('consulta-lote', cedulas, opts),
  consultaNoAuth: (cedula, tipo) => ipcRenderer.invoke('consulta-noauth', cedula, tipo),
  motorStatus: () => ipcRenderer.invoke('motor-status'),
  cooldownStatus: () => ipcRenderer.invoke('cooldown-status'),
  exportFile: (payload) => ipcRenderer.invoke('export-file', payload),
  // licencias
  licHwid: () => ipcRenderer.invoke('lic-hwid'),
  licStatus: () => ipcRenderer.invoke('lic-status'),
  licActivate: (t) => ipcRenderer.invoke('lic-activate', t),
  licCheck: () => ipcRenderer.invoke('lic-check'),
  // desbloqueo WAF
  unblock: () => ipcRenderer.invoke('unblock'),
  warpStatus: () => ipcRenderer.invoke('warp-status'),
  // streaming en tiempo real: registrar callback que se dispara por cada registro
  onLoteProgress: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('lote-progress', handler);
    return () => ipcRenderer.removeListener('lote-progress', handler);
  },
  onLotePhase: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('lote-phase', handler);
    return () => ipcRenderer.removeListener('lote-phase', handler);
  },
  onBankLoadFailed: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('bank-load-failed', handler);
    return () => ipcRenderer.removeListener('bank-load-failed', handler);
  },
  bankFingerprint: () => ipcRenderer.invoke('bank-fingerprint'),
  bankLoginResult: () => ipcRenderer.invoke('bank-login-result')
});
