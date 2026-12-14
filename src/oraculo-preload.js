'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('OracleAPI', {
  query: (docs, opts) => ipcRenderer.invoke('oracle-query', docs, opts),
  saveFile: (payload) => ipcRenderer.invoke('oracle-save', payload),
  onProgress: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('oracle-progress', handler);
    return () => ipcRenderer.removeListener('oracle-progress', handler);
  },
});
