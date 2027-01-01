'use strict';
const { contextBridge, ipcRenderer } = require('electron');

const EVENTS = ['state', 'status', 'live', 'log', 'toast', 'update'];
contextBridge.exposeInMainWorld('gozar', {
  call: async (name, ...args) => {
    const r = await ipcRenderer.invoke('call', name, args);
    if (r.error) throw new Error(r.error);
    return r.ok;
  },
  on: (event, fn) => { if (EVENTS.includes(event)) ipcRenderer.on(event, (_e, data) => fn(data)); }
});
