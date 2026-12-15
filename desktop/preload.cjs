const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('viewer', {
  mode: () => ipcRenderer.invoke('viewer:mode'),
  open: () => ipcRenderer.invoke('viewer:open'),
  connect: (address, key) => ipcRenderer.invoke('viewer:connect', address, key),
  assessments: offset => ipcRenderer.invoke('viewer:assessments', offset),
  reports: assessmentId => ipcRenderer.invoke('viewer:reports', assessmentId),
  report: (assessmentId, versionId) => ipcRenderer.invoke('viewer:report', assessmentId, versionId)
})
