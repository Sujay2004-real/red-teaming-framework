const { app, BrowserWindow, dialog, ipcMain } = require('electron')
const { join } = require('node:path')
const { connectionFor, openSavedFile, listAssessments, listReports, fetchReport } = require('./reader.cjs')

const portable = Boolean(process.env.PORTABLE_EXECUTABLE_FILE)
let window
let connection

function handle(channel, action) {
  ipcMain.handle(channel, (event, ...args) => {
    if (!window || event.senderFrame !== window.webContents.mainFrame) {
      throw new Error('Unexpected request source.')
    }
    return action(...args)
  })
}

app.whenReady().then(() => {
  window = new BrowserWindow({
    width: 1120,
    height: 760,
    minWidth: 560,
    minHeight: 460,
    autoHideMenuBar: true,
    webPreferences: {
      preload: join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      partition: 'report-viewer'
    }
  })
  const { webContents } = window
  webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  webContents.on('will-frame-navigate', event => {
    if (event.isMainFrame || event.url !== 'about:srcdoc') event.preventDefault()
  })
  webContents.session.setPermissionCheckHandler(() => false)
  webContents.session.setPermissionRequestHandler((_contents, _permission, reply) => reply(false))
  webContents.session.webRequest.onBeforeRequest({ urls: ['http://*/*', 'https://*/*'] }, (_request, reply) => reply({ cancel: true }))

  handle('viewer:mode', () => ({ portable }))
  handle('viewer:open', async () => {
    const picked = await dialog.showOpenDialog(window, {
      properties: ['openFile', 'dontAddToRecent'],
      filters: [{ name: 'Reports and evidence', extensions: ['html', 'htm', 'json', 'txt', 'log'] }]
    })
    if (picked.canceled) return null
    try { return await openSavedFile(picked.filePaths[0]) }
    catch (error) {
      if (error.code) throw new Error('Could not read the selected file.')
      throw error
    }
  })

  if (!portable) {
    handle('viewer:connect', async (address, key) => {
      connection = null
      const candidate = connectionFor(address, key)
      const result = await listAssessments(candidate, 0)
      connection = candidate
      return result
    })
    handle('viewer:assessments', offset => listAssessments(connection, offset))
    handle('viewer:reports', assessmentId => listReports(connection, assessmentId))
    handle('viewer:report', (assessmentId, versionId) => fetchReport(connection, assessmentId, versionId))
  }

  window.on('closed', () => { window = null; connection = null })
  return window.loadFile('index.html')
})

app.on('window-all-closed', () => app.quit())
