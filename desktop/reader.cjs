const { createReadStream } = require('node:fs')
const { basename, extname } = require('node:path')

const MAX_BYTES = 16 * 1024 * 1024
const PAGE_SIZE = 30

function connectionFor(address, key) {
  let url
  try { url = new URL(address) } catch { throw new Error('Enter a valid backend URL.') }
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) ||
    url.username || url.password || url.search || url.hash) {
    throw new Error('Use an HTTPS backend URL or a local HTTP URL, without credentials, query, or fragment.')
  }
  if (typeof key !== 'string' || !key.trim() || /[\r\n]/.test(key)) {
    throw new Error('Enter the operator key for this backend.')
  }
  return { base: url.origin + url.pathname.replace(/\/+$/, ''), key: key.trim() }
}

async function readText(chunks) {
  let size = 0
  const buffers = []
  for await (const chunk of chunks) {
    size += chunk.length
    if (size > MAX_BYTES) throw new Error('Files and responses are limited to 16 MB.')
    buffers.push(chunk)
  }
  return Buffer.concat(buffers, size).toString('utf8')
}

async function openSavedFile(path) {
  const extension = extname(path).toLowerCase()
  if (!['.html', '.htm', '.json', '.txt', '.log'].includes(extension)) {
    throw new Error('Choose an HTML report or a JSON, TXT, or LOG evidence file.')
  }
  return {
    title: basename(path),
    format: ['.html', '.htm'].includes(extension) ? 'html' : 'text',
    text: await readText(createReadStream(path, { end: MAX_BYTES }))
  }
}

async function get(connection, path, mime) {
  if (!connection) throw new Error('Connect to a backend first.')
  let response
  try {
    response = await fetch(connection.base + path, {
      method: 'GET',
      headers: { 'X-API-Key': connection.key, Accept: mime },
      redirect: 'error',
      signal: AbortSignal.timeout(15_000)
    })
  } catch {
    throw new Error('Could not reach the backend without a redirect. Check its URL and status.')
  }
  if (!response.ok || response.headers.get('content-type')?.split(';')[0].trim() !== mime) {
    await response.body?.cancel()
    if ([401, 403].includes(response.status)) throw new Error('The backend rejected the operator key.')
    if (response.status === 409) throw new Error('This report is restricted. Use a redacted report.')
    if (!response.ok) throw new Error(`The backend returned HTTP ${response.status}.`)
    throw new Error('The backend returned the wrong format. Check the API base URL.')
  }
  const text = await readText(response.body)
  return mime === 'application/json' ? JSON.parse(text) : text
}

function id(value) {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error('Invalid assessment or report ID.')
  return value
}

function listAssessments(connection, offset) {
  if (!Number.isSafeInteger(offset) || offset < 0) throw new Error('Invalid assessment page.')
  return get(connection, `/catalog/assessments?offset=${offset}&limit=${PAGE_SIZE}`, 'application/json')
}

function listReports(connection, assessmentId) {
  return get(connection, `/assessments/${id(assessmentId)}/reports`, 'application/json')
}

async function fetchReport(connection, assessmentId, versionId) {
  const text = await get(connection, `/assessments/${id(assessmentId)}/reports/${id(versionId)}`, 'text/html')
  return { title: `Assessment ${assessmentId} · report v${versionId}`, format: 'html', text }
}

module.exports = { connectionFor, openSavedFile, listAssessments, listReports, fetchReport }
