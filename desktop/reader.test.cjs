const assert = require('node:assert/strict')
const { mkdtemp, rm, writeFile } = require('node:fs/promises')
const { createServer } = require('node:http')
const { tmpdir } = require('node:os')
const { join } = require('node:path')
const { test } = require('node:test')
const { connectionFor, openSavedFile, listAssessments, listReports, fetchReport } = require('./reader.cjs')

test('only HTTPS or loopback HTTP can carry the in-memory operator key', () => {
  assert.equal(connectionFor('https://example.test/api/', 'key').base, 'https://example.test/api')
  assert.equal(connectionFor('http://[::1]:8000', 'key').base, 'http://[::1]:8000')
  for (const url of ['http://example.test', 'file:///report.html', 'https://u:p@example.test', 'https://example.test?key=1']) {
    assert.throws(() => connectionFor(url, 'key'))
  }
  assert.throws(() => connectionFor('https://example.test', 'x\r\nHeader: y'))
})

test('offline reader preserves HTML and evidence text and rejects oversized or unsupported files', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'control-center-reader-'))
  t.after(() => rm(directory, { recursive: true }))
  const html = join(directory, 'saved.HTML')
  const evidence = join(directory, 'output.json')
  await writeFile(html, '<h1>Assessment report</h1>')
  await writeFile(evidence, '{"note": "<markup> as evidence"}')
  assert.deepEqual(await openSavedFile(html), { title: 'saved.HTML', format: 'html', text: '<h1>Assessment report</h1>' })
  assert.equal((await openSavedFile(evidence)).format, 'text')
  await assert.rejects(openSavedFile(join(directory, 'program.exe')), /Choose an HTML report/)
  await writeFile(evidence, Buffer.alloc(16 * 1024 * 1024 + 1))
  await assert.rejects(openSavedFile(evidence), /limited to 16 MB/)
})

test('online viewer uses only report GET routes and never forwards the key after a redirect', async t => {
  const requests = []
  const server = createServer((request, response) => {
    requests.push([request.method, request.url, request.headers['x-api-key']])
    if (request.url === '/api/assessments/3/reports/8') {
      response.writeHead(302, { Location: '/unexpected' }).end()
    } else if (request.url === '/api/assessments/3/reports/9') {
      response.writeHead(409).end()
    } else if (request.url === '/api/assessments/3/reports/7') {
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end('<h1>Report</h1>')
    } else {
      response.writeHead(200, { 'Content-Type': 'application/json' })
        .end(request.url.includes('/catalog/') ? '{"items":[{"id":3}]}' : '[{"id":7}]')
    }
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const connection = connectionFor(`http://127.0.0.1:${server.address().port}/api`, 'test-key')
  assert.deepEqual(await listAssessments(connection, 30), { items: [{ id: 3 }] })
  assert.deepEqual(await listReports(connection, 3), [{ id: 7 }])
  assert.equal((await fetchReport(connection, 3, 7)).text, '<h1>Report</h1>')
  await assert.rejects(fetchReport(connection, 3, 8), /without a redirect/)
  await assert.rejects(fetchReport(connection, 3, 9), /restricted/)
  assert.throws(() => listReports(connection, 'not-an-id'), /Invalid assessment or report ID/)
  assert.deepEqual(requests, [
    ['GET', '/api/catalog/assessments?offset=30&limit=30', 'test-key'],
    ['GET', '/api/assessments/3/reports', 'test-key'],
    ['GET', '/api/assessments/3/reports/7', 'test-key'],
    ['GET', '/api/assessments/3/reports/8', 'test-key'],
    ['GET', '/api/assessments/3/reports/9', 'test-key']
  ])
})
