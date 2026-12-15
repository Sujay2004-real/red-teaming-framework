const $ = id => document.getElementById(id)
const mode = $('mode')
const form = $('connection')
const key = $('key')
const open = $('open')
const assessments = $('assessments')
const reports = $('reports')
const previous = $('previous')
const next = $('next')
const view = $('view')
const status = $('status')
let busy = false
let page

function updateControls() {
  for (const input of form.elements) input.disabled = busy
  open.disabled = busy
  assessments.disabled = busy || !assessments.value
  reports.disabled = busy || !reports.options.length
  previous.disabled = busy || !page?.offset
  next.disabled = busy || !page || page.offset + page.items.length >= page.total
  view.disabled = busy || !reports.value || reports.selectedOptions[0].disabled
}

async function run(message, operation) {
  if (busy) return
  busy = true
  updateControls()
  status.textContent = message
  try { await operation() }
  catch (error) {
    const message = error.message.replace(/^Error invoking remote method '[^']+': (?:Error: )?/, '')
    status.textContent = message || 'The request could not be completed.'
  } finally {
    busy = false
    updateControls()
  }
}

function show(documentData) {
  $('preview-title').textContent = documentData.title
  let content
  if (documentData.format === 'html') {
    content = document.createElement('iframe')
    content.title = 'Read-only report preview'
    content.setAttribute('sandbox', '')
    content.srcdoc = '<!doctype html><meta charset="utf-8">' +
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; form-action \'none\'; base-uri \'none\'">' +
      documentData.text
  } else {
    content = document.createElement('pre')
    content.tabIndex = 0
    content.textContent = documentData.text
  }
  $('document').replaceChildren(content)
  $('preview').hidden = false
  status.textContent = 'Preview ready.'
}

function addOption(select, value, label, disabled = false) {
  const option = new Option(label, value)
  option.disabled = disabled
  select.add(option)
}

async function loadReports() {
  reports.replaceChildren()
  if (!assessments.value) {
    status.textContent = 'No assessments found.'
    return
  }
  const versions = await window.viewer.reports(Number(assessments.value))
  for (const version of versions) {
    addOption(reports, version.id, `v${version.id}${version.restricted ? ' (restricted)' : ''}`, version.restricted)
  }
  status.textContent = !versions.length ? 'No reports have been published for this assessment.' :
    reports.value ? 'Choose a report version to view.' : 'Only restricted reports are available for this assessment.'
}

async function showPage(result) {
  page = result
  assessments.replaceChildren()
  for (const item of page.items) addOption(assessments, item.id, `#${item.id} · ${item.objective || item.status}`)
  $('page').textContent = page.items.length ? `${page.offset + 1}–${page.offset + page.items.length} of ${page.total}` : 'No assessments'
  $('catalog').hidden = false
  await loadReports()
}

open.addEventListener('click', () => run('Choose a saved file…', async () => {
  const picked = await window.viewer.open()
  if (picked) show(picked)
  else status.textContent = 'No file selected.'
}))
form.addEventListener('submit', event => {
  event.preventDefault()
  run('Connecting…', async () => {
    $('catalog').hidden = true
    const request = window.viewer.connect($('address').value, key.value)
    key.value = ''
    await showPage(await request)
  })
})
assessments.addEventListener('change', () => run('Loading report versions…', loadReports))
reports.addEventListener('change', updateControls)
previous.addEventListener('click', () => run('Loading assessments…', async () => {
  await showPage(await window.viewer.assessments(Math.max(0, page.offset - page.limit)))
}))
next.addEventListener('click', () => run('Loading assessments…', async () => {
  await showPage(await window.viewer.assessments(page.offset + page.limit))
}))
view.addEventListener('click', () => run('Loading report…', async () => {
  show(await window.viewer.report(Number(assessments.value), Number(reports.value)))
}))
window.viewer.mode().then(({ portable }) => {
  mode.textContent = portable ? 'Portable · offline review' : 'Installed · read-only review'
  $('backend').hidden = portable
}).catch(() => { status.textContent = 'Could not start the desktop viewer.' })
