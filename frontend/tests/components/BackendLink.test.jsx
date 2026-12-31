import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import App from '../../src/App'
import ErrorBoundary from '../../src/components/ErrorBoundary'
import { createRequest, setOperatorKey } from '../../src/lib/api'
import { formatTime, parseUtc } from '../../src/lib/format'
import { formatRoute, parseRoute } from '../../src/lib/route'

afterEach(() => { setOperatorKey(''); vi.unstubAllGlobals(); vi.restoreAllMocks() })
const response = (data, status = 200) => Promise.resolve({ ok: status < 400, status, json: async () => structuredClone(data) })
const step = { tool: 'curl', command: 'curl -I http://lab.test', phase: 'recon', enabled: true }
const lab = { id: 1, name: 'Lab', scope_domain_ip: 'lab.test', exploitation_authorized: false, restricted_tools: [] }
const assessment = { id: 3, target_id: 1, objective: 'Inspect', status: 'awaiting_approval', current_phase: 'recon', plan_version: 1, plan: [step], executions: [], analyzed_phases: [], finding_count: 0 }

function mockWorkspace(overrides = () => undefined, targets = [lab]) {
  setOperatorKey('test-key')
  const fetch = vi.fn((url, options) => {
    const special = overrides(url, options)
    if (special !== undefined) return special
    if (url.endsWith('/targets/')) return response(targets)
    if (url.includes('/catalog/')) return response({ items: [assessment], total: 1, reported_total: 0 })
    if (url.endsWith('/snapshot')) return response(assessment)
    if (url.endsWith('/reports') || url.endsWith('/capabilities')) return response([])
    if (url.includes('/recommendations')) return response({ recommendations: [] })
    return response({ provider_ready: false, execution_mode: 'local' })
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}
const posts = (fetch, path) => fetch.mock.calls.filter(([url, options]) => url.endsWith(path) && options?.method === 'POST')

const letter = { engagement_ref: 'ENG/7 & co', objectives: ['1. Inspect'], targets: [{ name: 'Lab', address: 'lab.test', scopes: ['lab.test'], restricted_tools: ['nuclei'] }] }
async function importLetter(user, container) {
  await user.upload(container.querySelector('#brief-file'), new File(['letter'], 'letter.txt', { type: 'text/plain' }))
  await user.click(await screen.findByRole('button', { name: 'Set up everything from this letter' }))
}

test('setting up the same letter twice reuses the plan and reports rules that are not enforced', async () => {
  const fetch = mockWorkspace(url => url.endsWith('/engagement/parse')
    ? response({ filename: 'letter.txt', engagement: letter, text: 'letter', warnings: ['Text was truncated; review the original.'] }) : undefined)
  const user = userEvent.setup()
  const { container } = render(<App />)
  await screen.findByRole('button', { name: /#3.*Lab/ })
  await user.upload(container.querySelector('#brief-file'), new File(['letter'], 'letter.txt', { type: 'text/plain' }))
  expect(await screen.findByText('Text was truncated; review the original.')).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Set up everything from this letter' }))
  expect(await screen.findByText(/already set up.*Lab was already registered with different rules/)).toBeInTheDocument()
  expect(fetch.mock.calls.some(([url]) => url.includes(`engagement_ref=${encodeURIComponent(letter.engagement_ref)}`))).toBe(true)
  expect(posts(fetch, '/assessments/')).toHaveLength(0)
})

test('a letter that has no plan yet still drafts one', async () => {
  const fetch = mockWorkspace((url, options) => {
    if (url.endsWith('/engagement/parse')) return response({ filename: 'letter.txt', engagement: letter, text: 'letter' })
    if (url.includes('engagement_ref=')) return response({ items: [], total: 0 })
    if (url.endsWith('/assessments/') && options.method === 'POST') return response(assessment)
  })
  const user = userEvent.setup()
  const { container } = render(<App />)
  await screen.findByRole('button', { name: /#3.*Lab/ })
  await importLetter(user, container)
  await waitFor(() => expect(posts(fetch, '/assessments/')).toHaveLength(1))
})

test('registering an address that is on file says so and keeps the form', async () => {
  mockWorkspace((url, options) => url.endsWith('/targets/') && options.method === 'POST' ? response({ ...lab, already_registered: true }) : undefined)
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: 'Targets', exact: true }))
  await user.type(screen.getByLabelText('Display name'), 'New name')
  await user.type(screen.getByLabelText(/^Primary host/), 'lab.test')
  await user.click(screen.getByRole('button', { name: 'Add target' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('already registered as “Lab”')
  expect(screen.getByLabelText('Display name')).toHaveValue('New name')
})

test('a partly failed prompt keeps only the unfinished target selected', async () => {
  const fetch = mockWorkspace((url, options) => url.endsWith('/assessments/') && options.method === 'POST'
    ? JSON.parse(options.body).target_id === 1 ? response(assessment) : response({ detail: 'Planner failed.' }, 500) : undefined,
  [lab, { ...lab, id: 2, name: 'Second' }])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByText('Create manually'))
  await user.click(screen.getByRole('button', { name: 'Your prompt' }))
  await user.click(screen.getByRole('button', { name: /^Lab/ }))
  await user.click(screen.getByRole('button', { name: /^Second/ }))
  await user.type(screen.getByRole('textbox', { name: /^Your prompt/ }), 'Inspect')
  await user.click(screen.getByRole('button', { name: /^Generate plans/ }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Drafted 1 of 2 plans')
  expect(screen.getByRole('button', { name: /^Lab/ })).toHaveAttribute('aria-pressed', 'false')
  expect(screen.getByRole('button', { name: /^Second/ })).toHaveAttribute('aria-pressed', 'true')
  expect(posts(fetch, '/assessments/')).toHaveLength(2)
})

test('the address restores the open assessment and tab, and Back closes it', async () => {
  window.history.replaceState(null, '', '#/assessments/3/plan')
  mockWorkspace()
  const user = userEvent.setup()
  render(<App />)
  expect(await screen.findByRole('heading', { name: 'Editable command plan' })).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'All assessments' }))
  expect(await screen.findByRole('heading', { name: 'Assessments', level: 1 })).toBeInTheDocument()
  expect(window.location.hash).toBe('#/assessments')
  window.history.replaceState(null, '', '#/targets')
  window.dispatchEvent(new PopStateEvent('popstate'))
  expect(await screen.findByRole('heading', { name: 'Targets', level: 1 })).toBeInTheDocument()
})

test('proposals drawn for an earlier phase are not offered', async () => {
  const batch = { id: 9, phase: 'recon', source: 'x', origin: 'auto', candidates: [], refused: [], notes: [], state: { findings: 0, executed_steps: 1 } }
  mockWorkspace(url => {
    if (url.includes('/recommendations')) return response({ recommendations: [batch] })
    if (url.endsWith('/snapshot')) return response({ ...assessment, current_phase: 'exploitation' })
  })
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: /#3.*Lab/ }))
  await screen.findByText('ENGAGEMENT WORKFLOW')
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes('/recommendations'))).toBe(true))
  expect(screen.queryByText('Proposed next steps')).not.toBeInTheDocument()
})

test('an unreachable backend shows a connection screen instead of an empty workspace', async () => {
  setOperatorKey('test-key')
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))))
  render(<App />)
  expect(await screen.findByRole('heading', { name: 'Waiting for the backend' })).toBeInTheDocument()
  expect(screen.queryByText('Your first assessment starts here')).not.toBeInTheDocument()
})

test('validation errors name the field', async () => {
  vi.stubGlobal('fetch', vi.fn(() => response({ detail: [{ loc: ['body', 'engagement_policy', 'max_rate'], msg: 'Value error, must be 30 or less' }] }, 422)))
  await expect(createRequest(() => 'k', vi.fn())('/targets/')).rejects.toThrow('Max rate: must be 30 or less')
})

test('a panel that throws is contained', () => {
  vi.spyOn(console, 'error').mockImplementation(() => { })
  const Broken = () => { throw new Error('bad data') }
  render(<><p>Still here</p><ErrorBoundary><Broken /></ErrorBoundary></>)
  expect(screen.getByText('Still here')).toBeInTheDocument()
  expect(screen.getByRole('alert')).toHaveTextContent('bad data')
})

test('timestamps without an offset are read as UTC', () => {
  expect(parseUtc('2026-01-02T03:04:05.123456').toISOString()).toBe('2026-01-02T03:04:05.123Z')
  expect(parseUtc('2026-01-02T03:04:05+05:30').toISOString()).toBe('2026-01-01T21:34:05.000Z')
  expect(formatTime('')).toBe('')
})

test('routes round-trip and ignore other hashes', () => {
  expect(parseRoute(formatRoute({ page: 'Assessments', assessmentId: 3, tab: 'Findings' }))).toEqual({ page: 'Assessments', assessmentId: 3, tab: 'Findings' })
  expect(parseRoute(formatRoute({ page: 'Settings' })).page).toBe('Settings')
  expect(parseRoute('#workspace-content')).toBeNull()
  expect(parseRoute('#/phone-demo')).toBeNull()
  expect(parseRoute('')).toBeNull()
})
