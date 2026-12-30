import { beforeAll, expect, test, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import AttackPathsPage from '../../src/components/AttackPathsPage'
import { AppContext } from '../../src/lib/AppContext'

beforeAll(() => {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  Element.prototype.getBoundingClientRect = function getBoundingClientRect() {
    return { x: 0, y: 0, width: 900, height: 430, top: 0, left: 0, right: 900, bottom: 430, toJSON() {} }
  }
})

const payload = {
  assessment_id: 1,
  target: 'lab.test',
  finding_count: 2,
  path_count: 1,
  paths: [{
    origins: ['lab.test:3000'],
    total_priority: 110,
    verified: 1,
    attempted: 0,
    node_count: 2,
    narrative: 'These findings share one origin.',
    narrative_source: 'deterministic',
    nodes: [
      { id: 1, title: 'Outdated service', severity: 'High', priority_score: 70, endpoint: 'http://lab.test:3000', verification: 'verified', source_tools: ['nmap'] },
      { id: 2, title: 'Missing CSP header', severity: 'Low', priority_score: 40, endpoint: 'lab.test:3000/tcp', verification: '', source_tools: ['curl'] },
    ],
  }],
}

const assessments = [
  { id: 1, target_id: 10, objective: 'Inspect the lab', status: 'analyzed', analyzed_phases: ['recon'], workflow_revision: 1 },
  { id: 2, target_id: 10, objective: 'Retest the lab', status: 'reported', analyzed_phases: ['recon'], workflow_revision: 2 },
]
const targets = [{ id: 10, name: 'Lab', scope_domain_ip: 'lab.test' }]

const renderPage = request => render(
  <AppContext.Provider value={{ request }}>
    <AttackPathsPage assessments={assessments} targets={targets} selectedId={1} />
  </AppContext.Provider>)

test('the page fetches the paths of the assessment in view', async () => {
  const request = vi.fn(() => Promise.resolve(payload))
  renderPage(request)

  expect(await screen.findByText('Attack paths')).toBeInTheDocument()
  expect(request.mock.calls[0][0]).toBe('/assessments/1/attack-paths')
  expect(await screen.findByText('These findings share one origin.')).toBeInTheDocument()
})

test('choosing another assessment fetches its paths', async () => {
  const user = userEvent.setup()
  const request = vi.fn(() => Promise.resolve(payload))
  renderPage(request)

  await screen.findByText('Attack paths')
  await user.selectOptions(screen.getByLabelText('Assessment'), '2')

  expect(request.mock.calls.some(([path]) => path === '/assessments/2/attack-paths')).toBe(true)
})

test('a failed fetch says so instead of drawing an empty graph', async () => {
  const request = vi.fn(() => Promise.reject(new Error('The backend did not answer within 75 seconds.')))
  renderPage(request)

  expect(await screen.findByText('Attack paths could not be loaded')).toBeInTheDocument()
  expect(screen.getByText(/did not answer/)).toBeInTheDocument()
})

test('findings with no shared origin are explained rather than drawn', async () => {
  const request = vi.fn(() => Promise.resolve({ ...payload, paths: [], path_count: 0 }))
  renderPage(request)

  expect(await screen.findByText(/none share an origin/)).toBeInTheDocument()
})

test('a workspace with no assessments points at the way forward', () => {
  render(<AppContext.Provider value={{ request: vi.fn() }}>
    <AttackPathsPage assessments={[]} targets={targets} />
  </AppContext.Provider>)

  expect(screen.getByText('No assessments yet')).toBeInTheDocument()
})
