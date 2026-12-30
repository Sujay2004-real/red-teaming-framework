import { beforeAll, expect, test } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import AttackGraphPanel from '../../src/components/AttackGraphPanel'
import { buildPathGraph, originOf } from '../../src/lib/attackGraph'

// jsdom has no layout engine. React Flow measures its container and nodes on
// mount, so without these stubs the graph never reports dimensions and the
// nodes stay unmounted.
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

const paths = [
  {
    origins: ['10.0.0.5:3000'],
    total_priority: 220,
    verified: 1,
    attempted: 0,
    node_count: 3,
    narrative: 'These findings share one origin.',
    narrative_source: 'deterministic',
    nodes: [
      { id: 7, title: 'Outdated service', severity: 'High', priority_score: 90, endpoint: 'http://10.0.0.5:3000', verification: 'verified', source_tools: ['nmap'] },
      { id: 8, title: 'Missing headers', severity: 'Low', priority_score: 40, endpoint: 'http://10.0.0.5:3000', verification: '', source_tools: ['nuclei'] },
      { id: 9, title: 'Injection point', severity: 'Critical', priority_score: 90, endpoint: '10.0.0.5:3000/tcp', verification: 'attempted', source_tools: ['sqlmap'] },
    ],
  },
  {
    origins: ['api.example.test', '10.0.0.9:443'],
    total_priority: 60,
    verified: 0,
    attempted: 0,
    node_count: 2,
    narrative: 'Second path narrative.',
    nodes: [
      { id: 11, title: 'Wildcard TLS', severity: 'Medium', priority_score: 30, endpoint: 'api.example.test', verification: '', source_tools: ['sslscan'] },
      { id: 12, title: 'Open admin port', severity: 'Medium', priority_score: 30, endpoint: '10.0.0.9:443', verification: '', source_tools: ['nmap'] },
    ],
  },
]

test('findings group by endpoint, highest priority first as the hub', () => {
  const graph = buildPathGraph(paths[0])
  expect(graph.nodes).toHaveLength(3)
  // Three findings, one origin once scheme and /tcp are normalised away:
  // one hub, two spokes, and no cross-origin link.
  expect(graph.edges).toHaveLength(2)
  expect(graph.edges.every(edge => edge.className.includes('attack-edge-origin'))).toBe(true)
  expect(graph.nodes[0].data.role).toBe('hub')
  expect(graph.nodes[0].data.finding.id).toBe(7)
})

test('a path spanning two origins links the hubs with a correlated edge', () => {
  const graph = buildPathGraph(paths[1])
  expect(graph.nodes).toHaveLength(2)
  expect(graph.edges).toHaveLength(1)
  expect(graph.edges[0].className).toContain('attack-edge-correlated')
})

test('endpoints are normalised the way the backend groups them', () => {
  expect(originOf({ endpoint: '  ' })).toBe('target as a whole')
  expect(originOf({ endpoint: 'HTTP://Host:3000/x' })).toBe('host:3000')
  expect(originOf({ endpoint: '10.0.0.5:3000/tcp' })).toBe(originOf({ endpoint: 'http://10.0.0.5:3000' }))
  expect(originOf({ endpoint: 'TLS endpoint' })).toBe('target as a whole')
})

test('the panel ranks paths and swaps the graph when another path is chosen', async () => {
  const user = userEvent.setup()
  render(<AttackGraphPanel paths={paths} />)

  expect(screen.getByRole('heading', { name: 'Attack paths' })).toBeInTheDocument()
  expect(screen.getByText('2 paths')).toBeInTheDocument()
  expect(screen.getByText('These findings share one origin.')).toBeInTheDocument()

  await user.click(screen.getByRole('button', { name: /api\.example\.test/ }))
  expect(screen.getByText('Second path narrative.')).toBeInTheDocument()
  expect(screen.queryByText('These findings share one origin.')).not.toBeInTheDocument()
})

test('the severity filter narrows the drawing and the count follows it', async () => {
  const user = userEvent.setup()
  const { container } = render(<AttackGraphPanel paths={paths} />)

  const high = [...container.querySelectorAll('.attack-filter-chip')]
    .find(chip => chip.textContent.startsWith('High'))
  await user.click(high)

  // One High finding in the drawn path; the second path has none.
  expect(container.querySelectorAll('.attack-node')).toHaveLength(1)
  expect(screen.getByText(/1 of 5 findings/)).toBeInTheDocument()
})

test('search dims what it does not match instead of hiding it', async () => {
  const user = userEvent.setup()
  const { container } = render(<AttackGraphPanel paths={paths} />)

  await user.type(screen.getByLabelText('Find a finding'), 'injection')

  // The nodes stay in place so the hit keeps its context.
  expect(container.querySelectorAll('.attack-node').length).toBeGreaterThanOrEqual(3)
  expect(container.querySelectorAll('.attack-node.is-dimmed').length).toBeGreaterThanOrEqual(2)
})

test('a filter that matches nothing explains itself', async () => {
  const user = userEvent.setup()
  render(<AttackGraphPanel paths={paths} />)

  await user.selectOptions(screen.getByLabelText('Verification'), 'refuted')

  expect(screen.getByText(/No findings match these filters/)).toBeInTheDocument()
})

test('node detail steps through the path and can isolate its endpoint', async () => {
  const user = userEvent.setup()
  const { container } = render(<AttackGraphPanel paths={paths} />)

  // fireEvent.click skips the mousedown that user-event sends with view = null,
  // which d3-drag (React Flow's node dragging) cannot handle in jsdom.
  fireEvent.click(container.querySelector('.react-flow__node'))
  expect(container.querySelector('.attack-node-detail')).toBeTruthy()

  await user.click(screen.getByRole('button', { name: 'Next finding' }))
  await user.click(screen.getByRole('button', { name: 'Only this endpoint' }))

  // Only the path living on that endpoint is left in the rail.
  expect(container.querySelectorAll('.attack-path-item')).toHaveLength(1)
})

test('the panel explains an empty finding set instead of drawing a blank canvas', () => {
  render(<AttackGraphPanel paths={[]} />)
  expect(screen.getByText(/No correlated findings yet/)).toBeInTheDocument()
})
