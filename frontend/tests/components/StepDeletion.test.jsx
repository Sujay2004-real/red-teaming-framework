import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import App from '../../src/App'
import { setOperatorKey } from '../../src/lib/api'

beforeEach(() => { vi.stubGlobal('confirm', vi.fn(() => true)) })
afterEach(() => { setOperatorKey(''); vi.unstubAllGlobals() })
const response = (data, status = 200) => Promise.resolve({ ok: status < 400, status, json: async () => structuredClone(data) })

function workspace(plan, executions, rejectDeletion = false) {
  setOperatorKey('test-key')
  let assessment = { id: 3, target_id: 1, objective: 'Inspect', status: 'awaiting_approval', current_phase: 'recon',
    plan_version: 1, plan, executions, analyzed_phases: [], finding_count: 0, framework_state: {} }
  const fetch = vi.fn((url, options) => {
    if (url.endsWith('/steps/0') && options?.method === 'DELETE') {
      if (rejectDeletion) return response({ detail: 'The plan changed; reload before deleting a step' }, 409)
      assessment = { ...assessment, plan_version: 2, status: 'ready_for_analysis',
        framework_state: { removed_steps: { 0: { actor: 'operator', deleted_at: '2026-11-11T00:00:00' } } } }
      return response(assessment)
    }
    if (url.endsWith('/targets/')) return response([{ id: 1, name: 'Lab', scope_domain_ip: 'lab.test' }])
    if (url.includes('/catalog/')) return response({ items: [assessment], total: 1, reported_total: 0 })
    if (url.endsWith('/snapshot')) return response(assessment)
    if (url.endsWith('/reports') || url.endsWith('/capabilities')) return response([])
    if (url.includes('/recommendations')) return response({ recommendations: [] })
    if (url.endsWith('/analyze')) return response({ findings_count: 0, analyzer: 'deterministic-fallback' })
    return response({ provider_ready: false, execution_mode: 'local' })
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

const step = (path = '') => ({ tool: 'curl', command: `curl -I http://lab.test${path}`, phase: 'recon', enabled: true })
const recorded = (index, state = 'failed') => ({ id: index + 1, step_index: index, complete: true, state, retryable: state === 'failed', return_code: state === 'failed' ? 127 : 0 })

test.each(['failed', 'unexecuted'])('delete a %s step before recorded work and enable analysis without saving', async kind => {
  const fetch = workspace([step('/blocked'), step('/recorded')], [recorded(1, 'completed'), ...(kind === 'failed' ? [recorded(0)] : [])])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: /#3.*Lab/ }))
  await user.click(screen.getByRole('button', { name: 'Plan' }))
  await user.click(screen.getByRole('button', { name: 'Delete step 1' }))
  await waitFor(() => expect(screen.queryByText('curl -I http://lab.test/blocked')).not.toBeInTheDocument())
  expect(screen.getByText('curl -I http://lab.test/recorded', { selector: '.command-preview' })).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Delete step 2' })).not.toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Save plan' })).toBeDisabled()
  const deletion = fetch.mock.calls.find(([url, options]) => url.endsWith('/steps/0') && options?.method === 'DELETE')
  expect(JSON.parse(deletion[1].body)).toEqual({ plan_version: 1 })
  await user.click(screen.getByRole('button', { name: 'Overview' }))
  expect(screen.getByRole('button', { name: 'Analyze results' })).toBeEnabled()
})

test('delete the only step and continue through analysis', async () => {
  const fetch = workspace([step()], [])
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: /#3.*Lab/ }))
  await user.click(screen.getByRole('button', { name: 'Review command plan' }))
  await user.click(screen.getByRole('button', { name: 'Delete step 1' }))
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Delete step 1' })).not.toBeInTheDocument())
  await user.click(screen.getByRole('button', { name: 'Overview' }))
  await user.click(screen.getByRole('button', { name: 'Analyze results' }))
  expect(fetch.mock.calls.some(([url, options]) => url.endsWith('/analyze') && options?.method === 'POST')).toBe(true)
})

test('failed deletion leaves the command available and displays the server error', async () => {
  workspace([step()], [], true)
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: /#3.*Lab/ }))
  await user.click(screen.getByRole('button', { name: 'Review command plan' }))
  await user.click(screen.getByRole('button', { name: 'Delete step 1' }))
  expect(await screen.findByText('The plan changed; reload before deleting a step')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Delete step 1' })).toBeEnabled()
  expect(screen.getByText('curl -I http://lab.test', { selector: '.command-preview' })).toBeInTheDocument()
})

test('declining the confirmation keeps the step', async () => {
  const fetch = workspace([step()], [])
  window.confirm.mockReturnValue(false)
  const user = userEvent.setup()
  render(<App />)
  await user.click(await screen.findByRole('button', { name: /#3.*Lab/ }))
  await user.click(screen.getByRole('button', { name: 'Plan' }))
  await user.click(screen.getByRole('button', { name: 'Delete step 1' }))
  expect(window.confirm).toHaveBeenCalled()
  expect(fetch.mock.calls.some(([, options]) => options?.method === 'DELETE')).toBe(false)
})
