import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { AppContext } from '../../src/lib/AppContext'
import PhoneDemo from '../../src/components/PhoneDemo'

const scope = 'http://192.168.1.42:8765/products'
const target = { id: 9, scope_domain_ip: scope, exploitation_authorized: true, engagement_policy: { max_executions: 25 } }
const preview = { tools: { curl: 'available', sqlmap: 'missing' }, plan: [
  { scenario_node: 'headers', tool: 'curl', phase: 'recon', command: `curl -I ${scope}?id=1`, reason: 'Observe the response' },
  { scenario_node: 'injection', tool: 'sqlmap', phase: 'exploitation', command: `sqlmap -u ${scope}?id=1 -p id`, reason: 'Verify injection' },
] }
function setup(request, targets = []) {
  const onCreated = vi.fn(), onTargetsChanged = vi.fn(async () => {})
  render(<AppContext.Provider value={{ request, busy: false, pushFeed: vi.fn() }}><PhoneDemo targets={targets} executionMode="local" onCreated={onCreated} onTargetsChanged={onTargetsChanged} /></AppContext.Provider>)
  return { user: userEvent.setup(), onCreated, onTargetsChanged }
}

test('phone setup registers only the app path and creates a reviewed campaign without executing it', async () => {
  const request = vi.fn(async path => path === '/targets/' ? { ...target, engagement_policy: { max_executions: 12 } } : path === '/framework/preview' ? preview : { id: 17 })
  const { user, onCreated } = setup(request)
  expect(screen.getByRole('link', { name: /Download Pocket Lab/ })).toHaveAttribute('download', 'phone-lab.py')
  await user.click(screen.getByRole('button', { name: 'The lab is running' }))
  await user.type(screen.getByLabelText('Phone app URL'), 'http://192.168.1.42:8765/')
  await user.click(screen.getByRole('button', { name: 'Review demo plan' }))
  expect(await screen.findByRole('button', { name: 'Create phone demo' })).toBeEnabled()
  expect(screen.getByLabelText('Scanner tool availability')).toHaveTextContent('sqlmapmissing')
  const registration = JSON.parse(request.mock.calls.find(([path]) => path === '/targets/')[1].body)
  expect(registration).toMatchObject({ scope_domain_ip: scope, authorized_scopes: [scope], exploitation_authorized: true, aggressive_lab: false })
  const body = JSON.parse(request.mock.calls.find(([path]) => path === '/framework/preview')[1].body)
  expect(body).toMatchObject({ scenario_id: 'phone-app-demo', target_id: 9, bindings: { url: `${scope}?id=1`, parameter: 'id' } })
  expect(request.mock.calls.some(([path]) => path === '/framework/assessments' || path.includes('/execute'))).toBe(false)
  await user.click(screen.getByRole('button', { name: 'Create phone demo' }))
  await waitFor(() => expect(onCreated).toHaveBeenCalledWith(17))
  expect(JSON.parse(request.mock.calls.find(([path]) => path === '/framework/assessments')[1].body)).toEqual(body)
  expect(request.mock.calls.some(([path]) => path.includes('/execute'))).toBe(false)
})

test('editing a prepared endpoint removes the preview and requires review again', async () => {
  const request = vi.fn(async path => path === '/framework/preview' ? preview : target)
  const { user } = setup(request, [target])
  await user.click(screen.getByRole('button', { name: 'The lab is running' }))
  await user.type(screen.getByLabelText('Phone app URL'), 'http://192.168.1.42:8765')
  await user.click(screen.getByRole('button', { name: 'Review demo plan' }))
  expect(await screen.findByText('Verification enabled · 25-attempt budget')).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Edit endpoint' }))
  expect(screen.queryByRole('button', { name: 'Create phone demo' })).not.toBeInTheDocument()
  expect(request).toHaveBeenCalledTimes(1)
  await user.clear(screen.getByLabelText('Phone app URL'))
  await user.type(screen.getByLabelText('Phone app URL'), 'http://192.168.1.42:8765/admin')
  await user.click(screen.getByRole('button', { name: 'Review demo plan' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Pocket Lab root URL or /products endpoint')
  expect(request).toHaveBeenCalledTimes(1)
})

test('a reused assessment-only target retains its permissions and cannot create an exploit demo', async () => {
  const request = vi.fn()
  const { user } = setup(request, [{ ...target, exploitation_authorized: false }])
  await user.click(screen.getByRole('button', { name: 'The lab is running' }))
  await user.type(screen.getByLabelText('Phone app URL'), 'http://192.168.1.42:8765')
  await user.click(screen.getByRole('button', { name: 'Review demo plan' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('already registered for assessment only')
  expect(request).not.toHaveBeenCalled()
})
