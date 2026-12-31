import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { AppContext } from '../../src/lib/AppContext'
import ConfigurationPanel from '../../src/components/ConfigurationPanel'
import PlanEditor from '../../src/components/PlanEditor'
import Tabs from '../../src/components/Tabs'

const app = { busy: false, agentBusy: () => false, request: vi.fn(), run: vi.fn(), setNotice: vi.fn() }

test('section tabs keep typed input when switching and move with the arrow keys', async () => {
  const user = userEvent.setup()
  function Form() {
    const [active, setActive] = useState(0)
    return <Tabs label="Sections" active={active} onChange={setActive} tabs={[{ name: 'One', content: <input aria-label="First" /> }, { name: 'Two', content: <p>Second panel</p> }]} />
  }
  render(<Form />)
  await user.type(screen.getByLabelText('First'), 'draft')
  await user.click(screen.getByRole('tab', { name: 'Two' }))
  expect(screen.getByLabelText('First')).not.toBeVisible()
  expect(screen.getByText('Second panel')).toBeVisible()
  await user.keyboard('{ArrowRight}')
  expect(screen.getByRole('tab', { name: 'One' })).toHaveFocus()
  expect(screen.getByLabelText('First')).toBeVisible()
  expect(screen.getByLabelText('First')).toHaveValue('draft')
})

test('saving settings brings the tab with an invalid field into view', async () => {
  const user = userEvent.setup(), onSave = vi.fn()
  render(<AppContext.Provider value={app}><ConfigurationPanel settings={{ execution_mode: 'kali_vm', ssh_port: '' }} setSettings={vi.fn()} onSave={onSave} onTestSsh={vi.fn()} /></AppContext.Provider>)
  expect(screen.getByLabelText('SSH port')).not.toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Save configuration' }))
  expect(screen.getByLabelText('SSH port')).toBeVisible()
  expect(onSave).not.toHaveBeenCalled()
})

test('the plan opens only the step that needs a decision and moves on after approval', async () => {
  const user = userEvent.setup(), onExecute = vi.fn()
  const plan = ['one', 'two', 'three'].map(name => ({ tool: 'curl', command: `curl http://lab.test/${name}`, enabled: true, phase: 'recon' }))
  const selected = { id: 3, status: 'awaiting_approval', current_phase: 'recon', plan, analyzed_phases: [], executions: [] }
  const done = index => ({ id: index + 1, step_index: index, complete: true, state: 'completed', return_code: 0, attempt: 1 })
  const view = count => <AppContext.Provider value={app}><PlanEditor selected={selected} draftPlan={plan} setDraftPlan={vi.fn()} executionByStep={new Map(Array.from({ length: count }, (_, i) => [i, done(i)]))} runningStep={null} planEditable capabilities={[]} toolNames={new Set(['curl'])} onExecute={onExecute} /></AppContext.Provider>
  const { rerender } = render(view(1))
  const heads = () => screen.getAllByRole('button', { expanded: true }).map(button => button.textContent)
  expect(heads()).toHaveLength(1)
  expect(heads()[0]).toMatch(/^2/)
  // Reading a later step never approves anything and shows its full command.
  await user.click(screen.getByRole('button', { name: /lab\.test\/three/ }))
  expect(heads()[0]).toMatch(/^3/)
  expect(onExecute).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: /lab\.test\/two/ }))
  await user.click(screen.getByRole('button', { name: 'Approve & execute' }))
  expect(onExecute).toHaveBeenCalledExactlyOnceWith(1)
  rerender(view(2))
  expect(heads()[0]).toMatch(/^3/)
})
