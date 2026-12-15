import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import CommandPalette from '../../src/components/CommandPalette'
import WorkspaceChrome from '../../src/components/WorkspaceChrome'

function Launcher({ onNavigate = vi.fn(), onAssessment = vi.fn(), assessments = [], targets = [] }) {
  const [open, setOpen] = useState(false)
  return <><button onClick={() => setOpen(true)}>Open search</button>{open && <CommandPalette assessments={assessments} targets={targets} onNavigate={onNavigate} onAssessment={onAssessment} onClose={() => setOpen(false)} />}</>
}

test('workspace search supports keyboard selection, traps Tab, and restores focus on Escape', async () => {
  const user = userEvent.setup()
  render(<Launcher />)
  const trigger = screen.getByRole('button', { name: 'Open search' })
  await user.click(trigger)
  const input = screen.getByRole('combobox', { name: 'Find a page or assessment' })
  expect(input).toHaveFocus()
  await user.type(input, 'android')
  expect(screen.getByRole('option', { name: /Phone demo/ })).toHaveAttribute('aria-selected', 'true')
  await user.tab()
  expect(screen.getByRole('button', { name: 'Close workspace search' })).toHaveFocus()
  await user.tab()
  expect(input).toHaveFocus()
  await user.keyboard('{Escape}')
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  expect(trigger).toHaveFocus()
})

test('a searched assessment opens by its persisted ID and page search opens the selected destination', async () => {
  const user = userEvent.setup(), onNavigate = vi.fn(), onAssessment = vi.fn()
  render(<Launcher onNavigate={onNavigate} onAssessment={onAssessment} targets={[{ id: 2, name: 'My phone' }]} assessments={[{ id: 7, target_id: 2, objective: 'Verify authentication boundaries', status: 'awaiting_approval' }]} />)
  await user.click(screen.getByRole('button', { name: 'Open search' }))
  await user.type(screen.getByRole('combobox'), 'authentication')
  await user.keyboard('{Enter}')
  expect(onAssessment).toHaveBeenCalledWith(7)
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Open search' }))
  await user.keyboard('{ArrowDown}{Enter}')
  expect(onNavigate).toHaveBeenCalledWith('Attack paths')
})

test('expanded workspace navigation focuses the current page and closes with Escape', async () => {
  const user = userEvent.setup()
  render(<WorkspaceChrome page="Assessments" backendUp executionMode="local" onNavigate={vi.fn()} onSearch={vi.fn()} onLock={vi.fn()} />)
  const toggle = screen.getByRole('button', { name: 'Toggle workspace navigation' })
  await user.click(toggle)
  expect(toggle).toHaveAttribute('aria-expanded', 'true')
  expect(screen.getByRole('button', { name: 'Assessments', exact: true })).toHaveFocus()
  await user.keyboard('{Escape}')
  expect(toggle).toHaveAttribute('aria-expanded', 'false')
  expect(toggle).toHaveFocus()
})
