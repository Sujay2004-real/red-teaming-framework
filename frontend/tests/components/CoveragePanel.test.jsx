import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { AppContext } from '../../src/lib/AppContext'
import CoveragePanel from '../../src/components/CoveragePanel'

afterEach(cleanup)
const show = data => render(<AppContext.Provider value={{ request: vi.fn().mockResolvedValue(data) }}><CoveragePanel assessmentId={1} /></AppContext.Provider>)

it('separates finished checks from failed and unrun ones', async () => {
  show({ total: 2, counts: { covered: 1, failed: 1, running: 0, not_run: 0 }, note: 'Only finished checks count.', items: [
    { step: 1, tool: 'curl', phase_label: 'Recon', status: 'covered', label: 'Ran', reason: 'Finished.' },
    { step: 2, tool: 'nuclei', phase_label: 'Recon', status: 'failed', label: 'Failed to run', reason: 'Timed out before finishing.' }] })
  expect(await screen.findByText('1 of 2')).toBeInTheDocument()
  expect(screen.getByText('Failed to run')).toBeInTheDocument()
  expect(screen.getByText('Timed out before finishing.')).toBeInTheDocument()
})

it('explains an empty plan', async () => {
  show({ total: 0, counts: {}, items: [], note: '' })
  expect(await screen.findByText(/no planned checks/)).toBeInTheDocument()
})
