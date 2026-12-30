import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AppContext } from '../../src/lib/AppContext'
import ReportVersions from '../../src/components/ReportVersions'
import * as api from '../../src/lib/api'

const versions = [
  { id: 7, digest: 'abc', created_at: '2026-12-23T10:00:00Z', restricted: false },
  { id: 3, digest: 'old', created_at: '2026-10-01T10:00:00Z', restricted: true },
]

beforeEach(() => { URL.createObjectURL = vi.fn(() => 'about:blank'); URL.revokeObjectURL = vi.fn() })
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); document.querySelectorAll('iframe').forEach(f => f.remove()) })

describe('report export', () => {
  it('offers Save as PDF only for reports that can be opened', async () => {
    const run = vi.fn()
    render(<AppContext.Provider value={{ request: vi.fn().mockResolvedValue(versions), run, busy: false }}><ReportVersions assessmentId={2} status="reported" /></AppContext.Provider>)
    await userEvent.click(await screen.findByRole('button', { name: 'Save as PDF' }))
    expect(run).toHaveBeenCalledWith('reporter', expect.any(Function))
    expect(screen.getByRole('button', { name: 'Archived original' })).toBeDisabled()
  })

  it('opens every collapsed section, prints, then cleans up', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, blob: async () => new Blob(['x']) }))
    const append = document.body.appendChild.bind(document.body)
    const print = vi.fn()
    vi.spyOn(document.body, 'appendChild').mockImplementation(node => {
      const added = append(node)
      if (node.tagName === 'IFRAME') {
        node.contentDocument.body.innerHTML = '<details><p>a</p></details><details open><p>b</p></details>'
        node.contentWindow.print = print
        node.contentWindow.focus = vi.fn()
      }
      return added
    })
    const pending = api.printProtectedReport('/assessments/2/reports/7', () => 'key', 'assessment-2-v7')
    await pending
    const frame = document.querySelector('iframe')
    expect(print).toHaveBeenCalledOnce()
    expect([...frame.contentDocument.querySelectorAll('details')].every(d => d.open)).toBe(true)
    expect(frame.getAttribute('sandbox')).not.toContain('allow-scripts')
    frame.contentWindow.dispatchEvent(new frame.contentWindow.Event('afterprint'))
    await vi.waitFor(() => expect(document.querySelector('iframe')).toBeNull())
    expect(URL.revokeObjectURL).toHaveBeenCalled()
  })

  it('reports a failed download instead of printing nothing', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }))
    await expect(api.printProtectedReport('/x', () => '', 't')).rejects.toThrow('404')
  })
})
