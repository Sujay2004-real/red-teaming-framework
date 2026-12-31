import { expect, test, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AppContext } from '../../src/lib/AppContext'
import { HighlightedText, HighlightedTranscript } from '../../src/components/HighlightedEvidence'
import { OutputExplanation } from '../../src/components/ExplanationViews'
import CommandCard from '../../src/components/CommandCard'
import FindingsPanel from '../../src/components/FindingsPanel'
import AuditTrailPanel from '../../src/components/AuditTrailPanel'

const line = { stream: 'stdout', line_number: 66, excerpt: '443/tcp open https',
  kind: 'service', highlights: ['443/tcp open https'], meaning: 'A TLS service accepted the probe on port 443.' }
const explanation = { summary: 'The process completed successfully.', observations: [line], observation_count: 1,
  output_highlights: [{ ...line }, { stream: 'stderr', line_number: 1, highlights: ['connection refused'] }],
  total_lines: 67, limit: 60, lines: [] }

test('literal highlights preserve overlapping matches, Unicode, and escaped HTML', () => {
  const text = '🧪  TLSv1.0 enabled\r\n<script>alert(1)</script> TLSv1.0 enabled'
  const { container } = render(<pre><HighlightedText text={text} highlights={['TLSv1.0', 'TLSv1.0 enabled', '<script>alert(1)</script>', 'absent']} /></pre>)
  expect(container.querySelector('pre').textContent).toBe(text)
  expect([...container.querySelectorAll('mark')].map(mark => mark.textContent)).toEqual(['TLSv1.0 enabled', '<script>alert(1)</script>', 'TLSv1.0 enabled'])
  expect(container.querySelector('script')).toBeNull()
})

test('raw transcript highlights later lines and each stream while preserving blank lines', () => {
  const stdout = '\n'.repeat(65) + '\x1b[32m443/tcp\x1b[0m open https\r\n'
  const { container } = render(<><pre data-testid="stdout"><HighlightedTranscript text={stdout} explanation={explanation} /></pre>
    <pre data-testid="stderr"><HighlightedTranscript text={'connection refused\n'} explanation={explanation} stream="stderr" /></pre></>)
  expect(screen.getByTestId('stdout').textContent).toBe('\n'.repeat(65) + '443/tcp open https\r\n')
  expect(screen.getByTestId('stderr').textContent).toBe('connection refused\n')
  expect([...container.querySelectorAll('mark')].map(mark => mark.textContent)).toEqual(['443/tcp open https', 'connection refused'])
})

test('command output displays its supporting text and clear explanation when opened', async () => {
  const user = userEvent.setup()
  const request = vi.fn(async () => ({ stdout: '\n'.repeat(65) + line.excerpt, explanation, attempt: 2 }))
  const { container } = render(<AppContext.Provider value={{ request }}><CommandCard
    index={0} step={{ tool: 'nmap', command: 'nmap lab.test', phase: 'recon' }}
    execution={{ id: 4, complete: true, attempt: 2, state: 'completed', return_code: 0 }}
    assessmentId={1} toolNames={new Set(['nmap'])} capabilities={[]} currentPhase="recon"
  /></AppContext.Provider>)
  await user.click(screen.getByRole('button', { name: /Show recorded output/ }))
  expect(await screen.findByText(line.meaning)).toBeInTheDocument()
  expect(container.querySelector('.terminal-body mark')).toHaveTextContent(line.excerpt)
  expect(screen.getByText('What the highlighted output tells us')).toBeInTheDocument()
  expect(request).toHaveBeenCalledWith('/assessments/1/executions/4/evidence', expect.any(Object))
})

test('paging line explanations keeps the requested execution attempt', async () => {
  const user = userEvent.setup()
  const request = vi.fn(async () => ({ ...explanation, lines: [line], offset: 60 }))
  render(<AppContext.Provider value={{ request }}><OutputExplanation initial={explanation} assessmentId={1} executionId={4} attempt={2} /></AppContext.Provider>)
  expect(screen.getByText(line.meaning)).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Explain every output line' }))
  await user.click(screen.getByRole('button', { name: 'Next lines' }))
  await waitFor(() => expect(request).toHaveBeenCalledWith('/assessments/1/executions/4/explanation?offset=60&limit=60&attempt=2', expect.any(Object)))
  expect(await screen.findByText('Page 2 of 2 · 67 retained lines')).toBeInTheDocument()
})

test('finding evidence highlights the source text and shows an attacker example', async () => {
  const user = userEvent.setup()
  const finding = { id: 7, title: 'SQL injection', source_tools: ['sqlmap'], severity: 'High', review: { status: 'open' },
    evidence: "parameter 'id' is vulnerable", exploit_evidence: "parameter 'id' is vulnerable", remediation: 'Use bound query parameters.',
    explanation: { verification_meaning: 'Confirmation applies to the tested parameter.', evidence: [
      { label: 'Observation', line_number: 1, excerpt: "parameter 'id' is vulnerable", highlights: ["parameter 'id' is vulnerable"], meaning: 'The supplied input influenced a database query.' },
      { label: 'Verification', line_number: 1, excerpt: "parameter 'id' is vulnerable", highlights: ["parameter 'id' is vulnerable"], meaning: 'A separate test confirmed injection.' },
    ] }, exploitation_example: { label: 'Illustrative example', example: 'An attacker could read records belonging to another account.', preconditions: 'The parameter must influence the query.' } }
  const request = vi.fn(async path => path.includes('?') ? { items: [finding], total: 1 } : finding)
  const { container } = render(<AppContext.Provider value={{ request }}><FindingsPanel assessment={{ id: 1 }} assessments={[]} /></AppContext.Provider>)
  await screen.findByText('SQL injection')
  await user.click(screen.getByRole('button', { name: /evidence and review/ }))
  await user.click(await screen.findByRole('tab', { name: 'Explanation' }))
  expect(await screen.findByText('The supplied input influenced a database query.')).toBeVisible()
  expect(screen.getByText('An attacker could read records belonging to another account.')).toBeInTheDocument()
  expect(container.querySelectorAll('.finding-detail pre mark')).toHaveLength(4)
})

test('audit trail preserves each historical attempt and its explanation highlights', async () => {
  const user = userEvent.setup()
  const request = vi.fn(async path => path.endsWith('/attempts')
    ? [{ attempt: 1, state: 'failed', stdout: 'connection refused', explanation: { ...explanation, observations: [], output_highlights: [{ stream: 'stdout', line_number: 1, highlights: ['connection refused'] }] } }]
    : { stdout: '\n'.repeat(65) + line.excerpt, explanation, attempt: 2 })
  const { container } = render(<AppContext.Provider value={{ request }}><AuditTrailPanel assessmentId={1} executions={[
    { id: 4, attempt: 2, tool_name: 'nmap', command: 'nmap lab.test', state: 'completed' },
  ]} /></AppContext.Provider>)
  await user.click(screen.getByRole('button', { name: /nmap/ }))
  expect(await screen.findByText(/Attempt 1/)).toBeInTheDocument()
  const earlierAttempt = container.querySelector('details')
  expect(earlierAttempt.querySelector('pre mark')).toHaveTextContent('connection refused')
  expect(container.querySelector('pre mark')).toHaveTextContent(line.excerpt)
})
