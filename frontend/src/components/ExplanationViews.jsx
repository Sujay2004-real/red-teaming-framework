import { useEffect, useState } from 'react'
import { useApp } from '../lib/AppContext'
import { useDebouncedValue } from '../lib/useDebouncedValue'
import { useResource } from '../lib/useResource'
import { HighlightedText, HighlightLegend } from './HighlightedEvidence'
import './ExplanationViews.css'

function stepKey(step) {
  return JSON.stringify({ tool: step?.tool || '', command: step?.command || '', reason: step?.reason || '',
    phase: step?.phase || 'recon', driven_by: step?.driven_by || [], scenario_node: step?.scenario_node || null })
}

export function StepExplanation({ assessmentId, index, step, initial }) {
  const { request } = useApp()
  const [open, setOpen] = useState(false)
  const [preview, setPreview] = useState(null)
  const [retry, setRetry] = useState(0)
  const key = stepKey(step)
  const settled = useDebouncedValue(key)
  const initialMatches = !!initial && stepKey(initial.source_step) === key
  const ready = !!step.tool?.trim() && !!step.command?.trim()
  useEffect(() => {
    if (!open || initialMatches || !ready || settled !== key) return
    const controller = new AbortController()
    request(`/assessments/${assessmentId}/plan/explanations`, {
      method: 'POST', body: JSON.stringify({ plan: [JSON.parse(settled)] }), signal: controller.signal,
    }).then(result => {
      if (!controller.signal.aborted) setPreview({ key: settled, data: result.explanations?.[0],
        error: result.explanations?.[0] ? '' : 'The server returned no step explanation.' })
    }).catch(error => {
      if (!controller.signal.aborted) setPreview({ key: settled, data: null, error: error.message })
    })
    return () => controller.abort()
  }, [open, initialMatches, ready, settled, key, assessmentId, request, retry])
  const current = initialMatches ? { data: initial } : preview?.key === key ? preview : null
  return <div className="step-explanation">
    <button type="button" className="text-button" aria-expanded={open} onClick={() => setOpen(value => !value)}>Explain step {index + 1}</button>
    {open && <div className="explanation-content" role="region" aria-label={`Step ${index + 1} explanation`}>
      {!ready ? <p>Add a tool and command to explain this step.</p> : current?.error ? <div role="alert"><p>{current.error}</p><button type="button" className="secondary compact" onClick={() => setRetry(value => value + 1)}>Retry explanation</button></div> : !current?.data ? <p className="muted" role="status">Explaining the current command…</p> : <>
        <h4>What this step does</h4><p>{current.data.purpose}</p>
        <h4>Why this step is taken</h4><p>{current.data.why}</p>
        <p><b>Why this phase:</b> {current.data.phase_meaning}</p>
        {!!current.data.prerequisites?.length && <><h4>Prerequisites and motivation</h4><ul>{current.data.prerequisites.map((value, i) => <li key={i}>{value}</li>)}</ul></>}
        <h4>What output to expect</h4><p>{current.data.expected_output}</p>
        <h4>What the result can establish</h4><p>{current.data.limitation}</p>
        <h4>How it guides the next step</h4><p>{current.data.next_step}</p>
        <details><summary>Explain command arguments</summary><div className="explanation-table-wrap"><table className="explanation-table"><thead><tr><th>Argument</th><th>Meaning</th></tr></thead><tbody>{current.data.command_parts?.map((part, i) => <tr key={i}><td><code>{part.token}</code></td><td>{part.meaning}</td></tr>)}</tbody></table></div></details>
      </>}
    </div>}
  </div>
}

export function EvidenceLine({ line }) {
  return <div className={`evidence-explanation evidence-${line.kind}`}>
    <p className="evidence-line-label"><b>{line.label || line.stream || 'Evidence'} · line {line.line_number}</b><span>{line.kind?.replaceAll('_', ' ')}{line.tool && ` · ${line.tool}`}</span></p>
    <pre><HighlightedText text={line.excerpt || '(blank line)'} highlights={line.highlights} meaning={line.meaning} /></pre>
    <p>{line.meaning}</p>
    {!!line.fields?.length && <dl className="evidence-fields">{line.fields.map((field, i) => <div key={i}><dt>{field.name}: <code>{field.value}</code></dt><dd>{field.meaning}</dd></div>)}</dl>}
    {line.limitation && <p className="muted"><b>Interpretation limits:</b> {line.limitation}</p>}
    {line.sources?.map((source, i) => <p className="evidence-receipt" key={i}>Literal receipt: execution #{source.execution_id}, attempt {source.attempt}, {source.stream} line {source.line_number} · {source.state}{!source.supports_completed_check && ' · partial/failed evidence'}<br />Original evidence SHA-256: <code>{source.evidence_sha256 || 'Not recorded'}</code></p>)}
    {line.source_note && <p className="muted">{line.source_note}</p>}
  </div>
}

export function OutputExplanation({ initial, assessmentId, executionId, attempt = 1, digest }) {
  const { request } = useApp()
  const [open, setOpen] = useState(false)
  const [page, setPage] = useState(0)
  const [retry, setRetry] = useState(0)
  const size = initial?.limit || 60
  const path = open && page > 0 ? `/assessments/${assessmentId}/executions/${executionId}/explanation?offset=${page * size}&limit=${size}&attempt=${attempt}` : ''
  const { data, error, isLoading } = useResource(request, path, retry)
  if (!initial) return null
  const explanation = page === 0 ? initial : data
  return <div className="output-explanation">
    <h4>What this output means</h4><p>{initial.summary}</p>
    {!!initial.observations?.length && <>
      <HighlightLegend />
      <h4>What the highlighted output tells us</h4>
      <ul className="output-observations">{initial.observations.map(line => <li key={`${line.stream}-${line.line_number}`}>
        <small>{line.stream} · line {line.line_number}</small>
        <pre><HighlightedText text={line.excerpt} highlights={line.highlights} meaning={line.meaning} /></pre>
        <p>{line.meaning}</p>{line.limitation && <p className="muted">{line.limitation}</p>}
      </li>)}</ul>
      {initial.observation_count > initial.observations.length && <p className="muted">{initial.observation_count} observations recorded. Open the line explanations below to review every observation.</p>}
    </>}
    <p className="muted">{initial.exit_meaning}</p>
    <p className="muted">{initial.limitation}</p>
    {digest && <p className="evidence-receipt">Original evidence SHA-256: <code>{digest}</code><br />Identifies the captured original for this attempt; it does not prove a scanner conclusion.</p>}
    {initial.empty_output && <p>{initial.empty_output}</p>}
    {!!initial.total_lines && <button type="button" className="text-button" aria-expanded={open} onClick={() => setOpen(value => !value)}>{open ? 'Hide line explanations' : 'Explain every output line'}</button>}
    {open && <div className="explanation-content" role="region" aria-label={`Output explanation for execution ${executionId}, attempt ${attempt}`}>
      {isLoading && <p role="status">Loading line explanations…</p>}
      {error && <div role="alert"><p>{error}</p><button type="button" className="secondary compact" onClick={() => setRetry(value => value + 1)}>Retry line explanations</button></div>}
      {explanation?.lines?.map(line => <EvidenceLine key={`${line.stream}-${line.line_number}`} line={line} />)}
      {initial.total_lines > size && <div className="pagination"><button type="button" className="secondary compact" disabled={!page || isLoading} onClick={() => setPage(value => value - 1)}>Previous lines</button><span>Page {page + 1} of {Math.ceil(initial.total_lines / size)} · {initial.total_lines} retained lines</span><button type="button" className="secondary compact" disabled={(page + 1) * size >= initial.total_lines || isLoading} onClick={() => setPage(value => value + 1)}>Next lines</button></div>}
    </div>}
    <p><b>Next review:</b> {initial.next_step}</p>
  </div>
}

export function FindingExplanation({ explanation }) {
  if (!explanation) return null
  return <div className="finding-explanation">
    <h4>What the verification state means</h4><p>{explanation.verification_meaning}</p>
    <h4>What each piece of evidence means</h4>
    {explanation.evidence?.some(line => line.highlights?.length) && <HighlightLegend />}
    {explanation.evidence?.length ? explanation.evidence.map((line, i) => <EvidenceLine key={i} line={line} />) : <p>No evidence text is recorded. No proof can be inferred.</p>}
    <details><summary>What the scores mean</summary><dl className="evidence-fields">{explanation.scores?.map(score => <div key={score.label}><dt>{score.label}</dt><dd>{score.meaning}</dd></div>)}</dl></details>
  </div>
}

export function AttackExample({ example }) {
  if (!example) return null
  return <div className="attack-example"><h4>How this could be exploited</h4><small>{example.label}</small><p>{example.example}</p>
    {!!example.attack_steps?.length && <ol>{example.attack_steps.map((step, i) => <li key={i}>{step}</li>)}</ol>}
    <p><b>Required conditions:</b> {example.preconditions}</p>
    {example.evidence_link && <p className="muted"><b>Connection to the evidence:</b> {example.evidence_link}</p>}
  </div>
}
