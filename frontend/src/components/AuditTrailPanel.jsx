import { useState } from 'react'
import { useApp } from '../lib/AppContext'
import { useResource } from '../lib/useResource'
import { OutputExplanation } from './ExplanationViews'
import { HighlightedTranscript } from './HighlightedEvidence'

function Evidence({ assessmentId, execution }) {
  const { request } = useApp()
  const prefix = `/assessments/${assessmentId}/executions/${execution.id}`
  const { data, error } = useResource(request, prefix + '/evidence', execution.attempt)
  const { data: attempts } = useResource(request, prefix + '/attempts', execution.attempt)
  return <>
    {error && <p role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading recorded evidence…</p>}
    {data && <>
      <pre><HighlightedTranscript text={data.stdout || 'No standard output recorded.'} explanation={data.explanation} /></pre>
      {data.stderr && <pre className="stderr"><HighlightedTranscript text={data.stderr} explanation={data.explanation} stream="stderr" /></pre>}
      <OutputExplanation key={execution.attempt} initial={data.explanation} assessmentId={assessmentId} executionId={execution.id} attempt={data.attempt || execution.attempt} digest={data.evidence_sha256} />
    </>}
    {attempts?.map(a => <details key={a.attempt}>
      <summary>Attempt {a.attempt} · {a.state} · {a.duration_ms} ms</summary>
      <pre><HighlightedTranscript text={a.stdout} explanation={a.explanation} /></pre>
      <pre><HighlightedTranscript text={a.stderr} explanation={a.explanation} stream="stderr" /></pre>
      <OutputExplanation initial={a.explanation} assessmentId={assessmentId} executionId={execution.id} attempt={a.attempt} digest={a.evidence_sha256} />
    </details>)}
  </>
}

export default function AuditTrailPanel({ assessmentId, executions }) {
  const [expanded, setExpanded] = useState(null)
  return <section className="panel"><h2>Execution audit trail</h2>{!executions?.length && <div className="empty">Approved commands and their attempts will appear here.</div>}<div className="audit">{executions?.map(e => <article key={e.id}><button className="audit-summary secondary" aria-expanded={expanded === e.id} onClick={() => setExpanded(expanded === e.id ? null : e.id)}><b>{e.tool_name}</b><code>{e.command}</code><span>{e.state.replaceAll('_', ' ')} · attempt {e.attempt} · {e.duration_ms} ms</span></button>{expanded === e.id && <Evidence assessmentId={assessmentId} execution={e} />}</article>)}</div></section>
}
