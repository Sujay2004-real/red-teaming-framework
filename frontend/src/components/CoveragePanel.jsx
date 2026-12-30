import { useApp } from '../lib/AppContext'
import { useResource } from '../lib/useResource'

// Which planned checks really ran. Failures and skipped steps are gaps, not clean results.
export default function CoveragePanel({ assessmentId, revision = '' }) {
  const { request } = useApp()
  const { data, error, isLoading } = useResource(request, `/assessments/${assessmentId}/coverage`, revision)
  return <section className="panel coverage-panel"><h2>Test coverage</h2>
    {isLoading && !data && <p role="status">Loading coverage…</p>}
    {error && <p role="alert">{error}</p>}
    {data?.total === 0 && <div className="empty">This assessment has no planned checks yet.</div>}
    {!!data?.total && <>
      <p><b>{data.counts.covered} of {data.total}</b> planned checks finished · {data.counts.failed} failed to run · {data.counts.not_run} never ran{data.counts.running ? ` · ${data.counts.running} in progress` : ''}</p>
      <div className="framework-table"><table><thead><tr><th>#</th><th>Check</th><th>Phase</th><th>Result</th><th>Detail</th></tr></thead><tbody>
        {data.items.map(item => <tr key={item.step}><td>{item.step}</td><td>{item.tool}</td><td>{item.phase_label}</td><td><b className={`coverage-${item.status}`}>{item.label}</b></td><td>{item.reason}</td></tr>)}
      </tbody></table></div>
      <small>{data.note}</small>
    </>}
  </section>
}
