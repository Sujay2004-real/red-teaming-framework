import AttackGraphPanel from './AttackGraphPanel'
import { useAttackPaths } from '../lib/useAttackPaths'

// Fetches one assessment's correlated findings and hands them to the panel.
// Kept separate from the panel so the diagram stays a pure function of its
// props and can be tested without a backend.
export default function AttackPathsView({ assessmentId, revision = 0, onOpenFinding }) {
  const { paths, error, isLoading, findingCount, target } = useAttackPaths(assessmentId, revision)

  if (!assessmentId) {
    return <div className="panel" role="status">
      <p className="muted">Choose an assessment to see the findings that combine on one origin.</p>
    </div>
  }

  if (error) {
    return <div className="panel" role="alert">
      <h2>Attack paths could not be loaded</h2>
      <p className="muted">{error}</p>
    </div>
  }

  if (isLoading) {
    return <div className="panel loading-panel" role="status">
      <div className="loading-mark" aria-hidden="true" />
      <p>Correlating findings…</p>
    </div>
  }

  return <>
    {!!findingCount && !paths.length && <div className="panel">
      <p className="muted">
        {findingCount} {findingCount === 1 ? 'finding was' : 'findings were'} analyzed on {target || 'this target'},
        but none share an origin or parameter, so there is nothing to draw as a path yet.
      </p>
    </div>}
    <AttackGraphPanel paths={paths} onOpenFinding={onOpenFinding} />
  </>
}
