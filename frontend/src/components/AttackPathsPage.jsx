import { useState } from 'react'
import AttackPathsView from './AttackPathsView'
import './AttackPathsPage.css'

// The workspace-level view: pick any assessment in the workspace and inspect
// the graph of findings that combine on one origin. The assessment workspace
// has the same panel as a tab; this page is for comparing assessments without
// leaving the graph.
export default function AttackPathsPage({ assessments = [], targets = [], selectedId = null, onOpenAssessment }) {
  const [chosenId, setChosenId] = useState(null)

  // Derived rather than stored, so the picker cannot point at an assessment
  // that has been deleted and a fresh selection from the workspace wins.
  const known = assessments.some(assessment => assessment.id === chosenId)
  const preferred = assessments.some(assessment => assessment.id === selectedId) ? selectedId : assessments[0]?.id
  const activeId = known ? chosenId : (preferred ?? null)
  const active = assessments.find(assessment => assessment.id === activeId) || null
  const target = targets.find(item => item.id === active?.target_id) || null

  if (!assessments.length) {
    return <div className="attack-paths-page" id="workspace-content" tabIndex={-1}>
      <div className="panel" role="status">
        <h2>No assessments yet</h2>
        <p className="muted">Create an assessment and analyze a phase — the graph draws the findings that share an origin.</p>
      </div>
    </div>
  }

  return <div className="attack-paths-page" id="workspace-content" tabIndex={-1}>
    <div className="attack-paths-toolbar">
      <label className="attack-paths-field">
        <span>Assessment</span>
        <select value={activeId ?? ''} onChange={event => setChosenId(Number(event.target.value))}>
          {assessments.map(assessment => <option key={assessment.id} value={assessment.id}>
            #{assessment.id} · {targetName(assessment, targets)} · {assessment.status.replaceAll('_', ' ')}
          </option>)}
        </select>
      </label>
      <div className="attack-paths-meta">
        <b>{target?.name || target?.scope_domain_ip || 'Unknown target'}</b>
        <span>{active?.objective || 'No objective recorded'}</span>
      </div>
      {onOpenAssessment && <button type="button" className="secondary compact" onClick={() => onOpenAssessment(activeId)}>
        Open in workspace
      </button>}
    </div>
    <AttackPathsView
      assessmentId={activeId}
      revision={`${active?.status || ''}:${active?.analyzed_phases?.length ?? 0}:${active?.workflow_revision ?? 0}`}
    />
  </div>
}

function targetName(assessment, targets) {
  const target = targets.find(item => item.id === assessment.target_id)
  return target?.name || target?.scope_domain_ip || 'target not recorded'
}
