import { useApp } from '../lib/AppContext'
import { PHASE_LABEL } from '../lib/constants'
import Icon from './Icon'

// The one thing to do next, shown wherever the operator finishes a task.
// `hideReview` drops the "go to the plan" answers when the plan is on screen.
export default function NextAction({ selected, selectedTarget, nextDraftable, running, planDirty, canAnalyze, canReport,
  onReviewPlan, onDraftPhase, onAnalyze, onReport, hideReview = false }) {
  const { busy, agentBusy } = useApp()
  const restricted = nextDraftable === 'exploitation' && !selectedTarget?.exploitation_authorized
  let next = { title: 'Review your command plan', description: 'Check the purpose and scope of each command, then approve one step at a time.', label: 'Review command plan', action: onReviewPlan, icon: 'shield' }
  if (running) next = { title: 'A command is running', description: 'Follow its live output. Evidence is recorded as the command completes.', label: 'View live output', action: onReviewPlan, icon: 'activity' }
  else if (planDirty) next = { title: 'Your plan has unsaved changes', description: 'Review and save the draft before approving another command.', label: 'Review plan changes', action: onReviewPlan, icon: 'planner' }
  else if (nextDraftable && !restricted) next = { title: `Continue to ${PHASE_LABEL(nextDraftable).toLowerCase()}`, description: 'Draft the next phase from the recorded findings. Each new command still requires your approval.', label: agentBusy('planner') ? 'Drafting…' : 'Draft next phase', action: () => onDraftPhase(nextDraftable), icon: 'planner' }
  else if (canAnalyze) next = { title: 'Your phase is ready for analysis', description: 'Correlate the recorded outputs, score findings, and review any execution failures.', label: agentBusy('analyst') ? 'Analyzing…' : 'Analyze results', action: onAnalyze, icon: 'analyst' }
  else if (canReport) next = { title: selected?.status === 'reported' ? 'Your report is ready' : 'Prepare your client report', description: 'Review the findings, evidence, and analysis provenance before delivery.', label: 'Open reporting', action: onReport, icon: 'reporter' }
  if (!selected || (hideReview && next.action === onReviewPlan)) return null
  return <div className={`next-action${restricted ? ' restricted' : ''}`}>
    <span className="section-icon"><Icon name={next.icon} /></span><div><span className="eyebrow">NEXT ACTION</span><h3>{next.title}</h3><p>{next.description}</p></div><button onClick={next.action} disabled={busy}>{next.label}<Icon name="arrow" /></button>
  </div>
}
