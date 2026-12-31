import Icon from './Icon'

// Shown until the first report exists, and always one row per step: what to
// do now, and a button for exactly that.
export default function WorkspaceWelcome({ onImport, onScenarios, onAddTarget, progress }) {
  const steps = [
    { title: 'Add what you may test', text: 'Import the client letter below, or add one target yourself.', done: progress.targets > 0, label: 'Add a target', action: onAddTarget },
    { title: 'Create an assessment', text: 'You get a list of commands to review. Nothing runs yet.', done: progress.assessments > 0, label: 'Import a letter', action: onImport },
    { title: 'Approve commands, then analyze', text: 'Open an assessment on the left and follow “Next action”.', done: progress.reported > 0 },
  ]
  const current = steps.findIndex(step => !step.done)
  return <section className="workspace-welcome" aria-label="Get started">
    {current >= 0 && <section className="panel first-steps" aria-label="First steps"><h2>{current === 0 ? 'Start here' : 'Pick up where you left off'}</h2><ol>{steps.map((step, index) => <li key={step.title} className={step.done ? 'done' : index === current ? 'current' : ''} aria-current={index === current ? 'step' : undefined}><span className="step-number">{step.done ? <Icon name="check" /> : index + 1}</span><div><b>{step.title}{step.done && <span className="sr-only"> (done)</span>}</b><p>{step.text}</p></div>{index === current && step.action && <button type="button" className="compact" onClick={step.action}>{step.label}</button>}</li>)}</ol></section>}
    <div className="quick-starts"><button type="button" className="quick-start secondary" onClick={onScenarios}><Icon name="layers" /><span><b>Use a ready-made scenario</b><small>A repeatable set of checks for one target</small></span><Icon name="arrow" /></button><button type="button" className="quick-start secondary" onClick={onAddTarget}><Icon name="target" /><span><b>Manage targets</b><small>What you are allowed to test, and its rules</small></span><Icon name="arrow" /></button></div>
  </section>
}
