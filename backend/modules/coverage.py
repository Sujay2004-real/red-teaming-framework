"""What an assessment actually exercised, derived from recorded executions.

A planned check counts as covered only when its command finished successfully.
Failures, timeouts and steps that never ran are listed as gaps so a quiet
scanner cannot be mistaken for a clean target.
"""
from modules.outcomes import SUCCESS, outcome
from modules.phases import PHASE_LABELS

LABELS = {'covered': 'Ran', 'failed': 'Failed to run', 'running': 'In progress', 'not_run': 'Never ran'}


def _reason(status, state, step, removed):
    if status == 'covered':
        return 'Finished; the scanner exit code signals findings.' if state == 'completed_with_findings' else 'Finished.'
    if status == 'failed':
        return {'timed_out': 'Timed out before finishing.', 'cancelled': 'Cancelled before finishing.',
                'interrupted': 'Interrupted before finishing.'}.get(state, 'The command exited with an error.')
    if status == 'running':
        return 'Queued or running.'
    if removed:
        return 'Deleted by the operator.'
    return 'Disabled in the plan.' if step.get('enabled') is False else 'Not executed.'


def coverage(plan, executions, removed=()):
    by_step = {execution.step_index: execution for execution in executions}
    items = []
    for index, step in enumerate(plan or []):
        execution, state = by_step.get(index), ''
        if execution is None:
            status = 'not_run'
        else:
            state = outcome(execution.tool_name, execution.return_code, execution.stderr, execution.state)
            status = 'covered' if state in SUCCESS else 'running' if state in ('queued', 'running') else 'failed'
        phase = step.get('phase') or 'recon'
        items.append({'step': index + 1, 'tool': step.get('tool', ''), 'phase': phase,
                      'phase_label': PHASE_LABELS.get(phase, phase), 'status': status, 'label': LABELS[status],
                      'reason': _reason(status, state, step, index in removed)})
    counts = {status: sum(item['status'] == status for item in items) for status in LABELS}
    return {'items': items, 'counts': counts, 'total': len(items),
            'note': 'Only checks that finished count as covered. A failed or skipped check says nothing about the target.'}
