"""Coverage counts only checks that finished; everything else is a gap."""
from types import SimpleNamespace

from modules.coverage import coverage
from test_workflow_reliability import workspace, create  # noqa: F401

PLAN = [{'tool': tool, 'phase': 'recon'} for tool in ('curl', 'nmap', 'nuclei', 'zap-baseline.py', 'dig', 'whatweb')]


def run(index, tool, code, state='completed'):
    return SimpleNamespace(step_index=index, tool_name=tool, return_code=code, stderr='', state=state)


def test_failures_and_unrun_steps_are_gaps():
    plan = [*PLAN, {'tool': 'sslscan', 'enabled': False}]
    result = coverage(plan, [run(0, 'curl', 0), run(1, 'nmap', 1), run(2, 'nuclei', -1, 'timed_out'),
                             run(3, 'zap-baseline.py', 2)], removed={4})
    assert [item['status'] for item in result['items']] == [
        'covered', 'failed', 'failed', 'covered', 'not_run', 'not_run', 'not_run']
    assert result['counts'] == {'covered': 2, 'failed': 2, 'running': 0, 'not_run': 3}
    assert result['items'][2]['reason'] == 'Timed out before finishing.'
    assert result['items'][4]['reason'] == 'Deleted by the operator.'
    assert result['items'][6]['reason'] == 'Disabled in the plan.'


def test_empty_plan():
    assert coverage(None, [])['total'] == 0


def test_endpoint(workspace):  # noqa: F811
    client, _ = workspace
    assessment = create(client)
    result = client.get(f"/assessments/{assessment['id']}/coverage")
    assert result.status_code == 200
    assert result.json()['total'] == len(assessment['plan']) == result.json()['counts']['not_run']
    assert client.get('/assessments/9999/coverage').status_code == 404
