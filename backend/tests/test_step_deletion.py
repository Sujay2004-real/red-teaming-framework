from unittest.mock import AsyncMock

import pytest

import main
from database import Assessment, FrameworkEvent, ToolExecution
from modules import framework
from test_workflow_reliability import workspace


def create(client, count=2):
    target = client.post('/targets/', json={'name': 'Lab', 'scope_domain_ip': 'lab.test'}).json()
    response = client.post('/assessments/', json={'target_id': target['id'], 'objective': 'Inspect',
        'plan': [{'tool': 'curl', 'command': f'curl -I http://lab.test/check{index}'} for index in range(count)]})
    assert response.status_code == 200, response.text
    return response.json()


def delete(client, aid, index, version=1):
    return client.request('DELETE', f'/assessments/{aid}/steps/{index}', json={'plan_version': version})


def execute(client, monkeypatch, aid, index, code=0):
    monkeypatch.setattr(main.executor, 'execute_command', AsyncMock(return_value={
        'stdout': 'HTTP/1.1 200 OK\r\nServer: example\r\n' if not code else '',
        'stderr': 'Tool unavailable' if code else '', 'return_code': code, 'duration_ms': 1}))
    response = client.post(f'/assessments/{aid}/execute', json={'step_index': index, 'approved': True})
    assert response.status_code == 200, response.text
    return response.json()


def test_delete_unexecuted_step_before_recorded_step_preserves_positions_and_progress(workspace, monkeypatch):
    client, sessions = workspace
    assessment = create(client)
    aid = assessment['id']
    recorded = execute(client, monkeypatch, aid, 1)
    assert client.post(f'/assessments/{aid}/analyze').status_code == 409
    removed = delete(client, aid, 0)
    assert removed.status_code == 200, removed.text
    assert removed.json()['plan'] == assessment['plan']
    assert removed.json()['plan_version'] == 2
    assert removed.json()['status'] == 'ready_for_analysis'
    with sessions() as db:
        execution = db.get(ToolExecution, recorded['execution_id'])
        assert execution.step_index == 1
        assert execution.command == assessment['plan'][1]['command']
        assert db.query(FrameworkEvent).filter_by(assessment_id=aid, kind='step_deleted').count() == 1
    assert client.post(f'/assessments/{aid}/execute', json={'step_index': 0, 'approved': True}).status_code == 409
    assert client.post(f'/assessments/{aid}/analyze').status_code == 200


def test_delete_failed_only_step_retains_evidence_and_reports_failure(workspace, monkeypatch):
    client, sessions = workspace
    assessment = create(client, 1)
    aid = assessment['id']
    recorded = execute(client, monkeypatch, aid, 0, code=127)
    assert delete(client, aid, 0).status_code == 200
    analyzed = client.post(f'/assessments/{aid}/analyze')
    assert analyzed.status_code == 200, analyzed.text
    assert analyzed.json()['failed_steps'] == [0]
    with sessions() as db:
        execution = db.get(ToolExecution, recorded['execution_id'])
        assert execution.return_code == 127
        assert execution.stderr == 'Tool unavailable'
        assert db.get(Assessment, aid).analysis_metadata['deleted_steps'] == [0]
    report = client.post(f'/assessments/{aid}/report')
    assert report.status_code == 200, report.text
    html = client.get(report.json()['download_url']).text
    assert 'Deleted plan steps' in html
    assert 'Tool unavailable' in html
    assert 'exit 127' in html


def test_delete_every_unexecuted_step_allows_honest_empty_analysis(workspace, monkeypatch):
    client, sessions = workspace
    assessment = create(client)
    aid = assessment['id']
    assert delete(client, aid, 0).status_code == 200
    assert client.post(f'/assessments/{aid}/analyze').status_code == 409
    assert delete(client, aid, 1, version=2).status_code == 200
    analyze = AsyncMock(side_effect=AssertionError('No evidence should be sent to the provider'))
    monkeypatch.setattr(main.analyzer_agent, 'analyze_results', analyze)
    response = client.post(f'/assessments/{aid}/analyze')
    assert response.status_code == 200, response.text
    assert response.json()['findings_count'] == 0
    assert response.json()['current_phase'] == 'vuln_analysis'
    assert not analyze.called
    with sessions() as db:
        assert db.query(ToolExecution).filter_by(assessment_id=aid).count() == 0
        assert db.get(Assessment, aid).analysis_metadata['execution_ids'] == []
    report = client.post(f'/assessments/{aid}/report')
    assert report.status_code == 200, report.text
    html = client.get(report.json()['download_url']).text
    assert 'Not executed' in html
    assert 'Unexecuted steps provide no assessment coverage' in html


@pytest.mark.parametrize('condition', ['stale', 'running', 'successful', 'analyzed', 'stopped'])
def test_deletion_rejects_stale_or_unavailable_work_without_changing_plan(workspace, monkeypatch, condition):
    client, sessions = workspace
    assessment = create(client)
    aid = assessment['id']
    if condition == 'successful':
        execute(client, monkeypatch, aid, 0)
    elif condition == 'running':
        assert client.post(f'/assessments/{aid}/execute', json={'step_index': 0, 'approved': True, 'background': True}).status_code == 202
    elif condition in ('analyzed', 'stopped'):
        with sessions() as db:
            row = db.get(Assessment, aid)
            if condition == 'analyzed':
                row.analyzed_phases = ['recon']
            else:
                row.framework_state = {'control': 'stopped'}
            db.commit()
    response = delete(client, aid, 0, version=2 if condition == 'stale' else 1)
    assert response.status_code == 409, response.text
    with sessions() as db:
        row = db.get(Assessment, aid)
        assert row.plan == assessment['plan']
        assert not framework.removed_indices(row)


def test_saved_plan_cannot_shift_a_deleted_step(workspace):
    client, _ = workspace
    assessment = create(client)
    aid = assessment['id']
    assert delete(client, aid, 0).status_code == 200
    response = client.put(f'/assessments/{aid}/plan', json={'plan': assessment['plan'][1:], 'plan_version': 2})
    assert response.status_code == 409
    appended = assessment['plan'] + [{'tool': 'curl', 'command': 'curl -I http://lab.test/extra'}]
    assert client.put(f'/assessments/{aid}/plan', json={'plan': appended, 'plan_version': 2}).status_code == 200


def test_scenario_deletion_keeps_digest_and_skips_dependent_work(workspace):
    client, sessions = workspace
    target = client.post('/targets/', json={'name': 'Lab', 'scope_domain_ip': 'http://lab.test'}).json()
    assessment = client.post('/framework/assessments', json={'scenario_id': 'web-baseline', 'version': '1.0.0',
        'target_id': target['id'], 'bindings': {'url': 'http://lab.test'}}).json()
    aid = assessment['id']
    assert delete(client, aid, 0).status_code == 200
    with sessions() as db:
        row = db.get(Assessment, aid)
        assert row.plan == assessment['plan']
        nodes = framework.node_states(db, row)
        assert nodes[0]['status'] == 'skipped'
        assert nodes[1]['status'] == 'skipped'
    response = client.post(f'/assessments/{aid}/execute', json={'step_index': 1, 'approved': True})
    assert response.status_code == 409
    analyzed = client.post(f'/assessments/{aid}/analyze')
    assert analyzed.status_code == 200, analyzed.text
