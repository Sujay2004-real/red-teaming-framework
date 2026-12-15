"""Resource regressions use isolated databases and synthetic output, never scanners."""
import asyncio
from datetime import timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import event

import main
from database import Assessment, Finding, ToolExecution, utcnow
from modules import evidence, executor, framework, jobs, workspace_api
from test_workflow_reliability import workspace, create, queue


@pytest.fixture
def statements(workspace):
    _, sessions = workspace
    engine = sessions.kw['bind']
    recorded = []

    def record(connection, cursor, statement, parameters, context, executemany):
        recorded.append(statement)

    event.listen(engine, 'before_cursor_execute', record)
    yield recorded
    event.remove(engine, 'before_cursor_execute', record)


def writes(statements):
    return [sql for sql in statements if sql.lstrip().upper().startswith(('UPDATE ', 'INSERT ', 'DELETE '))]


def running(workspace):
    client, sessions = workspace
    assessment = create(client)
    identifier = queue(client, assessment)
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        row.state, row.worker_id, row.heartbeat_at = 'running', jobs.WORKER_ID, utcnow()
        db.commit()
    return identifier


def test_live_redaction_is_coalesced_until_a_public_snapshot(monkeypatch):
    redact = Mock(wraps=evidence.redact)
    monkeypatch.setattr(evidence, 'redact', redact)
    registry = executor.LiveRegistry()
    registry.start(1, 'scanner')
    for text in ('first line\n', 'password: synthetic-', 'credential', '\n'):
        registry.append(1, text)
    assert redact.call_count == 0
    assert 'synthetic-credential' in registry.snapshot(1, internal=True)['output']
    assert redact.call_count == 0
    public = registry.snapshot(1)
    assert 'synthetic-credential' not in public['output']
    assert '[REDACTED]' in public['output']
    assert redact.call_count == 1
    for _ in range(10):
        assert registry.snapshot(1) == public
    registry.append(1, 'unfinished password: another-secret')
    assert registry.snapshot(1) == public
    assert redact.call_count == 1


def test_full_live_buffer_does_not_redact_or_copy_more_output(monkeypatch):
    monkeypatch.setattr(executor, 'LIVE_BUFFER_CHARS', 32)
    redact = Mock(wraps=evidence.redact)
    monkeypatch.setattr(evidence, 'redact', redact)
    registry = executor.LiveRegistry()
    registry.start(1, 'scanner')
    registry.append(1, 'visible\n' + 'x' * 100)
    public = registry.snapshot(1)
    retained = registry.snapshot(1, internal=True)['output']
    for _ in range(10):
        registry.append(1, 'password: must-not-appear\n' * 100)
        assert registry.snapshot(1) == public
        assert registry.snapshot(1, internal=True)['output'] is retained
    assert redact.call_count == 1
    assert len(retained) == 32


def test_coalesced_redaction_preserves_credential_table_context():
    columns = ('host', 'origin', 'service', 'public', 'private', 'realm', 'private_type')
    widths = (20, 20, 16, 16, 32, 16, 16)

    def table_line(values):
        return ''.join(value.ljust(width) for value, width in zip(values, widths)) + '\n'

    registry = executor.LiveRegistry()
    registry.start(1, 'scanner')
    header = table_line(columns)
    registry.append(1, header)
    assert registry.snapshot(1)['output'] == header
    secret = 'Synthetic-Table-Secret-47!'
    row = table_line(('lab.test', 'lab.test', 'ssh', 'admin', secret, '', 'password'))
    for char in row:
        registry.append(1, char)
        public = registry.snapshot(1)['output']
        assert secret not in public
        if char != '\n':
            assert public == header
    assert '[REDACTED]' in registry.snapshot(1)['output']


def test_metadata_updates_do_not_open_or_reseal_evidence(workspace, monkeypatch):
    client, sessions = workspace
    identifier = queue(client, create(client))
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        ciphertext, digest = row.raw_encrypted, row.evidence_sha256
        monkeypatch.setattr(evidence, 'unseal', Mock(side_effect=AssertionError('unnecessary decryption')))
        monkeypatch.setattr(evidence, 'seal', Mock(side_effect=AssertionError('unnecessary encryption')))
        monkeypatch.setattr(evidence, 'known_secrets', Mock(side_effect=AssertionError('unnecessary secret lookup')))
        row.heartbeat_at = utcnow()
        row.cancel_requested = True
        db.commit()
        assert row.raw_encrypted == ciphertext
        assert row.evidence_sha256 == digest


def test_live_only_write_still_redacts_without_reopening_original(workspace, monkeypatch):
    client, sessions = workspace
    identifier = queue(client, create(client))
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        ciphertext = row.raw_encrypted
        monkeypatch.setattr(evidence, 'unseal', Mock(side_effect=AssertionError('unnecessary decryption')))
        monkeypatch.setattr(evidence, 'seal', Mock(side_effect=AssertionError('unnecessary encryption')))
        row.live_output = 'password: Synthetic-Live-Secret\n'
        db.commit()
        assert 'Synthetic-Live-Secret' not in row.live_output
        assert '[REDACTED]' in row.live_output
        assert row.raw_encrypted == ciphertext


def test_execution_protection_reuses_unchanged_ciphertext(workspace, monkeypatch):
    client, sessions = workspace
    identifier = queue(client, create(client))
    seal = Mock(wraps=evidence.seal)
    monkeypatch.setattr(evidence, 'seal', seal)
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        ciphertext, digest = row.raw_encrypted, row.evidence_sha256
        evidence.protect_execution(row)
        evidence.protect_execution(row)
        db.flush()
        assert seal.call_count == 0
        assert (row.raw_encrypted, row.evidence_sha256) == (ciphertext, digest)
        row.stdout = 'password: Synthetic-New-Secret\n'
        evidence.protect_execution(row)
        evidence.protect_execution(row)
        db.flush()
        assert seal.call_count == 1
        assert evidence.original(row)['stdout'] == 'password: Synthetic-New-Secret\n'
        assert 'Synthetic-New-Secret' not in row.stdout


def test_new_known_secret_changes_projection_not_original(workspace, monkeypatch):
    client, sessions = workspace
    identifier = queue(client, create(client))
    secret = 'unlabelled-synthetic-value'
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        row.stdout = f'Observed {secret}\n'
        db.commit()
        ciphertext, digest = row.raw_encrypted, row.evidence_sha256
        seal = Mock(wraps=evidence.seal)
        monkeypatch.setattr(evidence, 'seal', seal)
        evidence.protect_execution(row, {secret})
        db.flush()
        assert secret not in row.stdout
        assert (row.raw_encrypted, row.evidence_sha256) == (ciphertext, digest)
        assert evidence.original(row)['stdout'] == f'Observed {secret}\n'
        assert seal.call_count == 0


def test_idle_execution_ticks_are_small_read_only_checks(workspace, statements):
    identifier = running(workspace)
    progress = jobs.ExecutionProgress()
    executor.live_registry.start(identifier, 'scanner')
    statements.clear()
    try:
        for _ in range(5):
            assert jobs._tick(workspace[1], identifier, progress) is False
        assert not writes(statements)
        assert all('raw_encrypted' not in sql and 'stdout' not in sql and 'live_output' not in sql for sql in statements)
    finally:
        executor.live_registry.finish(identifier)


def test_heartbeat_tick_keeps_ciphertext_and_renews_only_when_due(workspace, statements):
    identifier = running(workspace)
    _, sessions = workspace
    with sessions() as db:
        row = db.get(ToolExecution, identifier)
        row.heartbeat_at = utcnow() - timedelta(seconds=jobs.HEARTBEAT_INTERVAL_SECONDS + 1)
        db.commit()
        ciphertext = row.raw_encrypted
    statements.clear()
    assert jobs._tick(sessions, identifier, jobs.ExecutionProgress()) is False
    assert sum('UPDATE tool_executions' in sql for sql in statements) == 1
    assert all('raw_encrypted' not in sql and 'stdout' not in sql for sql in statements)
    with sessions() as db:
        assert db.get(ToolExecution, identifier).raw_encrypted == ciphertext


def test_cancellation_is_checked_even_when_output_flush_is_deferred(workspace, statements):
    identifier = running(workspace)
    _, sessions = workspace
    with sessions() as db:
        db.get(ToolExecution, identifier).cancel_requested = True
        db.commit()
    progress = jobs.ExecutionProgress(next_output_at=float('inf'))
    statements.clear()
    assert jobs._tick(sessions, identifier, progress) is True
    assert not writes(statements)


def test_tick_cannot_publish_after_losing_ownership(workspace, monkeypatch):
    identifier = running(workspace)
    _, sessions = workspace

    def lose_ownership(execution_id):
        with sessions() as db:
            row = db.get(ToolExecution, execution_id)
            row.state, row.worker_id = 'interrupted', 'another-worker'
            row.live_output, row.output_cursor = 'authoritative output', 20
            db.commit()
        return {'output': 'late output\n', 'cursor': 12}

    monkeypatch.setattr(executor.live_registry, 'snapshot', lose_ownership)
    assert jobs._tick(sessions, identifier, jobs.ExecutionProgress()) is True
    with sessions() as db:
        assert db.get(ToolExecution, identifier).live_output == 'authoritative output'


def test_queue_checks_without_maintenance_do_not_write(workspace, statements):
    client, sessions = workspace
    identifier = queue(client, create(client))
    statements.clear()
    assert jobs.pending_jobs(sessions, 2, maintenance=False) == [identifier]
    assert not writes(statements)
    assert all('raw_encrypted' not in sql and 'stdout' not in sql for sql in statements)


def test_idle_poll_backoff_is_bounded_and_maintenance_is_separate(monkeypatch):
    clock = [0.0]
    sleeps, maintenance_calls = [], []
    monkeypatch.delenv('WORKER_HEARTBEAT_FILE', raising=False)
    monkeypatch.setattr(jobs.time, 'monotonic', lambda: clock[0])

    def pending(sessions, capacity, *, maintenance=True, prune=True):
        maintenance_calls.append(maintenance)
        return []

    async def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds
        if len(sleeps) == 5:
            raise asyncio.CancelledError

    monkeypatch.setattr(jobs, 'pending_jobs', pending)
    monkeypatch.setattr(jobs.asyncio, 'sleep', sleep)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(jobs.JobRunner().poll())
    assert sleeps[0] < sleeps[1]
    assert max(sleeps) == jobs.IDLE_POLL_MAX_SECONDS
    assert maintenance_calls[0] is True
    assert sum(maintenance_calls) < len(maintenance_calls)


def test_summary_and_live_reads_do_not_select_encrypted_transcripts(workspace, statements):
    client, sessions = workspace
    assessment = create(client)
    with sessions() as db:
        row = ToolExecution(assessment_id=assessment['id'], step_index=0, tool_name='curl',
                            command='curl -I http://lab.test', stdout='HTTP/1.1 200 OK\n',
                            return_code=0, state='completed')
        db.add(row)
        db.add(Finding(assessment_id=assessment['id'], fingerprint='example', title='Example',
                       description='Large description', evidence='Large evidence', source_tools=['curl']))
        db.commit()
        identifier = row.id
    for suffix in ('/snapshot', '/findings', f'/executions/{identifier}/live', f'/executions/{identifier}/attempts', '/reports'):
        statements.clear()
        response = client.get(f"/assessments/{assessment['id']}" + suffix)
        assert response.status_code == 200, response.text
        selects = [sql.split('FROM', 1)[0] for sql in statements if sql.lstrip().upper().startswith('SELECT ')]
        assert all('raw_encrypted' not in sql for sql in selects)
        if suffix == '/findings':
            assert all('findings.description' not in sql and 'findings.evidence' not in sql for sql in selects)
    statements.clear()
    assert client.get('/catalog/assessments').status_code == 200
    selects = [sql.split('FROM', 1)[0] for sql in statements if sql.lstrip().upper().startswith('SELECT ')]
    assert all('assessments.plan' not in sql.replace('assessments.plan_version', '') for sql in selects)


def test_findings_list_uses_one_aggregate_and_skips_review_reads_for_empty_pages(workspace, statements):
    client, sessions = workspace
    assessment = create(client)
    with sessions() as db:
        db.add(Finding(assessment_id=assessment['id'], fingerprint='example', title='Example', severity='Low'))
        db.commit()
    path = f"/assessments/{assessment['id']}/findings"

    statements.clear()
    response = client.get(path)
    assert response.status_code == 200, response.text
    reads = [' '.join(sql.split()) for sql in statements]
    findings_reads = [sql for sql in reads if 'FROM findings ' in sql]
    assert len(findings_reads) == 2  # Grouped counts and page rows, no separate total.
    assert sum('GROUP BY findings.severity' in sql for sql in findings_reads) == 1
    review_read, = [sql for sql in reads if 'FROM finding_reviews ' in sql]
    assert all(f'finding_reviews.{field}' not in review_read
               for field in ('due_date', 'justification', 'comments', 'retest_evidence', 'updated_at'))

    statements.clear()
    response = client.get(path, params={'offset': 1})
    assert response.status_code == 200, response.text
    assert response.json() == {'items': [], 'total': 1, 'severity_counts': {'Low': 1}, 'offset': 1, 'limit': 30}
    assert not any('finding_reviews' in sql for sql in statements)

    response = client.get(path, params={'severity': 'Critical'})
    assert response.status_code == 200, response.text
    assert response.json() == {'items': [], 'total': 0, 'severity_counts': {}, 'offset': 0, 'limit': 30}


def test_scenario_snapshot_reuses_its_objective_evaluation(workspace, monkeypatch):
    from test_framework import create as create_scenario
    client, _ = workspace
    assessment = create_scenario(client)
    evaluate = Mock(wraps=workspace_api.objective_result)
    monkeypatch.setattr(workspace_api, 'objective_result', evaluate)
    monkeypatch.setattr(framework, 'objective_result', Mock(side_effect=AssertionError('duplicate objective evaluation')))
    response = client.get(f"/assessments/{assessment['id']}/snapshot")
    assert response.status_code == 200, response.text
    assert evaluate.call_count == 1
    assert response.json()['framework']['nodes'][0]['objective']['status'] == 'pending'


def test_forced_live_flush_protects_changed_output_without_resealing(workspace, statements):
    identifier = running(workspace)
    _, sessions = workspace
    with sessions() as db:
        ciphertext = db.get(ToolExecution, identifier).raw_encrypted
    progress = jobs.ExecutionProgress(next_output_at=float('inf'))
    executor.live_registry.start(identifier, 'scanner')
    executor.live_registry.append(identifier, 'password: Synthetic-Worker-Secret\n')
    statements.clear()
    try:
        assert jobs._tick(sessions, identifier, progress, force=True) is False
        assert jobs._tick(sessions, identifier, progress, force=True) is False
        assert sum('UPDATE tool_executions' in sql for sql in statements) == 1
        assert all('raw_encrypted' not in sql for sql in statements)
        with sessions() as db:
            row = db.get(ToolExecution, identifier)
            assert 'Synthetic-Worker-Secret' not in row.live_output
            assert '[REDACTED]' in row.live_output
            assert row.output_cursor == len(row.live_output)
            assert row.raw_encrypted == ciphertext
    finally:
        executor.live_registry.finish(identifier)


def test_objective_queries_ignore_irrelevant_encrypted_scanner_output(workspace):
    client, sessions = workspace
    assessment = create(client)
    with sessions() as db:
        row = db.get(Assessment, assessment['id'])
        row.engagement_brief = {'success_criteria': [{'kind': 'http_response', 'endpoint': 'http://lab.test/'}]}
        row.analyzed_phases = ['recon']
        db.add(ToolExecution(assessment_id=row.id, step_index=0, tool_name='curl',
                            command='curl -I http://lab.test/', stdout='HTTP/1.1 200 OK\n',
                            return_code=0, state='completed', approved_by_user=True))
        unrelated = ToolExecution(assessment_id=row.id, step_index=1, tool_name='nmap',
                                  command='nmap lab.test', stdout='Nmap scan report for lab.test\n',
                                  return_code=0, state='completed')
        db.add(unrelated)
        db.commit()
        # Corrupt only an irrelevant original in this isolated fixture. Public
        # summaries and curl objectives must not load/decrypt it; reveals must.
        db.query(ToolExecution).filter_by(id=unrelated.id).update(
            {'raw_encrypted': 'enc:v1:synthetic-unreadable-original'}, synchronize_session=False)
        db.commit()
        unrelated_id = unrelated.id
    prefix = f"/assessments/{assessment['id']}"
    response = client.get(prefix + '/snapshot')
    assert response.status_code == 200, response.text
    assert response.json()['objective_result']['status'] == 'achieved'
    assert client.post(prefix + f'/executions/{unrelated_id}/evidence/reveal').status_code == 409
