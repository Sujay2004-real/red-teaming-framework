"""Explanations must preserve evidence scope and never invent verification."""
from unittest.mock import AsyncMock, patch

import pytest

from modules.explanations import (
    command_parts, describe_line, explain_execution, explain_finding, explain_plan,
    highlight_segments, transcript_segments,
)
from modules.exploitation_examples import exploitation_example
from modules.planner import planner_agent
from modules.reporter import reporter
from test_api_workflow import client, create_assessment


@pytest.mark.parametrize('tool,line,kind,qualification', [
    ('nmap', '445/tcp filtered microsoft-ds', 'service', 'Filtering'),
    ('nmap', '80/tcp open http nginx 1.20', 'service', 'fingerprint'),
    ('curl', 'HTTP/1.1 200 OK', 'http_status', 'does not prove'),
    ('curl', 'curl: (7) Failed to connect', 'error', 'incomplete coverage'),
    ('nuclei', '[cve-example] [http] [critical] https://lab.test/', 'template_match', 'not proof'),
    ('zap-baseline.py', 'PASS: SQL Injection [40018]', 'passive_rule', 'this rule'),
    ('zap-baseline.py', 'WARN-NEW: CSP Header Not Set [10038] x 3', 'passive_rule', 'not evidence'),
    ('sqlmap', "GET parameter 'id' is 'AND boolean-based blind' injectable", 'verification', 'matching endpoint'),
    ('sqlmap', '[INFO] testing boolean-based blind injection', 'progress', 'not an injection confirmation'),
    ('sqlmap', 'banner: example-database', 'metadata', 'banner alone'),
    ('msfconsole', '[+] 192.0.2.1:22 - SSH server version: test', 'module_result', 'does not prove'),
    ('msfconsole', 'Exploit completed, but no session was created.', 'negative_result', 'neither proves'),
    ('nxc', 'SMB lab [ + ] Pwn3d!', 'privilege', 'not establish domain-wide'),
])
def test_line_meaning_keeps_observations_distinct_from_compromise(tool, line, kind, qualification):
    result = describe_line(tool, line)
    assert result['kind'] == kind
    assert qualification.lower() in (result['meaning'] + ' ' + result['limitation']).lower()


def test_successful_exit_with_no_output_is_not_a_clean_verdict():
    explanation = explain_execution({'tool': 'nuclei', 'return_code': 0, 'stdout': '', 'stderr': ''})
    assert explanation['state'] == 'completed'
    assert 'Silence alone' in explanation['empty_output']
    assert 'templates' in explanation['limitation']


def test_failed_and_zap_alert_exit_codes_are_explained_differently():
    failed = explain_execution({'tool': 'curl', 'return_code': 7, 'stdout': 'HTTP/1.1 200 OK', 'stderr': 'connection refused'})
    assert failed['state'] == 'failed'
    assert 'partial evidence' in failed['summary']
    alerted = explain_execution({'tool': 'zap-baseline.py', 'return_code': 2, 'stdout': 'WARN-NEW: Cookie [123] x 1'})
    assert alerted['state'] == 'completed_with_findings'
    assert 'not startup failures' in alerted['summary']


def test_paging_accounts_for_every_line_and_both_streams():
    execution = {'tool': 'custom-tool', 'return_code': 0,
                 'stdout': '\n'.join(f'unknown {i}' for i in range(123)), 'stderr': 'warning one\nwarning two'}
    pages = [explain_execution(execution, offset=offset, limit=60) for offset in (0, 60, 120)]
    lines = [line for page in pages for line in page['lines']]
    assert pages[0]['total_lines'] == 125
    assert len(lines) == 125
    assert len({(line['stream'], line['line_number']) for line in lines}) == 125
    assert pages[0]['has_more'] and not pages[-1]['has_more']
    assert lines[-1]['stream'] == 'stderr'
    assert lines[0]['kind'] == 'uninterpreted'
    assert 'no recognized evidence format' in lines[0]['meaning']


def test_http_body_text_is_not_misread_as_a_response_header():
    result = explain_execution({'tool': 'curl', 'return_code': 0,
                                'stdout': 'HTTP/1.1 200 OK\nServer: example\n\nServer: attacker supplied body'})
    assert result['lines'][1]['kind'] == 'http_header'
    assert result['lines'][3]['kind'] == 'uninterpreted'


def test_cookie_attributes_and_banner_fields_are_explained_without_claiming_theft():
    result = describe_line('curl', 'Set-Cookie: session=<redacted>; HttpOnly; SameSite=Lax', headers=True)
    attributes = {field['name']: field['value'] for field in result['fields']}
    assert attributes == {'Cookie': 'session', 'HttpOnly': 'present', 'Secure': 'absent', 'SameSite': 'Lax'}
    assert 'before it implies session compromise' in result['limitation']


def test_tool_specific_arguments_and_bundles_are_not_confused():
    ports = command_parts('nmap', 'nmap -p 22 lab.test')
    parameter = command_parts('sqlmap', 'sqlmap -p id -u http://lab.test/?id=1')
    credential = command_parts('nxc', 'nxc smb lab.test -p $$loot:1$$')
    assert 'port list' in ports[1]['meaning']
    assert 'parameter' in parameter[1]['meaning']
    assert 'credential' in credential[-2]['meaning']
    combined = command_parts('curl', 'curl -sSI http://lab.test')
    assert '-s:' in combined[1]['meaning'] and '-S:' in combined[1]['meaning'] and '-I:' in combined[1]['meaning']
    unknown = command_parts('curl', 'curl --made-up-flag http://lab.test')
    assert unknown[1]['known'] is False


def test_default_and_subnet_plans_have_specific_step_explanations():
    for target in ('lab.test:8080', '192.0.2.0/28'):
        plan = planner_agent.default_plan(target)
        explanations = explain_plan(plan)
        assert len(explanations) == len(plan)
        for explanation in explanations:
            assert explanation['purpose'] != 'Run the operator-specified check.'
            assert explanation['why'] and explanation['expected_output'] and explanation['next_step']
            assert all(part['known'] for part in explanation['command_parts']), explanation
    assert 'does not scan service ports' in explain_plan(planner_agent.default_plan('192.0.2.0/28'))[0]['expected_output']


def test_receipts_preserve_attempts_failures_and_derived_absence():
    finding = {'title': 'Exposed SSH service', 'source_tools': ['nmap'], 'evidence': '22/tcp open ssh', 'verification': ''}
    executions = [{'id': 9, 'tool_name': 'nmap', 'attempt': 1, 'stdout': '22/tcp open ssh', 'return_code': 1},
                  {'id': 9, 'tool_name': 'nmap', 'attempt': 2, 'stdout': '22/tcp open ssh', 'return_code': 0, 'evidence_sha256': 'a' * 64},
                  {'id': 10, 'tool_name': 'curl', 'stdout': '22/tcp open ssh', 'return_code': 0}]
    result = explain_finding(finding, executions)
    receipts = result['evidence'][0]['sources']
    assert [(item['execution_id'], item['attempt']) for item in receipts] == [(9, 1), (9, 2)]
    assert not receipts[0]['supports_completed_check']
    assert receipts[1]['supports_completed_check']
    assert 'No independent verification' in result['verification_meaning']
    assert 'illustrative' in result['attack_example']['evidence_link']
    derived = explain_finding({'source_tools': ['curl'], 'evidence': 'HTTP 200 response headers received: server — content-security-policy absent.'}, [])
    assert derived['evidence'][0]['kind'] == 'configuration'
    assert not derived['evidence'][0]['sources']
    assert 'derived' in derived['evidence'][0]['source_note']


def test_attack_example_does_not_promote_a_missing_defense_to_a_working_exploit():
    example = exploitation_example({'title': 'Missing Content-Security-Policy header', 'endpoint': 'http://lab.test'})
    assert 'working injection point' in example['preconditions']
    assert 'illustrative' in example['evidence_link']
    assert len(example['attack_steps']) == 3


def test_draft_explanation_preview_is_read_only_and_authenticated(client):
    assessment = create_assessment(client)
    aid = assessment['id']
    with patch('main.executor.execute_command') as execute:
        preview = client.post(f'/assessments/{aid}/plan/explanations', json={'plan': [
            {'tool': 'curl', 'command': 'curl -sSI http://juice-shop:3000', 'reason': 'Inspect response headers'}]})
    assert preview.status_code == 200, preview.text
    execute.assert_not_called()
    saved = client.get(f'/assessments/{aid}/snapshot').json()
    assert saved['plan'] == assessment['plan']
    assert saved['plan_version'] == assessment['plan_version']
    assert saved['plan_explanations'][0]['tool'] == 'nmap'
    assert preview.json()['explanations'][0]['tool'] == 'curl'
    assert client.post(f'/assessments/{aid}/plan/explanations', json={'plan': assessment['plan']}, headers={'X-API-Key': 'invalid'}).status_code == 401
    invalid = client.post(f'/assessments/{aid}/plan/explanations', json={'plan': [{'tool': 'curl', 'command': 'x' * 4001}]})
    assert invalid.status_code == 422


def test_execution_details_findings_and_paged_explanations_are_connected(client):
    aid = create_assessment(client)['id']
    output = 'Nmap scan report for juice-shop\n3000/tcp open http ExampleServer\n' + '\n'.join(f'progress {i}' for i in range(65))
    with patch('main.schedule_auto_recommendations'), patch('main.executor.execute_command', new=AsyncMock(return_value={
            'stdout': output, 'stderr': '', 'return_code': 0, 'duration_ms': 5})):
        execution = client.post(f'/assessments/{aid}/execute', json={'step_index': 0, 'approved': True}).json()
        client.post(f'/assessments/{aid}/execute', json={'step_index': 1, 'approved': True})
    eid = execution['execution_id'] if 'execution_id' in execution else execution['id']
    details = client.get(f'/assessments/{aid}/executions/{eid}/evidence').json()
    assert details['explanation']['total_lines'] == 67
    second = client.get(f'/assessments/{aid}/executions/{eid}/explanation?offset=60&limit=60&attempt=1')
    assert second.status_code == 200, second.text
    assert second.json()['lines'][0]['line_number'] == 61
    assert client.get(f'/assessments/{aid}/executions/{eid}/explanation?attempt=999').status_code == 404
    assert client.post(f'/assessments/{aid}/analyze').status_code == 200
    items = client.get(f'/assessments/{aid}/findings').json()['items']
    finding = client.get(f'/assessments/{aid}/findings/{items[0]["id"]}').json()
    receipt = finding['explanation']['evidence'][0]['sources'][0]
    assert receipt['execution_id'] == eid and receipt['line_number'] == 2
    assert receipt['evidence_sha256']


def test_report_keeps_all_output_without_line_by_line_text_and_escapes_it(tmp_path):
    destination = tmp_path / 'report.html'
    untrusted = '<script>alert("evidence")</script>'
    execution = {'id': 1, 'tool_name': 'curl', 'command': 'curl -I http://lab.test', 'return_code': 0,
                 'stdout': 'HTTP/1.1 200 OK\n\n' + '\n'.join(f'line {i}' for i in range(65)) + '\n' + untrusted,
                 'stderr': 'diagnostic tail', 'step_index': 0}
    reporter.generate_html_report('lab.test', 'Review', [], [execution], str(destination),
                                  plan=[{'tool': 'curl', 'command': execution['command'], 'reason': 'Inspect headers'}])
    html = destination.read_text(encoding='utf-8')
    assert 'Plan: why each step is taken' in html
    assert 'Why this check:' in html and 'Command argument meanings' in html
    # The app pages the per-line explanations; the report keeps the raw output.
    assert 'What each output line means' not in html
    assert all(f'line {i}\n' in html for i in range(65)) and 'diagnostic tail' in html
    assert untrusted not in html and '&lt;script&gt;' in html


def test_highlights_use_literal_support_and_do_not_invent_absent_attributes():
    line = '  TLSv1.0   enabled  '
    result = describe_line('sslscan', line)
    assert result['highlights'] == ['TLSv1.0   enabled']
    assert 'accepted' in result['meaning']
    cookie = 'set-cookie: session=<redacted>; HttpOnly; SameSite=Lax'
    result = describe_line('curl', cookie, headers=True)
    assert all(value in cookie for value in result['highlights'])
    assert 'Secure' not in result['highlights']
    assert next(field for field in result['fields'] if field['name'] == 'Secure')['value'] == 'absent'
    assert describe_line('custom-tool', 'attacker says this proves compromise')['highlights'] == []


def test_highlights_include_late_results_and_both_streams_without_changing_capture():
    output = '\n'.join(['[INFO] waiting'] * 65 + ['\x1b[32mTLSv1.0\x1b[0m enabled'])
    execution = {'tool': 'sslscan', 'return_code': 1, 'stdout': output, 'stderr': 'connection refused'}
    result = explain_execution(execution)
    assert result['output_highlights'][0]['line_number'] == 66
    assert result['output_highlights'][1]['stream'] == 'stderr'
    assert result['observations'][0]['meaning'].startswith('The server accepted')
    assert result['state'] == 'failed' and 'partial evidence' in result['summary']
    rendered = transcript_segments(output, result['output_highlights'])
    assert ''.join(part['text'] for part in rendered) == output.replace('\x1b[32m', '').replace('\x1b[0m', '')
    assert [part['text'] for part in rendered if part['highlighted']] == ['TLSv1.0 enabled']
    assert execution['stdout'] == output


def test_overlapping_highlights_preserve_unicode_whitespace_and_repeated_text():
    text = '🧪  TLSv1.0 enabled\r\nTLSv1.0 enabled\n'
    parts = highlight_segments(text, ['TLSv1.0', 'TLSv1.0 enabled', 'not present', ''])
    assert ''.join(part['text'] for part in parts) == text
    assert [part['text'] for part in parts if part['highlighted']] == ['TLSv1.0 enabled'] * 2


def test_finding_and_report_highlight_receipts_with_explanations_and_attack_example(tmp_path):
    evidence = 'WARN-NEW: Content Security Policy (CSP) Header Not Set [10038] x 2'
    finding = {'title': 'Content Security Policy (CSP) Header Not Set', 'severity': 'Medium',
               'endpoint': 'https://lab.test/', 'evidence': evidence, 'source_tools': ['zap-baseline.py']}
    execution = {'id': 4, 'attempt': 2, 'tool_name': 'zap-baseline.py', 'command': 'zap-baseline.py -t https://lab.test/',
                 'return_code': 2, 'stdout': evidence, 'stderr': '', 'evidence_sha256': 'original-digest'}
    explained = explain_finding(finding, [execution])
    assert explained['evidence'][0]['highlights'] == [evidence]
    assert explained['evidence'][0]['sources'][0]['attempt'] == 2
    assert 'separate HTML injection' in explained['attack_example']['example']
    hostile = {**finding, 'evidence': 'WARN-NEW: <script>alert(1)</script> [10038] x 2'}
    destination = tmp_path / 'highlighted-report.html'
    reporter.generate_html_report('lab.test', 'Review', [finding, hostile], [execution], str(destination))
    html = destination.read_text(encoding='utf-8')
    assert f'<mark class="evidence-highlight">{evidence}</mark>' in html
    assert 'ZAP rule 10038' in html and 'How this could be exploited:' in html
    assert 'separate HTML injection' in html and 'attempt 2' in html
    assert '<script>' not in html and '&lt;script&gt;' in html
