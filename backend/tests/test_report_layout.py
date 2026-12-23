"""The client-facing layout: summary first, raw output last, fixes tracked."""
from modules.reporter import reporter


def finding(**extra):
    return {'title': 'Missing Content-Security-Policy header', 'description': 'No policy.', 'severity': 'Medium',
            'evidence': 'HTTP/1.1 200 OK', 'remediation': 'Add the header.', 'risk_score': 48, 'priority_score': 60,
            'confidence_score': 90, 'endpoint': 'http://lab.test/', 'parameter': '', 'exploitability': 3, 'impact': 4,
            'exposure': 4, 'source_tools': ['curl'], 'verification': '', 'exploit_evidence': '', 'verified_by': [], **extra}


EXECUTION = {'id': 1, 'step_index': 0, 'tool_name': 'curl', 'command': 'curl -sSI http://lab.test/',
             'stdout': 'HTTP/1.1 200 OK\n', 'stderr': '', 'return_code': 0, 'state': 'completed', 'attempt': 1,
             'duration_ms': 5, 'evidence_sha256': 'a' * 64}


def render(tmp_path, findings):
    path = tmp_path / 'report.html'
    reporter.generate_html_report('lab.test', 'Review the lab', findings, [EXECUTION], str(path))
    return path.read_text(encoding='utf-8')


def test_summary_leads_and_raw_output_is_an_appendix(tmp_path):
    html = render(tmp_path, [finding()])
    headings = ['<h2>Executive summary</h2>', 'Fix these first', '<h2>Prioritized findings</h2>',
                '<h2>Appendix: plan, commands and raw output</h2>', '<h2>Plan: why each step is taken</h2>', '<h2>Audit trail</h2>']
    positions = [html.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert all(html.count(heading) == 1 for heading in headings)


def test_review_owner_status_and_retest_are_reported(tmp_path):
    review = {'status': 'accepted_risk', 'owner': 'Priya <ops>', 'due_date': '2027-01-15',
              'justification': 'Internal lab only', 'retest_evidence': '', 'comments': []}
    html = render(tmp_path, [finding(review=review)])
    assert 'Priya &lt;ops&gt;' in html and 'Priya <ops>' not in html
    assert 'accepted risk' in html and '2027-01-15' in html and 'Internal lab only' in html


def test_unreviewed_finding_is_open_and_unassigned(tmp_path):
    html = render(tmp_path, [finding()])
    assert '<td>Unassigned</td>' in html and '<td>open</td>' in html


def test_empty_report_does_not_claim_a_clean_target(tmp_path):
    assert 'not evidence that the target is clean' in render(tmp_path, [])


def test_print_styles_open_collapsed_sections(tmp_path):
    html = render(tmp_path, [finding()])
    assert 'details::details-content{content-visibility:visible' in html
