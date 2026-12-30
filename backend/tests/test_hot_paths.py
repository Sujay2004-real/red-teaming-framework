"""Large outputs must stay cheap, and the shortcuts must not change results."""
from modules import explanations
from modules.analyzer import analyzer_agent
from modules.explanations import Transcripts, explain_finding
from modules.footholds import parse_msf_credentials


class CountedText(str):
    splits = 0

    def splitlines(self, *args):
        CountedText.splits += 1
        return super().splitlines(*args)


def test_zap_output_is_split_once_however_many_alerts_it_holds():
    CountedText.splits = 0
    text = CountedText('\n'.join(
        f'WARN-NEW: Alert {i} [{10000 + i}] x 1\n\thttp://app.local/{i} (200)' for i in range(50)))
    findings = analyzer_agent._finding_zap_baseline(text, 'zap-baseline.py')
    assert [f['endpoint'] for f in findings] == [f'http://app.local/{i}' for i in range(50)]
    assert CountedText.splits == 1


def test_repeated_zap_alert_keeps_its_own_urls():
    alert = 'WARN-NEW: Same alert [10020] x 1'
    findings = analyzer_agent._finding_zap_baseline(
        f'{alert}\n\thttp://app.local/a (200)\n{alert}\n\thttp://app.local/b (200)', 'zap-baseline.py')
    assert [f['endpoint'] for f in findings] == ['http://app.local/a', 'http://app.local/b']


def test_shared_transcripts_clean_each_stream_once_and_match_a_plain_list(monkeypatch):
    rows = [{'id': 1, 'tool_name': 'curl', 'return_code': 0, 'state': 'completed', 'stderr': '',
             'stdout': '\x1b[31mServer: nginx\x1b[0m\nX-Powered-By: Express\n  Server: nginx  '}]
    finding = {'source_tools': ['curl'], 'evidence': 'Server: nginx\nX-Powered-By: Express\nnot in the output'}
    expected = explain_finding(finding, rows)
    assert [[s['line_number'] for s in e['sources']] for e in expected['evidence']] == [[1, 3], [2], []]

    shared = Transcripts(rows)
    assert explain_finding(finding, shared) == expected
    cleaned = []
    plain = explanations._plain
    monkeypatch.setattr(explanations, '_plain', lambda value: cleaned.append(value) or plain(value))
    explain_finding(finding, shared)
    assert '  Server: nginx  ' not in cleaned


def test_credential_table_is_found_after_unrelated_output():
    table = ('host      service        public  private  realm  private_type\n'
             '----      -------        ------  -------  -----  ------------\n'
             '10.0.0.5  22/tcp (ssh)   admin   hunter2         Password\n')
    assert [row['secret'] for row in parse_msf_credentials('noise\n' * 500 + table)] == ['hunter2']
    assert parse_msf_credentials('host and service named, but no table\n' * 500) == []
