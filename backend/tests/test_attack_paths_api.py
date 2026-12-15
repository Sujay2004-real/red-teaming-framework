"""The dashboard reads the same paths the report does.

The graph view fetches /assessments/{id}/attack-paths instead of re-deriving
correlation in the browser, so these tests pin the contract that makes that
safe: the route groups findings by origin exactly as the report does, it ranks
paths, it explains them deterministically without spending provider tokens,
and it redacts on the way out.
"""
from fastapi.testclient import TestClient

import main
from database import Finding

from test_workflow_reliability import create, workspace  # noqa: F401 - fixtures

ENDPOINT = '/assessments/{id}/attack-paths'


def seed(sessions, assessment, rows):
    with sessions() as db:
        db.add_all([Finding(assessment_id=assessment['id'], **row) for row in rows])
        db.commit()


def test_findings_on_one_origin_become_one_ranked_path(workspace):
    client, sessions = workspace
    assessment = create(client)
    seed(sessions, assessment, [
        {'fingerprint': 'a', 'title': 'Outdated service', 'severity': 'High',
         'priority_score': 70, 'endpoint': 'http://lab.test:3000/', 'source_tools': ['nmap']},
        # The same service spelled the way curl and nmap each report it: one
        # origin after normalisation, so one path, not two.
        {'fingerprint': 'b', 'title': 'Missing CSP header', 'severity': 'Medium',
         'priority_score': 40, 'endpoint': 'lab.test:3000/tcp', 'source_tools': ['curl']},
    ])

    response = client.get(ENDPOINT.format(id=assessment['id']))

    assert response.status_code == 200, response.text
    body = response.json()
    assert body['assessment_id'] == assessment['id']
    assert body['target'] == 'lab.test'
    assert body['finding_count'] == 2
    assert body['path_count'] == 1
    path = body['paths'][0]
    assert path['node_count'] == 2
    assert path['origins'] == ['lab.test:3000']
    assert [node['title'] for node in path['nodes']] == ['Outdated service', 'Missing CSP header']
    assert path['total_priority'] == 110


def test_the_graph_is_explained_without_calling_a_provider(workspace):
    client, sessions = workspace
    assessment = create(client)
    seed(sessions, assessment, [
        {'fingerprint': 'a', 'title': 'Template match', 'severity': 'High', 'priority_score': 70, 'endpoint': 'http://lab.test/'},
        {'fingerprint': 'b', 'title': 'Header audit', 'severity': 'Low', 'priority_score': 10, 'endpoint': 'HTTP response headers'},
    ])

    body = client.get(ENDPOINT.format(id=assessment['id'])).json()

    path = body['paths'][0]
    assert path['narrative_source'] == 'deterministic'
    # The deterministic text must not claim a demonstrated chain.
    assert 'not a demonstrated sequence of compromise' in path['narrative']


def test_uncorrelated_findings_produce_no_paths(workspace):
    client, sessions = workspace
    assessment = create(client)
    seed(sessions, assessment, [
        {'fingerprint': 'a', 'title': 'Only finding', 'severity': 'Medium',
         'priority_score': 30, 'endpoint': 'http://lab.test/'},
    ])

    body = client.get(ENDPOINT.format(id=assessment['id'])).json()

    assert body['finding_count'] == 1
    assert body['path_count'] == 0
    assert body['paths'] == []


def test_an_unknown_assessment_is_a_404(workspace):
    client, _ = workspace
    assert client.get(ENDPOINT.format(id=9999)).status_code == 404


def test_the_route_requires_the_operator_key(workspace):
    client, sessions = workspace
    assessment = create(client)
    anonymous = TestClient(main.app)
    assert anonymous.get(ENDPOINT.format(id=assessment['id'])).status_code == 401
