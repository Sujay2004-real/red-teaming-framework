from unittest.mock import MagicMock, patch

import requests

from modules import provider_check
from test_api_workflow import client  # noqa: F401  (shared fixture)

URL = 'https://api.example.com/v1'


def _response(status=200, body=None):
    response = MagicMock(status_code=status)
    response.json.return_value = body if body is not None else {'choices': [{'message': {'content': 'OK'}}]}
    return response


def _http_error(status):
    return requests.HTTPError(response=MagicMock(status_code=status))


def test_check_reports_success_and_never_returns_the_key():
    with patch.object(provider_check.transport, 'post', return_value=_response()) as post:
        result = provider_check.check_provider('sk-secret', URL + '/', 'm1')
    assert result['ok'] and result['status'] == 200
    assert post.call_args.args[0] == URL + '/chat/completions'
    assert 'sk-secret' not in str(result)


def test_check_maps_failures_to_readable_messages():
    for status, fragment in ((401, 'rejected the API key'), (404, 'not found'), (429, 'rate limited')):
        with patch.object(provider_check.transport, 'post', side_effect=_http_error(status)):
            result = provider_check.check_provider('k', URL, 'm')
        assert not result['ok'] and result['status'] == status and fragment in result['message']
    with patch.object(provider_check.transport, 'post', side_effect=requests.ConnectionError()):
        assert 'Could not reach' in provider_check.check_provider('k', URL, 'm')['message']
    with patch.object(provider_check.transport, 'post', side_effect=requests.Timeout()):
        assert 'in time' in provider_check.check_provider('k', URL, 'm')['message']


def test_endpoint_uses_typed_key_without_saving_anything(client):  # noqa: F811
    with patch.object(provider_check.transport, 'post', return_value=_response()) as post:
        body = client.post('/settings/provider-test', json={'gemini_api_key': 'typed', 'api_base_url': URL, 'model_name': 'm'}).json()
    assert body['ok']
    assert post.call_args.kwargs['headers']['Authorization'] == 'Bearer typed'
    settings = client.get('/settings').json()
    assert settings['api_base_url'] == '' and not settings['gemini_configured']


def test_endpoint_reuses_stored_key_only_for_the_same_endpoint(client):  # noqa: F811
    client.put('/settings', json={'gemini_api_key': 'stored', 'api_base_url': URL, 'model_name': 'm'})
    with patch.object(provider_check.transport, 'post', return_value=_response()) as post:
        assert client.post('/settings/provider-test', json={'api_base_url': URL + '/', 'model_name': 'm'}).json()['ok']
        assert post.call_args.kwargs['headers']['Authorization'] == 'Bearer stored'
        other = client.post('/settings/provider-test', json={'api_base_url': 'https://other.example/v1', 'model_name': 'm'})
    assert other.status_code == 422
