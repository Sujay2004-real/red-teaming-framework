"""One-shot provider connection check used before an API key is saved.

Sends a minimal chat-completion request (one token) to the endpoint the
operator is about to configure and reports a plain-language verdict. The key
is only ever placed in the request header and never appears in the result.
"""
import time

from modules.provider import transport


def _verdict(status):
    if status in (401, 403):
        return 'The provider rejected the API key. Check that it is correct, active and allowed to use this model.'
    if status == 404:
        return 'Endpoint or model not found. Check the base URL and the model name.'
    if status == 400:
        return 'The provider rejected the request. The model name is probably not valid for this account.'
    if status == 402:
        return 'The provider reports insufficient credit or billing is not set up for this key.'
    if status == 429:
        return 'The key is valid but is being rate limited or is out of quota.'
    if status and status >= 500:
        return f'The provider returned a server error ({status}). Try again shortly.'
    return f'The provider answered with HTTP {status}.'


def check_provider(api_key, base_url, model_name):
    started = time.monotonic()
    result = {'ok': False, 'status': None, 'message': '', 'latency_ms': 0, 'model': model_name}
    try:
        response = transport.post(
            base_url.rstrip('/') + '/chat/completions',
            headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'},
            json={'model': model_name, 'messages': [{'role': 'user', 'content': 'Reply with OK.'}], 'max_tokens': 8, 'temperature': 0},
            timeout=20,
        )
        result['status'] = response.status_code
        choices = response.json().get('choices') or []
        if not choices:
            result['message'] = 'Connected, but the response was not in the expected chat-completions format.'
        else:
            result['ok'] = True
            result['message'] = 'Connection successful. The key and model are working.'
    except transport.RequestException as exc:
        status = getattr(getattr(exc, 'response', None), 'status_code', None)
        result['status'] = status
        if status:
            result['message'] = _verdict(status)
        elif 'Timeout' in type(exc).__name__:
            result['message'] = 'The provider did not respond in time. Check the base URL and your network.'
        else:
            result['message'] = 'Could not reach the endpoint. Check the base URL and your network.'
    except ValueError:
        result['message'] = 'Reached the endpoint, but it did not return a valid chat-completions response.'
    result['latency_ms'] = round((time.monotonic() - started) * 1000)
    return result
