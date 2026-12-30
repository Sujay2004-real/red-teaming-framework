"""One bounded HEAD request from the scanner worker to the owner's gateway."""
from datetime import datetime, timezone
import http.client
import json


def main():
    record = {
        'collected_at': datetime.now(timezone.utc).isoformat(),
        'kind': 'Container-to-host preparation; no target scan or exploitation',
        'target': 'http://host.docker.internal:20128/',
        'method': 'HEAD',
        'timeout_seconds': 10,
    }
    connection = http.client.HTTPConnection('host.docker.internal', 20128, timeout=10)
    try:
        connection.request('HEAD', '/')
        response = connection.getresponse()
        record.update({
            'reachable': True,
            'status_code': response.status,
            'headers': {name: response.getheader(name) for name in [
                'Location', 'Content-Type', 'Content-Security-Policy',
                'X-Frame-Options', 'X-Content-Type-Options',
            ] if response.getheader(name) is not None},
        })
    except (OSError, http.client.HTTPException) as error:
        record.update({'reachable': False, 'error': str(error)})
    finally:
        connection.close()
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
