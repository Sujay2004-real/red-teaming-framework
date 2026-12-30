import asyncio
from unittest.mock import AsyncMock

import pytest

from modules.executor import executor


@pytest.mark.parametrize(('failure', 'message'), [
    (FileNotFoundError('file not found'), 'installed and on the worker PATH'),
    (NotImplementedError(), 'event loop does not support subprocesses'),
])
def test_scan_startup_failure_reports_no_scan(monkeypatch, failure, message):
    spawn = AsyncMock(side_effect=failure)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', spawn)
    result = asyncio.run(executor.execute_command('curl', 'curl -I http://127.0.0.1/'))
    assert result['return_code'] == -1
    assert result['stdout'] == ''
    assert 'No scan was run' in result['stderr']
    assert message in result['stderr']
    spawn.assert_awaited_once()
