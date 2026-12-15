import asyncio
import os
import shlex
import signal
import time
import threading

MAX_OUTPUT_CHARS = 200_000
# Stop accumulating well before memory pressure, but keep draining the pipes so
# a chatty scanner never blocks on a full buffer and stalls until the timeout.
MAX_OUTPUT_BYTES = MAX_OUTPUT_CHARS * 4
# Measured, not guessed: the default plan's nuclei step needs 12,078 requests
# across 5,242 templates against a single target — about 308 s at the letter's
# mandated 30 req/s. A 300 s cap killed it at 99% complete, losing the last
# templates' findings and stamping every nuclei run 'timed out'. 360 s leaves
# headroom without making a hung scanner wait meaningfully longer.
EXECUTION_TIMEOUT_SECONDS = 360
READ_CHUNK_BYTES = 65_536
# Live-terminal buffer: how much partial output an in-flight command keeps for
# the UI to poll. Capped like the persisted stdout, but held only in memory
# and dropped once the command finishes - the database row remains the
# authoritative record for the audit trail.
LIVE_BUFFER_CHARS = 200_000
# Scanners inherit only what they need to run. Passing the whole parent
# environment would hand GEMINI_API_KEY and DATABASE_URL to every subprocess.
INHERITED_ENV_KEYS = (
    'PATH', 'HOME', 'USERPROFILE', 'LANG', 'LC_ALL', 'TERM',
    'TMPDIR', 'TEMP', 'TMP', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT',
)


class LiveRegistry:
    """In-memory partial output for in-flight executions.

    The execute endpoint registers an execution before its command starts, the
    drain loop appends decoded chunks as they arrive, and the /live endpoint
    reads them for the UI terminal. Entries are removed when the command
    finishes (or is abandoned), so the registry only ever holds commands that
    are genuinely still running.
    """

    def __init__(self):
        self._streams = {}
        self._lock = threading.Lock()

    def start(self, execution_id, command, secrets=()):
        with self._lock:
            self._streams[execution_id] = {'command': command, 'output': '', 'cursor': 0, 'done': False,
                                           '_raw': '', '_secrets': set(secrets), '_complete': 0,
                                           '_published': 0}

    def append(self, execution_id, text):
        with self._lock:
            entry = self._streams.get(execution_id)
            if entry is None or not text:
                return
            remaining = LIVE_BUFFER_CHARS - len(entry['_raw'])
            if remaining <= 0:
                return
            retained = text[:remaining]
            previous_length = len(entry['_raw'])
            entry['_raw'] += retained
            newline = retained.rfind('\n')
            if newline >= 0:
                entry['_complete'] = previous_length + newline + 1

    def finish(self, execution_id):
        with self._lock:
            self._streams.pop(execution_id, None)

    def snapshot(self, execution_id, *, internal=False):
        with self._lock:
            entry = self._streams.get(execution_id)
            if entry is None:
                return None
            if not internal and entry['_complete'] != entry['_published']:
                from modules.evidence import redact
                # Coalesce arriving chunks until a consumer needs a projection.
                # Keep the entire retained context for credential tables and
                # private keys; partial and cap-truncated lines stay private.
                entry['output'] = redact(entry['_raw'][:entry['_complete']], entry['_secrets'])
                entry['cursor'] = len(entry['output'])
                entry['_published'] = entry['_complete']
            public = {key: value for key, value in entry.items() if not key.startswith('_')}
            if internal:
                public['output'] = entry['_raw']
            return public


live_registry = LiveRegistry()


async def _drain(stream, chunks, execution_id=None):
    """Read a pipe to EOF, retaining at most MAX_OUTPUT_BYTES of it."""
    retained = 0
    while True:
        chunk = await stream.read(READ_CHUNK_BYTES)
        if not chunk:
            return
        if retained < MAX_OUTPUT_BYTES:
            chunks.append(chunk[:MAX_OUTPUT_BYTES - retained])
            retained += len(chunk)
        if execution_id is not None:
            live_registry.append(execution_id, chunk.decode(errors='ignore'))


def _truncate(chunks, label):
    text = b''.join(chunks).decode(errors='ignore')
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + f'\n[{label} truncated]'
    return text


class Executor:
    def build_environment(self, proxy_env=None):
        env = {key: os.environ[key] for key in INHERITED_ENV_KEYS if key in os.environ}
        env.update(proxy_env or {})
        return env

    def _terminate(self, process):
        """Kill the whole process group; nmap and nuclei both spawn children."""
        try:
            if os.name == 'posix':
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            else:
                process.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass

    async def execute_command(self, tool, command, proxy_env=None, execution_id=None, remote=None):
        """Run one approved command and return its captured result.

        `remote` carries the Kali VM SSH settings when execution_mode is
        'kali_vm'; the command is then typed into the VM's tmux session by the
        SSH executor instead of spawned locally. The import is lazy so a
        deployment without paramiko (the Docker image, before it is rebuilt)
        keeps working in local mode.
        """
        if remote:
            from modules.ssh_executor import ssh_executor
            return await ssh_executor.execute_command(
                tool, command, proxy_env=proxy_env, execution_id=execution_id, settings=remote)
        started = time.perf_counter()
        elapsed = lambda: round((time.perf_counter() - started) * 1000)
        stdout_chunks, stderr_chunks = [], []
        process = None
        try:
            tokens = shlex.split(command, posix=True)
            if not tokens:
                raise ValueError('Command is empty')
            process = await asyncio.create_subprocess_exec(
                *tokens,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self.build_environment(proxy_env),
                **({'start_new_session': True} if os.name == 'posix' else {}),
            )
            readers = asyncio.gather(
                _drain(process.stdout, stdout_chunks, execution_id),
                _drain(process.stderr, stderr_chunks, execution_id),
                process.wait(),
            )
            try:
                await asyncio.wait_for(readers, timeout=EXECUTION_TIMEOUT_SECONDS)
                return_code = process.returncode
                timed_out = False
            except asyncio.TimeoutError:
                self._terminate(process)
                await process.wait()
                return_code = -1
                timed_out = True

            stdout = _truncate(stdout_chunks, 'stdout')
            stderr = _truncate(stderr_chunks, 'stderr')
            if timed_out:
                notice = f'Execution timed out after {EXECUTION_TIMEOUT_SECONDS} seconds; output below is partial.'
                stderr = f'{notice}\n{stderr}'.strip()
            return {'tool': tool, 'command': command, 'stdout': stdout, 'stderr': stderr, 'return_code': return_code, 'duration_ms': elapsed()}
        except Exception as exc:
            error = str(exc)
            if process is None and isinstance(exc, FileNotFoundError):
                error = (f'Local worker could not start {tool}. Check that its executable is installed '
                         f'and on the worker PATH. No scan was run. {exc}')
            elif process is None and isinstance(exc, NotImplementedError):
                error = ('The local worker event loop does not support subprocesses. No scan was run. '
                         'See the native startup instructions in docs/deployment.md.')
            return {'tool': tool, 'command': command, 'stdout': _truncate(stdout_chunks, 'stdout'), 'stderr': error, 'return_code': -1, 'duration_ms': elapsed()}
        finally:
            # A client disconnect cancels this coroutine, and CancelledError is a
            # BaseException that no except clause here catches, so the scanner
            # used to keep running - and keep hammering the target - long after
            # nobody was left to read its output. The same applied to any
            # unexpected error raised while the readers were still attached.
            if process is not None and process.returncode is None:
                self._terminate(process)


executor = Executor()
