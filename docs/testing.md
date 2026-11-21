# Testing and validation

Use an active Python 3.12 virtual environment and Node.js 22, the CI baselines.
Tests use isolated data and mock scanner/provider behavior unless stated otherwise.

## Backend

Test sources and shared pytest configuration live in `backend/tests/`.
Discovery and application import paths are configured in `backend/pytest.ini`.

Install the development requirements, then run from the repository root:

```sh
python -m pip install -r backend/requirements-dev.txt
python -m pytest backend/tests -q -p no:cacheprovider
```

Suites cover policy, scope, jobs, cancellation, migrations, evidence protection,
reports, scenarios, credentials and worker leases. For custom scripts, use an
isolated database and secret key.

`backend/tests/test_runtime_optimizations.py` checks read-only idle polling,
heartbeat frequency, conditional ownership, changed-output persistence,
unchanged ciphertext reuse, contextual live redaction and lightweight queries.
`backend/tests/test_ssh_executor.py` also checks fast-command capture, scrolling
deduplication, bounded output, markers beyond the output cap and safe handling
of missing capture context. These use synthetic data and counted operations,
not timing-sensitive speed assertions or a live SSH/scanner connection.

## Frontend

Test sources live in `frontend/tests/components/` and `frontend/tests/lib/`.
Shared browser-test setup is in `frontend/tests/test-setup.js`; Vitest discovery
is configured in `frontend/vite.config.js`.

Run from `frontend/` with Node.js 22:

```sh
npm ci
npm test
npm run lint
npm run build
```

Vitest and Testing Library cover component, request and state behavior with
mocked backend responses.

## Compose and images

From the repository root:

```sh
REDTEAM_API_KEY=validation-key docker compose -f docker-compose.yml config --quiet
REDTEAM_API_KEY=validation-key docker compose -f docker-compose.prod.yml config --quiet
docker build --target api -t redteam-api:check ./backend
docker build --target scanner -t redteam-scanner:check ./backend
docker build -f frontend/Dockerfile.prod -t redteam-frontend:check ./frontend
```

In PowerShell, set `$env:REDTEAM_API_KEY = 'validation-key'` before the Compose
commands. Building the scanner image requires network access to its pinned tool
sources.

## CI and runtime checks

[GitHub Actions](../.github/workflows/ci.yml) runs backend tests, frontend
tests/lint/build, Compose validation and API/scanner/frontend image builds.
Use the current [workflow run](https://github.com/Sujay2004-real/red-teaming-framework/actions)
for release evidence.

Live scanner compatibility, SSH, provider connectivity and target reachability
are separate [deployment checks](deployment.md). Passing unit tests do not
establish coverage for an assessment target.
