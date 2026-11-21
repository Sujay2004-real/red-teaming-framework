#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Usage: bash scripts/start-linux.sh [--production] [--no-build]\n'
}

task_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
task_compose="$task_root/docker-compose.yml"
task_scanner=backend
task_api=backend
task_ui=http://localhost:5173
task_build=(--build)
for task_option in "$@"; do
    case "$task_option" in
        --production)
            task_compose="$task_root/docker-compose.prod.yml"
            task_scanner=worker
            task_api=api
            task_ui=http://localhost:8080
            ;;
        --no-build) task_build=() ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != Linux ]]; then
    printf 'Run this launcher on Linux. See README.md for Windows startup.\n' >&2
    exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
    printf 'Install Docker Engine and the Compose v2 plugin first. See docs/linux.md.\n' >&2
    exit 1
fi
docker compose version >/dev/null
if [[ "$(docker info --format '{{.OSType}}')" != linux ]]; then
    printf 'A running Linux Docker engine accessible to this user is required.\n' >&2
    exit 1
fi

# Compose reads configuration and optional env files relative to the repository.
cd -- "$task_root"
task_docker=(docker compose --project-directory "$task_root" --file "$task_compose")
"${task_docker[@]}" up "${task_build[@]}" --detach --wait --wait-timeout 180
"${task_docker[@]}" exec -T "$task_api" python -c \
    'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8000/ready", timeout=5).read().decode())'
"${task_docker[@]}" exec -T "$task_scanner" python - < "$task_root/scripts/check_linux_runtime.py"
printf '\nFramework: %s\n' "$task_ui"
if [[ "$task_api" == backend ]]; then
    printf 'Find the generated operator key in: docker compose logs backend\n'
fi
printf 'Select Local / Docker container to execute approved commands in the Linux scanner.\n'
