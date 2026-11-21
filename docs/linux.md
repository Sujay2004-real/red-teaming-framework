# Linux hosts and Linux assessments

The framework runs on Linux as a normal Python/Node application or in Linux
containers. It does not require a Windows kernel, Windows PowerShell or WSL.
Windows Docker Desktop also runs the scanner in a Linux VM. The operating
system running the framework and the operating system of an assessment target
are independent.

## Recommended startup: Docker Engine

Install Docker Engine and the Compose v2 plugin using Docker's instructions for
your distribution: [Ubuntu](https://docs.docker.com/engine/install/ubuntu/),
[Debian](https://docs.docker.com/engine/install/debian/), or
[Fedora](https://docs.docker.com/engine/install/fedora/). Compose 2.24 or newer
is required by the optional development env file. Make sure `docker info` works
for your account and reports a Linux engine.

From a clone of the repository:

```bash
bash scripts/start-linux.sh
```

The launcher builds the images, waits for service health, checks API readiness,
and verifies installed scanners, Python dependencies, Nmap and Nuclei. These
checks do not contact an assessment target. Open **http://localhost:5173** and
get the generated operator key from `docker compose logs backend`. Select
**Local / Docker container** in Configuration. Data and encryption keys persist
in the named data volume. After the first build, `--no-build` reuses images.

For the production stack, configure `REDTEAM_API_KEY` through your shell or a
root `.env` file, then run:

```bash
bash scripts/start-linux.sh --production
```

Open **http://localhost:8080**. Production runs scanners in the worker, separate
from the API. See [deployment](deployment.md) for encryption, origins and backup
configuration. The scanner selects the Nuclei Linux binary for amd64 or arm64;
other architectures fail with an explicit build error. Full ARM image builds
still require verification with the pinned third-party tools on that platform.

## Native Linux development

Use Python 3.12 and Node.js 22. On Ubuntu/Debian, install the distribution's
Python venv package if `python3 -m venv` is unavailable. Start the API:

```bash
cd backend
python3 -m venv venv
. venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
cd frontend
npm ci
npm run dev
```

Native execution uses binaries installed on that Linux host. Python requirements
do not install scanners. For a complete managed toolkit, use the Docker startup
above or the separately configured Kali VM. Run API and an external worker
from `backend/` with matching environment variables and data paths when using
external-worker mode.

## Assessing Linux machines

Register the Linux machine's authorized IP, hostname, CIDR or web origin in
**Targets**, then create an assessment or campaign. Network and web checks
(Nmap, TLS, HTTP, Nuclei, ZAP) apply to Linux services just as they do to other
systems. An open SSH port identifies a service; it does not establish a login,
kernel version or vulnerability.

After an authorized lab assessment has obtained a Linux command-shell session,
post-exploitation and impact plans propose bounded identity checks, `uname -r`
and `cat /etc/os-release`. Each requires approval. Actual Metasploit `shell`
footholds are recognized; Windows `cmd`/PowerShell and identified Windows shells
receive Windows identity commands. Unknown command shells first probe Unix
identity; failed probes remain failed evidence. Meterpreter has a different
command interface and is not treated as a command shell.

Recovered SSH credentials receive SSH access checks without SMB share flags.
Windows credential-dump commands are not drafted for SSH credentials. An SSH
credential check is service-access evidence; it does not automatically create
a persistent shell or approve arbitrary SSH commands. Deeper shell evidence
requires an existing supported command-shell session. Metasploit runs on the
separately configured **Kali VM over SSH**; its credentials belong to the scanner
machine, independently of target credentials.

Kernel and distribution output are recorded as command evidence. The framework
does not infer confirmed kernel CVEs or successful privilege escalation from
a version string. Distribution patches can backport fixes without changing the
upstream-looking version. Kernel exploit reproduction requires its own explicit
authorized procedure and independent evidence.

## Linux networking

Containers can normally reach routed LAN/VPN target addresses. Allow the
authorized traffic through host and target firewalls. Inside a container,
`localhost` identifies that container. Compose maps `host.docker.internal` to
the Docker host gateway on Linux. A host service bound only to `127.0.0.1`
is usually unreachable through that gateway; use its authorized reachable
interface or an appropriate private lab network.

If a private lab requires host networking, replace the development backend's
`networks` and `ports` entries with `network_mode: host`; for production, apply
it to the worker, which owns scanner execution. Do not combine host networking
with bridge network membership or published ports. Host networking shares host
listeners and routing. Production capability restrictions can prevent raw-socket
tools; use permitted TCP connect scans and configure required privileges for
the particular approved lab instead of relying on Windows-specific behavior.

## Verification

The CI workflow runs the backend and frontend suites and builds Linux images
on Ubuntu. `backend/tests/test_linux_support.py` covers Linux shell kernel evidence,
Windows shell compatibility, service-specific SSH plans and authorization gates.
Run the [testing commands](testing.md) before deployment. The launcher performs
additional checks in the actual Linux scanner; test success alone does not
establish coverage of an assessment target.
