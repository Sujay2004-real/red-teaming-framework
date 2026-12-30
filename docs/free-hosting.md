# Free public hosting

The application has two halves with very different hosting needs:

| Half | What it does | What it needs |
| --- | --- | --- |
| UI, planning, approval, AI analysis, reports | FastAPI + React | An ordinary web host |
| Command execution | Spawns Nmap, Nuclei, ZAP, sqlmap and the rest | A Linux host with the scanners installed, outbound access to the authorized target, a persistent disk, and enough memory to run them |

A live website can show every screen and run every planning feature, but the
commands only run where the scanner binaries live. That is why "all the
commands" works on a machine you control and not on a typical free application
platform.

## What the execution side requires

The policy allowlist covers 20 tools:
`nmap`, `traceroute`, `dig`, `nslookup`, `curl`, `whatweb`, `sslscan`,
`nuclei`, `zap-baseline.py`, `sqlmap`, `msfconsole`, `searchsploit`, `nxc`,
`smbclient`, `enum4linux-ng`, `hydra`, `ssh`, `proxychains4`, and the
`impacket-*` family. `msfconsole` is deliberately excluded from the scanner
image and runs only on a Kali VM over SSH.

The worker also needs:

- **A real subprocess.** Each approved command is executed with
  `asyncio.create_subprocess_exec` and capped at 360 seconds
  (`backend/modules/executor.py`), with output streamed to the UI every second.
- **About 2 GB of memory** for the worker containing ZAP (a JVM) and Nuclei's
  templates. The production Compose file sets `mem_limit: 2g`.
- **A persistent volume.** SQLite, generated reports, the Fernet key and the
  vault of protected evidence all live under `/app/data`. Losing it loses
  assessments and makes stored evidence undecryptable.
- **Outbound network access to the target** — not just inbound HTTP.
- **Raw sockets only for `-sS`, `-sU` and `-O` scans.** Production Compose drops
  all Linux capabilities, so those scan types fail there. The built-in
  scenarios use `nmap -sT -sV`, which works unprivileged, so the default plans
  are unaffected. See [linux.md](linux.md) for the capability trade-off.

## What free application platforms cannot do

Render, Koyeb, Railway, Fly.io and similar free tiers host one small web
service. Against this project that means:

- **No scanner binaries.** Their buildpacks install Python or Node, not Nmap,
  ZAP, Java, Exploit-DB, NetExec and Nuclei's template tree. The Docker image
  that does is several GB, larger than a free tier's disk.
- **Too little memory.** Free instances are commonly 512 MB. The worker alone
  asks for 2 GB.
- **Ephemeral disks.** A redeploy or restart wipes the SQLite database, the
  reports and the encryption key. Free PostgreSQL does not fix this by itself:
  the project's requirements pin no Postgres driver, and the schema/backfill
  logic is written against SQLite.
- **Sleep and scale-to-zero.** A free service idles out mid-assessment and a
  360-second scan ends with the process gone.
- **Restricted egress.** Most providers' terms prohibit port scanning from
  their network, and their abuse systems act on it even when the target is
  yours. That is an account risk, not just a technical one.

So a free PaaS can host a *demo of the interface* only. It cannot honestly run
the commands.

One partial exception is **Kali VM over SSH**. In that mode the application
relays commands to a VM instead of running them locally, so the scanners do not
need to be installed on the web host. The database, reports and encryption key
still need a disk that survives restarts, and the VM still needs an inbound SSH
endpoint the platform can reach, so this does not turn a free PaaS into a
complete deployment.

## Option A — your computer plus a free tunnel (recommended)

This uses the machine you already have, where all 20 tools can run, and gives it
a public HTTPS URL without a public IP, router port forwarding or a domain.

Requirements: Docker Desktop running, this repository, and the computer staying
awake for as long as the site should work.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start-free.ps1
```

The script generates an operator key in `.free.env` (gitignored), builds and
starts `docker-compose.prod.yml` plus `docker-compose.free.yml`, waits for
`/ready`, and prints the `https://<name>.trycloudflare.com` URL and the key.

On Linux or macOS:

```bash
bash scripts/start-free.sh
```

What you get:

- Every scanner, because the worker image is the normal production image.
- The full workflow: engagement letter, plan, per-command approval, live output,
  evidence, redacted reports and retests.
- Access to local and lab targets — `host.docker.internal` reaches services on
  the host, and Docker Desktop routes LAN addresses.

Limits of this option:

- The URL is random and changes on every start. For a stable hostname use a
  named tunnel (see below) or a free dynamic-DNS/TLS setup on a real VM.
- Cloudflare quick tunnels are for testing, not a production SLA.
- The site is only live while the computer is on and connected.
- Raw-socket scan types (`-sS`, `-sU`, `-O`) need extra privileges that the
  hardened production stack drops; use `-sT` plans or native execution.

### Stable hostname with a named tunnel

If you own a domain on Cloudflare's free plan:

1. In the Cloudflare dashboard create a tunnel and a public hostname routed to
   `http://frontend:8080`.
2. Copy the tunnel token into `.free.env` as `CF_TUNNEL_TOKEN=...`.
3. Start with the named profile:

```powershell
docker compose --env-file .free.env -f docker-compose.prod.yml -f docker-compose.free.yml --profile named up --build -d
```

## Option B — a free Linux VM that stays on

For a site that is up without your computer, use an always-free Linux VM and the
same overlay. The stack is plain Docker Compose, so any x86-64 or arm64 Linux
host works.

| Provider | Free offering | Notes |
| --- | --- | --- |
| Oracle Cloud | Always Free Ampere A1 (up to 4 OCPU / 24 GB) or two small AMD instances | Best free capacity for the worker. Requires a card for verification; the ARM image needs the scanner runtime check below. |
| Google Cloud | One e2-micro instance in select US regions | 1 GB memory is tight for ZAP; expect to disable that step. |
| GitHub Codespaces | Monthly free core-hours | Full Docker, good for a presentation window; stops when idle and the disk is not a durable home for a real deployment. |

On the VM:

```bash
git clone https://github.com/Sujay2004-real/red-teaming-framework.git
cd red-teaming-framework
bash scripts/start-free.sh
```

Verify the scanner image on arm64 before relying on it — the Dockerfile selects
arm64 Nuclei, but the pinned ZAP distribution is the one part the project itself
flags for verification on that platform:

```bash
docker compose --env-file .free.env -f docker-compose.prod.yml -f docker-compose.free.yml --profile quick \
  exec -T worker python - < scripts/check_linux_runtime.py
```

The check reports every allowlisted tool as present or missing and confirms
Nmap and Nuclei actually start. It does not prove ZAP's JVM runs.

A cloud VM cannot reach a lab VM on your home network. If the target is local,
host the worker where the target is (Option A), or connect the two networks with
a VPN.

## Reachability matters as much as hosting

Scanners run from the worker, so "the website" must be able to reach the target:

- A backend in a cloud region cannot reach `192.168.x.x` on your home LAN.
- Docker containers resolve `host.docker.internal` to the Docker host; inside a
  container `localhost` is the container itself.
- A target bound only to `127.0.0.1` on the host is not reachable from a bridged
  container. Bind it to the host's LAN interface or use an authorized address.

## Security checklist before you share the URL

- Keep `.free.env` private; the operator key is the only thing standing between
  the public internet and an execution-capable red-team tool.
- Use the longest key you can paste. The script generates 32 random bytes.
- Expect `/docs`, `/redoc` and `/openapi.json` to be reachable without a key —
  FastAPI serves them by default, and they describe the whole API. For a public
  demo that is usually acceptable; for a longer-lived deployment, remove them.
- Only register targets you are authorized to test. Scope and engagement gates
  are enforced in the API, but they cannot make an unauthorized test authorized.
- A free tunnel URL is public. Stop the stack with `docker compose ... down`
  when the demo ends; the `production_data` volume keeps the data.
- Back up the `production_data` volume and the matching encryption key together.
  A new `.free.env` key is fine, but a lost `data/.secret_key` makes protected
  evidence unreadable.

## Summary

| Question | Answer |
| --- | --- |
| Can the UI and workflow run on a free public host? | Yes. |
| Can all approved commands run on a typical free PaaS? | No — no binaries, too little memory, ephemeral disk, restricted egress. |
| Can all commands run when hosted for free? | Yes, on your own computer behind a free tunnel, or on an always-free Linux VM. |
| Which commands fail even then? | Raw-socket modes (`-sS`, `-sU`, `-O`) in the hardened container; `msfconsole`, which is VM-only by design. |
