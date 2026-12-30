# Red Team Control Center

**From authorized scope to evidence. Every command stays in your hands.**

An AI-assisted red teaming workspace for reviewing plans, approving scanner
commands, and delivering evidence-backed reports. Runs with or without an AI provider.

[![CI](https://github.com/Sujay2004-real/red-teaming-framework/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Sujay2004-real/red-teaming-framework/actions/workflows/ci.yml)
[Quick start](#quick-start) · [Workflow](#workflow) · [Guides](docs/README.md) · [v4.0.0](CHANGELOG.md)

![Red Team Control Center showing a scoped scenario plan and per-command approval controls](docs/assets/workspace.png)

<sub>Application preview with synthetic demo data.</sub>

## See it in action

![Animated walkthrough: assessment workspace, command plan, findings, test coverage with Save as PDF, and the finished report](docs/assets/demo.gif)

<sub>Real application, synthetic data. No target was scanned.</sub>

## Quick start

Install Docker with **Compose 2.24+**, then:

```sh
git clone https://github.com/Sujay2004-real/red-teaming-framework.git
cd red-teaming-framework
docker compose up --build -d
docker compose logs backend
```

On Windows, double-click **`Start Framework.cmd`** instead of running the last two
commands. It starts Docker Desktop if needed, rebuilds only what changed and opens
the UI.

1. Open **[localhost:5173](http://localhost:5173)**.
2. Enter the operator key printed in the backend startup logs. To choose your
   own key, set `REDTEAM_API_KEY` in `backend/.env` before starting the containers.
3. Register an authorized target, or import its engagement letter, and review
   your first plan.

Targets run separately from the toolkit. See [scanner networking](docs/deployment.md#scanner-reachability)
for host/LAN access, and [deployment](docs/deployment.md) for native setup, production, and Kali SSH.

## Workflow

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/workflow-mobile.svg">
  <img src="docs/assets/workflow.svg" alt="Scope, plan, approve, execute, analyze, and report workflow">
</picture>

| Plan with context | Stay in control | Deliver evidence |
| --- | --- | --- |
| Engagement imports and versioned scenarios | Individual approvals, durable jobs, local or SSH execution | Redacted output, finding reviews, test coverage, versioned HTML reports with PDF export, and retests |

Choose a fixed scenario or an adaptive assessment. AI assists planning and
analysis; execution always follows the reviewed scope and your approval.
[Follow the operator guide →](docs/framework.md)

<details>
<summary><strong>See evidence and reporting previews</strong></summary>

### Findings and remediation

![Finding review with captured response headers, remediation, and ownership fields](docs/assets/evidence.png)

### Test coverage

![Coverage table separating checks that ran from ones that failed or never ran](docs/assets/coverage.png)

### Versioned reports

![Report publishing controls and immutable report history with evidence hashes](docs/assets/reports.png)

</details>

## Essential guides

| I want to… | Open |
| --- | --- |
| Install, configure a provider, or connect Kali | [Deployment](docs/deployment.md) |
| Run a scenario, review evidence, or retest | [Operator workflow](docs/framework.md) |
| Develop or verify a change | [Testing](docs/testing.md) |

[API, architecture, security, and upgrade references →](docs/README.md)

For authorized assessments only. [Security model](docs/priority_security_fixes.md) · [MIT license](LICENSE).
