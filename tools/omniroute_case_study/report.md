# Executive overview

This report describes the implemented Red Team Control Center, provides a reproducible assessment of the owner's existing OmniRoute installation, and supplies an operator runbook for the scanner tools. Each finding example connects a weakness to an exploitation mechanism, evidence requirements, a fix and an identical retest.

**The research question:** can an unauthenticated caller to the local OmniRoute HTTP service cross the intended management boundary and cause an unintended ACP version probe to execute code?

| Item | Recorded scope or state |
| --- | --- |
| Target | Existing installation at `http://127.0.0.1:20128`; package {{LOCAL_VERSION}} |
| Framework | Version 4.0 working tree; source modifications recorded in the preflight inventory |
| Current inspection | Public HTTP responses and installed source inspection; {{PREFLIGHT_TIME}} |
| Tool installation | {{SCANNER_STATUS}} |
| Evidence limitation | A successful HTTP response or a version match alone does not establish compromise. Independently corroborated exploitation is a separate outcome. |

The maintainer labels versions below 3.8.49 affected by CVE-2026-88062 and lists 3.8.49 as patched [S01]. However, the reviewed v3.8.49 source and installed registry retain a self-consistency check between two caller-controlled command fields [S02, S03]. The installed build's route policy and actual runtime behavior must therefore decide the test outcome. This report preserves the package and authentication configuration.

## How to use the report

- Read the framework method, architecture and engagement rules before executing a plan.
- Use the included PowerShell launcher to run the scanner workspace; use the native workspace for same-host loopback tests.
- Review the bounded ACP proof and its cleanup before approving its execution.
- Report accepted, rejected, failed and inconclusive outcomes with their evidence.
- Use the finding examples and retest criteria when writing the final assessment.

> The report's procedural examples are labeled exercises. Preparation checks and historical project validation are identified separately from new campaign evidence. No positive exploitation result is assumed.

---page---
# The complete assessment method

The framework organizes an engagement into governed stages. A complete assessment means that planned stages have evidence and an explicit disposition, including failed checks, rejected hypotheses and cleanup. The shipped technique library covers a defined web/network subset [S05].

[[lifecycle]]

| Stage | Operator action | Completion evidence |
| --- | --- | --- |
| Scope and planning | Review the engagement, exact target, allowed tools and request budget; freeze the plan. | Saved target, enforceable rules and versioned plan. |
| Reconnaissance | Establish reachability and inspect approved HTTP/network responses. | Command, attempt, response, exit status and duration. |
| Vulnerability analysis | Interpret outputs against version-matched behavior; adjudicate candidates. | Finding-specific observations and reviewer decision. |
| Exploitation | Approve one applicable bounded proof under saved permission. | Attributable effect or recorded rejection; corroborating evidence. |
| Post-exploitation | Inspect only the authorized consequence and perform cleanup. | Proof receipt, cleanup record and remaining-artifact disposition. |
| Reporting and retest | Publish an immutable report; repeat the same check in a fresh campaign. | Report digest, retest evidence and before/after interpretation. |

Aggressive lab mode adds credential validation, lateral movement and impact stages. They require their own authorization and do not apply to this existing-installation case. A harmless ACP arithmetic proof needs no persistence, credential extraction or movement to another host.

The AI can draft work and explain outputs. The policy engine, execution originals and independent verifier determine what actually happened. The operator approves each executable step. Autopilot proposes work; approvals remain separate [S05].

---page---
# System architecture and evidence flow

The browser controls the engagement; the backend launches the tools. Installing an npm application or Python requirements does not install scanner executables into a native Windows backend [S06].

[[architecture]]

## Execution path

React submits a saved step and approval to FastAPI. The API checks authentication, engagement scope, tool arguments, phase prerequisites and workflow revisions, then queues a durable job. A local scanner or configured SSH worker repeats the execution checks before starting the process. Cancellation, retries and failed attempts remain attributable.

## Evidence path

Original commands and process outputs are encrypted. Ordinary UI, model and report views receive redacted projections. Original evidence hashes identify the preserved bytes; exported redacted artifacts receive separate hashes. A finding links to the execution and attempt that support it. Evidence-access reveals require the protected audited route.

## Publication path

Analysis, verification and phase advancement commit together. A report is staged and published as an immutable version with a database pointer. A retest creates new execution records instead of rewriting baseline evidence. Named roles govern mutation and original-evidence access within one workspace [S05, S07].

The command policy understands a reviewed argument surface. It does not replace a network firewall or control every internal action of every scanner. A controlled topology and bounded scanner configuration are needed where crawl behavior or outbound traffic matters.

> The diagram describes implemented components. Live vendor SIEM/EDR connectors, broad cloud/identity attack packs and a generic distributed runner service are extension work rather than demonstrated features.

---page---
# Capability and tool boundaries

Seven versioned technique adapters and reusable scenarios provide web and TCP assessment workflows. Objective adapters evaluate HTTP responses, TCP service observations, SQL-injection confirmation and database-banner evidence. An achieved HTTP objective records a response; it does not certify an authorization bypass [S05].

| Capability | Available behavior | Boundary for this case |
| --- | --- | --- |
| Reusable scenarios | Typed inputs, immutable versions, dependency branches and matching retests. | A generic HTTP scenario is a baseline. ACP needs a reviewed request and an appropriate proof interpretation. |
| Adaptive plans | Review and edit unexecuted steps, retaining prior evidence. | Replace unrelated SQLi drafts with applicable OmniRoute checks. |
| Governance | Scope checks, individual approvals, pause/stop, named roles and cleanup review. | Keep broad lab phases disabled. |
| Detection evidence | Import events tied to an exact execution and attempt. | Uncollected telemetry is `not_evaluated`. |
| Verification | Independent parsers and execution receipts. | Existing SQLi confirmation logic does not automatically verify arbitrary ACP RCE. |
| Tool inventory | Worker availability and version checks. | A listed executable needs a smoke check and reachable target. |

The scanner image contains the Linux toolkit, including ZAP, Nuclei, sqlmap and lab-only SMB/credential tools. Their installation does not widen an engagement. Metasploit remains a separately configured Kali/SSH tool under the existing policy [S06].

## A practical definition of success

The case is complete when its hypothesis has a supported outcome, every approved attempt is recorded, test-created artifacts are removed or disclosed, and a report is published. Positive exploitation is one possible result. A correct rejection is valuable evidence about the tested route, caller and configuration.

---page---
# Engagement and rules of execution

Use a fresh assessment for this case and review the existing target record before creating it. Importing a letter does not necessarily update a previously registered target's permission. The saved target and enforceable rules govern execution [S07].

| Rule | Existing-installation case |
| --- | --- |
| Authorized origin | `http://127.0.0.1:20128` in the native same-host backend. |
| Container origin | `http://host.docker.internal:20128` only after a connectivity check and registration of that exact origin. |
| Initial caller | No browser session, management key, provider key or inherited cookie. |
| Baseline | Root response, monitoring health, authentication status and ACP authorization boundary. |
| Proof budget | One reviewed arithmetic-only ACP proof and one explicit retest; request timeout 20 seconds. |
| Campaign budget | At most 20 execution attempts; sequential work. |
| Cleanup | Remove only the unique test-created custom-agent record, if a record is created. |
| Exclusions | Other ports/hosts, provider inference, credential extraction, personal files, brute force, resource exhaustion and persistence. |

Retain the application version, authentication and existing agent settings. If a guard rejects the proof, preserve the result rather than enabling a disabled feature or changing login posture to obtain execution.

The existing controlled-exploitation letter permits curl only. Before running ZAP, WhatWeb or Nmap against the application, use a separate reviewed tool-inclusive engagement. The installed tools remain available even when this particular letter prohibits them.

A same-host loopback request establishes a local trust boundary. A Docker request uses another network boundary. Record caller location and route behavior for each; their outcomes need not be equivalent.

---page---
# Windows setup: use the correct worker

There are two useful workspaces. The existing native framework uses Windows executables, including `curl.exe`. The scanner workspace uses the Linux executables built into its backend container. Select the workspace that matches the approved test topology.

| Workspace | Address | Execution environment |
| --- | --- | --- |
| Existing native framework | Existing UI/API; API inspected at `127.0.0.1:8000`. | Same Windows host as OmniRoute; local curl can use `127.0.0.1:20128`. |
| Scanner toolkit | UI `http://localhost:15173`; API `http://localhost:18000`. | Local execution inside the scanner container; host target uses the authorized Docker host address. |

## Fresh scanner installation

From the repository root, run this single PowerShell command:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File `
  ".\tools\omniroute_case_study\start_toolkit.ps1" -Build
```

The launcher locates Docker Desktop, starts its engine when necessary, builds the scanner image, starts an independent data volume, waits for API readiness and records tool smoke checks. It prints the location of the generated operator key without printing the secret. Open that local file yourself to enter the key in the toolkit UI.

After installation, double-click `Launch_Toolkit.cmd` to start the workspace and open its UI.

For later startups, omit `-Build`. The launcher accepts paths containing spaces and brackets. Run from the repository or pass its full absolute path to `-File`.

## Preflight

{{HOST_CONNECTIVITY}}

Check `http://127.0.0.1:18000/ready` and review the worker inventory in Settings. Select **Local** in this scanner workspace. A Local setting in the native workspace still refers to Windows and does not acquire the container's binaries.

> The toolkit has its own database and key. Existing assessment evidence remains in its original workspace. Avoid volume deletion while troubleshooting startup.

---page---
# Scanner inventory and practical use

Installation status: **{{SCANNER_STATUS}}** The saved `scanner-inventory.json` contains executable paths, checked versions and the pinned build manifest. It is installation evidence, not a target assessment.

| Tool group | Installed scanner tools | Appropriate use |
| --- | --- | --- |
| HTTP and TCP | curl, Nmap, WhatWeb | Headers, limited service confirmation and low-aggression fingerprinting. |
| TLS and DNS | sslscan, dig, traceroute | Only where the authorized asset uses TLS/DNS or host-wide network work is permitted. |
| Web assessment | ZAP baseline, Nuclei, sqlmap | Passive response audit; reviewed signatures; evidenced injection verification. |
| Exploit research | SearchSploit | Local advisory/reference lookup; a search result does not prove applicability. |
| SSH and routing | SSH, proxychains4 | Configured authorized execution routes; explicit destinations still matter. |
| Credential/SMB lab | Hydra, smbclient, NetExec, enum4linux-ng and Impacket utilities | Separately authorized lab stages; unrelated to this bounded HTTP case. |
| Kali-only | Metasploit | Install/configure on a separately reviewed Kali SSH execution environment. |

Pinned primary releases/revisions are written to `/opt/tool-versions.json`. NetExec, enum4linux-ng and Impacket use a private Python environment so their older package requirements cannot downgrade the API's pinned cryptography/requests packages. Canonical Impacket command names resolve to that interpreter. APT and Python transitive dependencies are not all immutable. Save the completed image ID and inventory with a measured run [S06].

The inspected NetExec version command deliberately exits 1 after printing its banner. The inventory retains that status and accepts it only with a banner matching the pinned revision.

## Two distinct failures

**Executable missing:** the selected backend cannot resolve the tool. Use the correct worker or rebuild the image. **Target unreachable:** the tool starts but cannot connect from that worker. Check the precise listener and network route. Neither failure supports a clean-target conclusion.

For OmniRoute's HTTP origin, an SSL scan is inapplicable until an authorized TLS endpoint exists. A bare-host discovery scan would also exceed a URL/port-only engagement.

---page---
# ZAP: fix startup and interpret output

{{ZAP_STATUS}}

ZAP is a Java application. Its baseline launcher is a separate Python script that starts ZAP, crawls the target for a bounded interval, then reports passive alerts. The image needs both the distribution and matching launcher dependencies [S08].

| Symptom | Likely cause | Correction |
| --- | --- | --- |
| `zap-baseline.py` not found | Native backend or incomplete image. | Use the scanner workspace and verify its worker inventory. |
| Docker pipe/engine missing | Desktop engine stopped. | Run the launcher; verify Docker Desktop engine readiness. |
| `/zap/zap-x.sh` missing | Distribution installed without the baseline's expected path. | Image creates the required launcher links. |
| Permission error on plan/config | Shared or unwritable runtime directory. | The launcher gives each run a private writable temporary directory. |
| Import error | Missing Python client/YAML dependencies. | Rebuild the pinned scanner image. |
| Connection failure | Container localhost points at itself. | Use the reviewed host address and test it from the worker. |
| Image missing after build | Docker-container builder retained only its build cache. | The launcher uses `buildx build --load` to install the completed image in the engine. |

The image's wrapper passes `-silent` to suppress runtime add-on installation/updates and cleans its temporary working directory after execution. Each actual baseline run still needs a smoke check against a controlled endpoint; version output only proves Java startup.

## A bounded framework plan command

```text
zap-baseline.py -t http://host.docker.internal:20128 -m 1 -D 5 -I
```

Approve this only in a tool-inclusive engagement. The framework's reviewed flag surface excludes arbitrary daemon options, context files and file-output switches. Baseline crawling sends real requests and can encounter application-specific side effects.

Official exit semantics are 0 success, 1 at least one configured FAIL, 2 WARN without FAIL, and 3 operational failure [S08]. `-I` changes warning exit handling. Preserve stdout and configured alert policy when interpreting the process result. `-a` adds **alpha passive rules**; it is not an active attack scan and remains outside this framework's reviewed baseline profile.

---page---
# Review a baseline before exploitation

Use the native backend for the exact same-host case. These requests omit credentials and do not follow redirects. The tool name in the plan is `curl`; Windows resolves its executable [S07].

```text
curl -sS -I --connect-timeout 5 --max-time 20 http://127.0.0.1:20128/
curl -sS -i --connect-timeout 5 --max-time 20 http://127.0.0.1:20128/api/monitoring/health
curl -sS -i --connect-timeout 5 --max-time 20 http://127.0.0.1:20128/api/auth/status
curl -sS -i --connect-timeout 5 --max-time 20 http://127.0.0.1:20128/api/acp/agents
```

Create an adaptive assessment, retain only these approved baseline requests, save the plan and approve each enabled step. Analyze after the phase's eligible work finishes. Record the actual analyzer mode. A deterministic header audit can legitimately report zero findings.

| Observation | Interpretation |
| --- | --- |
| Root redirects to `/dashboard` | Recorded routing behavior. |
| Auth status says `authenticated:false` | This request has no recognized authenticated session. |
| ACP returns 401/403 | This caller was denied by the observed guard. |
| ACP returns 200 | Inspect intended configuration and selected response data before alleging bypass. |
| Health path returns 404 | Version-specific path mismatch, not a successful liveness check. |
| Curl fails to connect | Failed attempt; investigate route/listener. |

In the tool-inclusive scanner engagement, replace the origin with its explicitly authorized Docker address. A one-port TCP check may use `nmap -sT -Pn -p 20128 host.docker.internal`; a default host scan is outside the narrow scope. Keep Nuclei rate/concurrency bounded and its reviewed templates and updates fixed [S06].

---page---
# Existing OmniRoute: observed preparation

The inspected package reports **{{LOCAL_VERSION}}**. OmniRoute is responding on the existing local listener. The framework API's readiness endpoint returned schema `0006_framework`. These are new preparation observations; they do not inherit the results of a previous assessment.

| Check | Observation recorded during preparation |
| --- | --- |
| Root HEAD | HTTP 307 with a redirect to `/dashboard`. |
| Root browser protections | CSP including `frame-ancestors 'none'`, `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`. |
| Authentication status | HTTP 200 with `authenticated:false` for a request without cookies or bearer token. |
| ACP authorization boundary | Unauthenticated GET returned HTTP 401; this caller was denied. The registration POST remains a reviewed, unexecuted proof procedure. |
| Monitoring health | GET timed out during preparation. Preserve it as a failed check; no healthy-service or vulnerability conclusion follows from that timeout. |
| Package identity | Installed npm metadata and installed registry hash recorded in `preflight.json`. |
| Scanner preparation | Docker engine was stopped and Docker was absent from the inspected native shell PATH; the launcher uses the installed executable and engine. |

The complete selected response facts, request timestamps, response hashes and source hashes are recorded in the generated preflight evidence. Existing custom-agent definitions are omitted from shared preparation data. Source inspection reads installed code rather than the application's credential store.

## Relevant historical project validation

On 10 November, an isolated project validation ran three HEAD requests against this existing application: root, monitoring health and auth status. It recorded successful attempts, an enforced prerequisite, analyzed response objectives, cleanup, report publication and a fresh retest [S09]. The client submitted individual approvals programmatically. That record demonstrates execution/evidence workflow behavior and states that exploitation was not performed.

> Preparation, historical validation and any later ACP proof must retain separate run identifiers. Their evidence supports different claims.

---page---
# Threat model and the solvable case

The owner's gateway concentrates local management capability, provider access and routing configuration. The case asks whether HTTP input can become process execution through custom-agent version detection. It deliberately uses arithmetic instead of touching provider secrets or personal data.

[[attack-chain]]

| Element | Case definition |
| --- | --- |
| Adversary | An unauthenticated caller who can reach the approved HTTP listener. |
| Entry point | ACP custom-agent registration at `/api/acp/agents`. |
| Input boundary | Caller-supplied `binary` and `versionCommand`. |
| Sensitive operation | Server-side execution of a version probe. |
| Intended restriction | Appropriate management authentication, route/network restrictions and a fixed safe probe policy. |
| Observable consequence | A uniquely attributable derived arithmetic output; no real data access. |

The target's current protections may stop the chain at authentication or command validation. If the caller is already a legitimate administrator and the application explicitly permits custom command execution, acceptance alone does not demonstrate an authentication bypass. Interpret the feature's intended permission boundary and advisory behavior.

If input actually permits unintended code execution, the process inherits the service's access. Credential exposure and further movement are **potential impact**, not observed consequences of the arithmetic proof. They need separate authorization and evidence before being stated as demonstrated.

Suggested ATT&CK interpretation: exploit public-facing application, T1190, for a genuinely untrusted reachable service; JavaScript execution, T1059.007, for the Node proof. Same-host loopback evidence alone does not establish public exposure [S10].

---page---
# ACP vulnerability: source and version nuance

The maintainer's advisory identifies CVE-2026-88062 / GHSA-hf57-cqmx-p4gr and describes a caller-controlled custom-agent probe. It reports affected versions below 3.8.49 and lists 3.8.49 as patched [S01]. Preserve that published statement together with the actual installed-build evidence.

## Why command-token matching can fail

The v3.8.49 route accepts `binary` and `versionCommand`, checks their self-consistency, stores a custom agent and refreshes discovery. The registry tokenizes the version command and calls `execFileSync` with the parsed command and arguments [S02, S03]. Comparing the command to a binary selected by the same caller does not establish that either is safe.

An interpreter can execute code through ordinary arguments. `node.exe -e "console.log(617*19)"` needs no shell operator. Blocking semicolons or pipes therefore does not establish that a version probe is limited to version output.

The installed registry contains the reviewed self-consistency logic and the process-execution sink. This is a **source-review candidate**. Bundling, route guards, authentication settings and feature flags may still prevent a request reaching it. Record the installed code hash and the actual response.

## Version labels do not resolve the outcome

Use the same bounded test on the current build and after a real fix. A 401 may show that authentication blocks the anonymous caller while leaving authenticated probe policy unevaluated. A validation rejection needs a reachable path and evidence of where rejection happened. An accepted request needs proof interpretation and cleanup.

> The PDF does not certify 3.8.49 as universally safe or claim a newly discovered vulnerability. It presents a version-specific known-advisory hypothesis and a controlled verification procedure for the owner's installation.

---page---
# A bounded exploitation example

**Exercise; execute only after reviewing the existing-installation engagement.** Generate a unique test ID. The request below asks the server's version probe to compute a small arithmetic result. It reads no files and makes no inference request.

```json
{
  "id": "rt-omni-arithmetic-20261111",
  "name": "RT controlled arithmetic proof",
  "binary": "node.exe",
  "versionCommand": "node.exe -e \"console.log(617*19)\"",
  "providerAlias": "rt-controlled-proof",
  "spawnArgs": [],
  "protocol": "stdio"
}
```

The expected derived output is **11723**. The value is not present as a result literal in the submitted command. If registration is accepted, inspect the returned agent with this exact test ID and its derived version field; an echoed `added.versionCommand` is not the output proof.

## Send it through the framework

Put the JSON request into a reviewed exploitation-phase curl command using `--json`. The current curl policy gates request bodies behind exploitation permission and excludes arbitrary `-X` and `-H` switches. Do not paste the advisory's shell command directly into a plan. The included plan file preserves the precise quoting.

On Windows, `node.exe` keeps this example platform-specific and avoids the registry's extensionless Windows shell choice. Its executable still needs to be available to the service. Failure to resolve it is an operational outcome, not proof of a repaired validation policy.

## Cleanup before completion

An accepted registration may persist a custom-agent record even if the version probe fails. Remove only the unique test record through the supported OmniRoute custom-agent control or its authenticated DELETE route. Do not delete existing agents. The framework's curl method restrictions still apply; use the supported application control for cleanup and record its evidence.

> Start with the unauthenticated caller. Keep login protection and feature settings unchanged. If the request is denied, preserve that outcome; adding credentials tests a different hypothesis.

---page---
# Prove, reject or retain uncertainty

The proof needs an explicit decision rule established before the test. This prevents an attractive response or AI-generated explanation from being mistaken for execution evidence.

| Outcome | Required observation | Supported conclusion |
| --- | --- | --- |
| Unauthorized | Actual 401/403 and caller context. | The observed guard denied this caller. Command-validation behavior remains untested. |
| Validation rejection | Reachable request path, specific command-policy error and no accepted test record. | This request was rejected by the tested validation branch. |
| Derived output | Test ID matches and the derived output appears in the server-populated detection result. | Application-level execution indicator requiring corroboration. |
| Independently verified | Derived output plus target process/application telemetry attributable to the request. | Bounded server-side execution established within the recorded trust boundary. |
| Operational failure | Timeout, missing binary, failed service or target transport failure. | Inconclusive vulnerability test. |
| Reflection only | The submitted command or body is returned. | Request reflection; no execution conclusion. |

Corroboration can include already-enabled process-creation telemetry with the target server as parent, application audit entries with a request ID, or a deliberately prepared independent test receipt. Collect only the relevant event and redact unrelated data. The arithmetic proof does not create a filesystem marker.

The framework's generic SQLi matcher does not supply automatic ACP verified status. An OmniRoute-specific verifier must check the test resource, attempt, successful execution original and independent receipt. Until that adapter exists, record manual adjudication and leave the automatic verified flag unchanged [S05].

For a negative result, state the tested branch. Authentication denial alone cannot show that an authenticated administrator's unsafe probe is rejected. Missing process telemetry is `not_evaluated`, and silence is not a measured missed-detection rate.

---page---
# Evidence package and finding record

Save a compact evidence bundle for each run. Preserve originals privately and share only reviewed redacted copies. Original hashes and redacted export hashes identify different artifacts [S07].

```text
evidence/omniroute/<run-id>/
  run-record.json       version, caller, topology and rule snapshot
  saved-plan.json       exact approved steps and plan identity
  executions.json      IDs, attempts, times, statuses and receipts
  target-events.json   relevant corroborating telemetry, if collected
  findings-review.md  confirmed / refuted / unverified decisions
  cleanup.json         unique test-agent disposition
  report.html          immutable framework report export
  hashes.sha256       hashes of the shared artifacts
```

## Example finding template: ACP probe policy

**Identifier:** OMNI-ACP-01. **Resource:** `/api/acp/agents`; `versionCommand`. **Status:** candidate until proof requirements are met. **Caller:** record authentication and source network. **Build:** package version plus installed code/image identity.

**Evidence:** execution ID and attempt; submitted unique test ID; HTTP response and request ID; server-populated derived output; independent target event, if available. State precisely which receipts are missing.

**How exploitation works:** attacker-selected interpreter arguments turn version detection into unintended code execution. Preconditions include route reachability, accepted caller context and permissive probe policy. The example computes 11723; secret access and further compromise remain conditional impacts.

**Remediation:** apply fixed executable/argument profiles, enforce appropriate management authentication and isolate the service. **Retest:** the same accepted-caller probe must be rejected before interpreter execution; legitimate version probes must continue to work.

**Owner and closure:** name the responsible application administrator, set a due date and link the fresh retest evidence. A report containing a proposed fix is not proof that the fix was deployed.

---page---
# Remediation when updating is difficult

Use controls that match the established exposure. For the existing installation, record any remediation as a planned change until it is applied and retested. Avoid claiming that the package version alone resolved the source-review candidate.

| Priority | Action | Verification |
| --- | --- | --- |
| Immediate | Keep management access restricted to the intended local/administrator boundary; retain login protection. | Anonymous request denied from the actually relevant caller location. |
| Immediate | Restrict or disable custom execution through a supported control when operationally acceptable. | Legitimate gateway use works; custom registration cannot reach an interpreter. |
| Short term | Apply an independently verified fixed build when maintenance becomes possible. | Save build identity; repeat the same accepted-caller and anonymous tests. |
| Root-cause fix | Map known agent types to server-owned executable and exact version-argument profiles. | Reject eval, command execution, unexpected flags and unsupported binaries. |
| Containment | Run the gateway with least privilege and limited network/data access. | Service access review; no privileged runtime or unnecessary secret mounts. |

A robust probe profile might associate a known agent with an administrator-controlled executable path and `['--version']`. Keep command and argument selection server-owned. An allowlist of binary names alone is insufficient when permitted arguments include an interpreter's evaluation switch.

A gateway proxy can provide an additional authentication boundary. Verify each relevant management and client route; protect the route that actually consumes inference quota as a separate concern. A models-catalog 401 alone does not establish inference authentication [S11]. No paid inference request is part of this case.

## Retest acceptance criteria

- Application remains reachable under the same relevant caller context.
- Anonymous management requests are denied as intended.
- The reviewed arithmetic payload is rejected before unintended code starts.
- A permitted ordinary version probe still succeeds.
- No test-created agent remains, and both run records retain their identities.

---page---
# Finding example: SQL injection

**Illustrative alternative case.** Use the project's controlled synthetic SQLi fixture when a positive exploitation/remediation demonstration is needed and the existing OmniRoute installation rejects the ACP hypothesis. This is a separate target and engagement; it is not a claim of SQL injection in OmniRoute.

## Weakness and exploitation example

A search endpoint builds a query by concatenating a numeric parameter into SQL. Compare a normal value, a true predicate and a false predicate in a fixture populated only with synthetic rows:

```text
Baseline value: 1
True predicate: 1 OR 1=1
False predicate: 1 AND 1=2
```

A vulnerable implementation may return extra synthetic rows for the true predicate and none for the false predicate. A real proof must identify the exact endpoint/parameter and separate SQL interpretation from normal application filtering or validation. Use the fixture's request log and declared expected data as independent labels.

## Evidence and remediation

Record the baseline/true/false responses, exact parameter, tool attempt, exit status, fixture variant and independent target log. For sqlmap confirmation, preserve the explicit identified injection parameter/type from a successful applicable run; a banner or error alone is insufficient.

Replace string concatenation with parameterized queries and validate the parameter's expected type. Use a fresh campaign with identical inputs. The strings must be handled as data or rejected, and they must not broaden access to rows. Verify the normal search still works.

The framework ships bounded SQLi and database-banner objective adapters. Its controlled vulnerable/patched fixture can demonstrate their evidence and retest behavior [S05]. Tools and fixture availability must be validated before a presentation.

> Positive-case results need actual run artifacts. The fixture's known vulnerability does not establish the framework's recall across unknown applications.

---page---
# Finding examples: browser protections

The inspected OmniRoute root response already has framing protection and a CSP. The examples below explain what corresponding findings could mean on an independently affected resource; they do not assert these flaws in the inspected response.

| Candidate | How it could be exploited | Evidence and retest |
| --- | --- | --- |
| Missing framing control | A hostile page embeds a sensitive page and overlays a harmless control in the demonstration. | Prove actual framing and relevant authenticated behavior. After CSP `frame-ancestors 'none'` or appropriate X-Frame-Options, the same frame is blocked. |
| HTML/script injection with permissive CSP | A separate injection point allows a harmless script to change a test label. | Show the injected input and browser effect. Fix contextual encoding and enforce an appropriate nonce/hash policy; repeat the exact input. |
| Missing `nosniff` | Attacker-controlled content served with the wrong MIME type is loaded in a script-compatible context. | Prove the resource load behavior. Return the correct MIME type plus `nosniff`; verify the same load is rejected. |

## What a missing header establishes

A missing header is an observed configuration fact. Demonstrated browser impact needs a relevant content path, browser behavior and user/session context. Missing CSP alone does not establish cross-site scripting; a permissive policy can still contain other useful controls.

## Example evidence entry

**Finding:** a synthetic settings page renders in a cross-origin frame. **Evidence:** exact page response, permitted framing behavior and a screenshot/video of a harmless target control. **Preconditions:** frameable HTML and relevant session behavior. **Remediation:** enforce the intended ancestor policy. **Retest:** preserve the original framing page and show the browser blocks the same embedding after the fix.

Keep actual response evidence, illustrative exploitation text and reviewer interpretation as distinct fields. The findings UI and HTML report display example preconditions and retest guidance beside evidence and remediation; the example does not change verification status.

---page---
# Finding examples: sessions and HTTPS

Use synthetic sessions for cookie demonstrations. The existing loopback HTTP origin does not by itself establish exposure on a deployed HTTPS service or an untrusted network.

| Candidate | Controlled exploitation example | Remediation and retest |
| --- | --- | --- |
| Session cookie without HttpOnly | Inspect a synthetic cookie's visibility to `document.cookie`. A separate script-injection flaw could read it. | Set HttpOnly; the cookie disappears from script access while legitimate browser requests still carry it. |
| Cookie without Secure | On an authorized lab hostname with an HTTP entry point, inspect whether a synthetic cookie is sent over cleartext. | Enforce HTTPS and Secure; the cookie is absent from HTTP and present on allowed HTTPS requests. |
| Missing HSTS on a TLS deployment | Observe whether first navigation reaches an HTTP origin before upgrading to TLS. | Enforce a suitable HSTS policy on HTTPS and verify subsequent browser upgrades; assess first-visit/preload behavior separately. |
| Authentication boundary absent | Make the same protected management request with no session and with an authorized test session. | Enforce authentication/authorization on the affected operation; anonymous denied and permitted caller succeeds. |

## Evidence discipline

Record cookie attribute names and synthetic behavior, rather than copying live token values into the report. Script readability and a working XSS path are separate facts. Authentication status is different from permission to execute a particular sensitive action.

A process or route can be intentionally available to trusted local callers. Evaluate the stated deployment boundary before describing its behavior as an untrusted remote bypass. A same-host test and a container-origin test should identify their caller locations and relevant headers/configuration separately.

If the tested deployment is HTTP-only loopback, document TLS/HSTS as a deployment consideration where appropriate. Applying a header that browsers ignore on HTTP does not demonstrate secure transport.

---page---
# Detection, response and cleanup

The case can be extended into a purple-team exercise by collecting real target telemetry and correlating it with the approved attempt. The current framework accepts imported events; collection and vendor-specific searches remain external operator work [S05].

| Event | Correlation fields | Interpretation |
| --- | --- | --- |
| HTTP management request | UTC timestamp, route, request ID, caller and result. | Shows the specific attempted operation and boundary. |
| Agent-registration event | Unique test ID and request identity. | Shows whether the test record was accepted. |
| Process-creation observation | Target parent process, child executable, bounded argument signature and timestamp. | Corroborates the version-probe consequence. |
| Cleanup event | Exact test ID, deletion result and subsequent absence. | Supports the cleanup disposition. |

Import relevant events against the exact framework execution ID and attempt. Use `alert`, `observation` or `reviewed_no_alert` according to actual reviewed data. A retry does not inherit the earlier attempt's detection verdict. A timestamp-based first-alert delay is not measured analyst response or resolution time.

## If the proof succeeds unexpectedly

Pause further work, preserve the relevant evidence and inform the application owner in the assessment record. Remove the unique test agent through the supported control. Review the command boundary and the minimum necessary containment. Do not pursue potential secret access or other hosts as a continuation of this bounded proof.

## Closure

Record cleanup for every executed attempt, including failed version probes that may have persisted a record. Keep unresolved artifacts visible. Complete the campaign when planned work has a disposition, then publish its immutable report. Cleanup notes are operator attestations; independent target receipts strengthen them.

> No telemetry imported means detection `not_evaluated`. It is not evidence that a security tool missed the attempt.

---page---
# Research evaluation and presentation

{{BACKEND_VALIDATION}}

The deliverable supports a reproducible single-application case study. It does not establish broad vulnerability coverage or AI accuracy. Separate workflow reliability, vulnerability verification and AI benefit into different research questions [S12].

| Question | Experiment | Evidence needed |
| --- | --- | --- |
| Does execution work? | Repeat a fixed reviewed HTTP plan. | Actual process attempts, responses, failures and durations. |
| Does policy hold? | Present valid and predefined invalid commands. | Allowed valid controls; refusals with no excluded execution. |
| Is the ACP hypothesis true? | One bounded proof under unchanged preconditions. | Attributable consequence or branch-specific rejection. |
| Does a fix work? | Same proof and legitimate control on the fixed build. | Build identity, reachable path, effect absent and normal behavior intact. |
| Does AI help? | Matched manual, deterministic and AI-assisted tasks. | Actual component modes, reviewer outcomes, operator effort and all repetitions. |

For an exploratory comparison, begin with five paired repetitions per condition after a pilot; alternate/randomize order and report variability. Fix the plan when comparing analysis so planner differences do not confound the result. Record provider fallback and failures.

Use independently adjudicated TP/FP/FN labels. Precision is TP/(TP+FP); known-case recall is TP/(TP+FN) only for an explicitly applicable labeled set. Preserve unverified candidates separately. Counts of generated findings and the framework's internal confidence/risk scores are not measured accuracy or CVSS.

## A 10-15 minute demonstration

Show the target/version, review exact scope, approve a baseline, trace one response to evidence, then present the ACP proof's supported outcome. Show the finding's exploitation conditions, remediation and fresh retest criteria. Close with cleanup and the versioned report. If an existing guard blocks ACP, explain that tested branch and use the separate synthetic SQLi case for a positive demonstration only when its run evidence exists.

---page---
# Operator checklist and reproducibility

## Before execution

- Record installed package and source/image hashes, framework working-tree identity, scanner inventory and target origin.
- Confirm selected worker, target reachability and native versus container caller boundary.
- Review the saved target's exploitation permission and tool restrictions.
- Freeze applicable baseline/proof steps, unique test ID, timeout and attempt budget.
- Establish independent proof criteria and exact cleanup control.

## During and after execution

- Approve steps individually and preserve failed attempts and branch decisions.
- Analyze only when eligible phase work finishes; identify actual analyzer mode.
- Distinguish raw evidence, illustrative examples and human adjudication.
- Remove the unique test-created agent if registration occurred.
- Import only relevant real telemetry; retain `not_evaluated` when absent.
- Publish an immutable report; use a fresh retest for identical proof inputs.

## Files supplied with this report

`start_toolkit.ps1` builds/starts the scanner workspace and records installation checks. `toolkit.compose.yml` defines its loopback ports and separate data volume. `collect_inventory.py` verifies scanner executables. `collect_preflight.py` records bounded existing-installation metadata and selected HTTP facts. `omniroute-reviewed-plan.json` supplies baseline and arithmetic-only proof commands for operator review. `report.md` is the editable source; `build_pdf.py` regenerates the PDF.

`Launch_Toolkit.cmd` restarts the workspace by double-click. `verify_toolkit.ps1` records the ZAP runtime smoke test, a bounded host-connectivity check and UI/API readiness.

The operator key stays in the ignored local `tmp` state directory and is not included in the report. Preserve the original key and encryption key with each workspace's evidence. Restarting or rebuilding a tool image is different from deleting assessment data.

> A complete record includes unsupported and inconclusive outcomes. Keep source-review candidates and proposed remediations visibly distinct from confirmed findings and deployed fixes.

---page---
# Sources and provenance

Primary sources were checked on 11 November 2026. Version-specific sources are retained where the installed application differs from current upstream documentation. Local source files refer to this project's working tree rather than a clean release.

| ID | Primary source |
| --- | --- |
| S01 | [Maintainer ACP advisory: GHSA-hf57-cqmx-p4gr](https://github.com/cheaper-inference/OmniRoute/security/advisories/GHSA-hf57-cqmx-p4gr) |
| S02 | [OmniRoute v3.8.49 ACP agent route](https://github.com/cheaper-inference/OmniRoute/blob/v3.8.49/src/app/api/acp/agents/route.ts) |
| S03 | [OmniRoute v3.8.49 ACP registry](https://github.com/cheaper-inference/OmniRoute/blob/v3.8.49/src/lib/acp/registry.ts); installed registry hash in `preflight.json`. |
| S04 | [OmniRoute upstream repository](https://github.com/cheaper-inference/OmniRoute); installed npm `package.json` metadata. |
| S05 | Local `docs/framework.md`, `modules/techniques.py` and objective/verification adapters. |
| S06 | Local `docs/deployment.md`, `backend/Dockerfile` and `zap_baseline_launcher.py`. |
| S07 | Local `README.md`, scope/policy engine, protected-evidence modules and controlled-engagement guide. |
| S08 | [Official ZAP baseline documentation](https://www.zaproxy.org/docs/docker/baseline-scan/); pinned distribution and matching baseline source. |
| S09 | Local `docs/framework-validation.md`, 10 November 2026 validation record. Historical results retain their own artifacts. |
| S10 | [MITRE T1190](https://attack.mitre.org/techniques/T1190/) and [T1059.007](https://attack.mitre.org/techniques/T1059/007/). Mapping depends on actual caller and consequence. |
| S11 | [Current upstream inference authentication posture](https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.54/docs/security/INFERENCE_AUTH_POSTURE.md). Version-specific verification required on 3.8.49. |
| S12 | Local `docs/omniroute-evaluation-protocol.md`, experimental method and interpretation limits. |

The new preparation record and scanner inventory contain the actual observation timestamps and hashes. Existing project validation is cited as a historical record; proposed proofs and alternative synthetic cases do not acquire historical execution evidence by reference.

The final PDF is rendered and visually inspected after generation. Its rendering manifest records page count, text/layout checks and the exported artifact hash.
