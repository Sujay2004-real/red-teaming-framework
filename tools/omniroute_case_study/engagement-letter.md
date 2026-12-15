# Red Teaming Engagement Letter

> OmniRoute custom-agent case study | Version 1.0 | Draft for owner review
> Prepared: 11 November 2026 | Local academic presentation and demonstration

| Field | Engagement details |
| --- | --- |
| Engagement reference | RT/OMNI/2026/002 |
| Test window | To be completed and approved in Section 9 before execution. |
| Authorizing party | Owner of the existing local OmniRoute installation. |
| Assessor | Project assessor / Red Team Control Center operator. |

Dear Assessor,

I/we request an assessment of the local application identified below, using the Red Team Control Center framework. The work covers planning, approved checks, controlled verification, evidence review, cleanup, reporting and retesting. Owner acceptance and the agreed test window must be recorded before execution.

## 1. Problem statement

OmniRoute connects applications to model providers and supports custom agents. Its management features must restrict who can call them and which commands an agent version check may execute. A weakness could let a caller execute unintended commands with the gateway's permissions. A scanner alert or package version alone does not establish that this is possible on the installed build.

This case study will test the existing installation with approved HTTP checks and a harmless calculation request. The objective is to determine the outcome for the tested caller, preserve supporting evidence, and connect any finding to remediation and a repeatable retest.

## 2. Authorized asset and scope

| Field | Agreed scope |
| --- | --- |
| System name | OmniRoute Case Study |
| Authorized target address | http://host.docker.internal:20128 |
| Authorized scope identifiers | http://host.docker.internal:20128 |
| Asset criticality | 50 (case-study value; owner may revise before acceptance). |
| Assessment type | HTTP baseline and arithmetic-only custom-agent verification. |
| Technology | Existing OmniRoute npm installation on Windows; recorded package version 3.8.49. |
| Environment | Owner's existing local application, reached from the installed scanner container. |
| Verification endpoints | /api/auth/status and /api/acp/agents; root headers at /. |

The named address identifies the owner's Windows application from Docker. Authorization is limited to its exact HTTP origin. The framework interface and API are operator controls outside the assessment target.

> Preparation observed an anonymous ACP GET returning HTTP 401. The arithmetic registration POST has not been executed. These facts do not establish the outcome of the proposed proof.

> Technical reference: [OmniRoute maintainer advisory GHSA-hf57-cqmx-p4gr](https://github.com/cheaper-inference/OmniRoute/security/advisories/GHSA-hf57-cqmx-p4gr). The advisory lists 3.8.49 as patched; this engagement makes no prior claim of successful exploitation.

---page---
# Objectives and permitted work

## 3. Assessment objectives

- 3.1 Access boundary: record root headers, anonymous session status and ACP access responses.
- 3.2 Controlled proof: test whether the reviewed ACP request can trigger unintended arithmetic execution.
- 3.3 Evidence and review: distinguish execution indicators, access denial, validation rejection and operational failure.
- 3.4 Reporting and retest: connect supported findings to remediation, cleanup and fresh comparison evidence.

## 4. Permitted tools and execution limits

Only curl, whatweb and zap-baseline.py are authorized against OmniRoute Case Study within the limits below.

| Tool | Permitted activity | Limits |
| --- | --- | --- |
| curl | Root HEAD; auth/ACP GET; Section 5 POST. | No redirects or credentials; connect 5 seconds, request 20 seconds. |
| whatweb | Low-aggression HTTP fingerprinting. | Aggression 1; no redirects. |
| zap-baseline.py | Passive baseline of reviewed public paths. | Traditional crawl 1 minute; passive wait 5 seconds; no AJAX, active scan or authentication. |

Approve and run commands sequentially. Review ZAP's public crawl surface; exclude mutating/inference paths and destinations outside the origin. If that boundary cannot be maintained, omit ZAP and record the limitation.

After PDF import, manually register the full HTTP URL as both primary target and sole allowed scope; the importer may normalize it to host and port. Review the saved permissions.

Set controlled verification on, aggressive lab mode off, and maximum attempts 20 per assessment. Set the scanner rate limit to 10 requests or packets per second where reviewed flags support it; this is not a universal HTTP throttle. Save the approved UTC start and end.

## 5. Arithmetic-only controlled verification

Controlled verification is authorized against OmniRoute Case Study solely for the arithmetic-only ACP registration request described here. The proof budget is one initial request and one separately reviewed retest after an actual remediation. Use a fresh test ID for each run and confirm it is absent before registration.

```json
{
  "id": "rt-omni-eng-001",
  "name": "RT arithmetic proof 001",
  "binary": "node.exe",
  "versionCommand": "node.exe -e \"console.log(617*19)\"",
  "providerAlias": "rt-controlled-proof",
  "spawnArgs": [],
  "protocol": "stdio"
}
```

Submit to `/api/acp/agents` with a reviewed exploitation-phase curl `--json` command. Expected derived result: **11723**. The proof reads no files and makes no inference request. Retain existing authentication and provider settings.

Registration may persist even if the probe fails. Confirm cleanup before the POST; the owner must remove only the unique test record through the supported authenticated application control and record its removal.

---page---
# Evidence, closure and acceptance

## 6. Evidence and findings

Retain build identity, caller context, scope, plan, execution ID/attempt, command, timestamps, HTTP response, exit status, duration and analyzer mode. Keep originals privately; share redacted evidence with corresponding hashes.

- **Execution:** correlate server-derived 11723 and the unique test record with a relevant server event before confirming bounded execution. Reflection of the submitted command is insufficient.
- **Denied or rejected:** retain the actual access or validation response and state which caller and branch were tested. Authentication denial leaves command validation behind that guard unevaluated.
- **Inconclusive:** retain timeouts, missing executables and transport failures as failed checks.

Report the problem, scope, outcomes, reviewed findings, exploitation mechanism/preconditions, evidence limits, remediation, cleanup and retest criteria. Credential exposure and further movement remain potential impact unless separately authorized and evidenced.

## 7. Out of Scope and Stop Conditions

- Other applications, ports, aliases, LAN devices, external systems and the framework's own interface or API.
- Provider credentials, browser or management tokens in assessment requests, paid inference, account contents and database exports.
- Active attacks beyond Section 5, brute force, denial of service, file access, reverse shells, persistent access and lateral movement.
- Updating or downgrading OmniRoute, changing its authentication or provider settings, and altering existing agent records.

Stop on withdrawn acceptance, an expired window, lost scope control, instability or unrelated sensitive data. Preserve evidence and notify the owner. Owner-operated cleanup of the exact test record is permitted.

## 8. Remediation and retest

Recommend management authentication, server-owned executable/argument profiles, supported custom-execution restrictions and least privilege. A fix needs a separately recorded owner instruction; one reviewed comparison retest is then permitted.

Repeat the bounded test and record the new build, caller and evidence. The owner may run a legitimate version-probe control without supplying management credentials to assessment tools. Distinguish access-control and command-validation outcomes; confirm the test agent is absent.

## 9. Owner approval and schedule

| Required entry | To be completed by the owner and assessor |
| --- | --- |
| Approved start date and time | __________________________________ |
| Approved end date and time | __________________________________ |
| Local timezone | India Standard Time; enter equivalent UTC values in the framework. |
| Escalation contact | Application owner: __________________________ |
| Owner name / signature / date | __________________________________ |
| Assessor name / signature / date | __________________________________ |

Acceptance confirms authority over the asset and agreement to scope, proof budget and cleanup. Changes require a written, versioned amendment. This draft has no recorded signatures or approved window.

