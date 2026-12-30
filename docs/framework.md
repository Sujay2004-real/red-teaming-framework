# Operator guide

[← Product overview](../README.md) · [Deployment](deployment.md)

<picture>
  <source media="(max-width: 600px)" srcset="assets/workflow-mobile.svg">
  <img src="assets/workflow.svg" alt="Assessment workflow from scoped planning to evidence and reports">
</picture>

| Choose | Use it when | Plan behavior |
| --- | --- | --- |
| **Scenario campaign** | Repeating a versioned web or network workflow | Fixed commands and dependency branches |
| **Adaptive assessment** | Starting from an engagement letter, target or prompt | Unexecuted steps remain editable while idle |

## Start and upgrade

Follow [deployment](deployment.md). A ready API reports schema
`0006_framework` at `GET /ready`; worker inventory is in **Settings**.
For an existing installation, follow [upgrade and recovery](protected-evidence-upgrade.md)
and keep the same encryption key available to the API and workers.

## Operator workflow

1. **Scope:** import the engagement letter or register a target. Review its
   allowed/excluded addresses, dates, tool restrictions and verification permission.
2. **Plan:** choose a version in **Scenarios**, bind its inputs and select
   **Review scenario plan**. For adaptive work, create an assessment in **Assessments**.
3. **Review:** inspect each command and required tool. Changing scenario inputs
   clears the preview; save adaptive edits before approval.
4. **Execute:** approve eligible steps in **Plan**. Waiting/skipped branches are
   locked. Inspect recorded output and attempt history in **Activity**.
5. **Analyze:** analyze each phase once its eligible steps reach terminal states.
   Inspect **Findings**, assign an owner and record remediation/retest evidence.
6. **Close:** for a scenario, record per-attempt cleanup in **Workflow**, complete
   the campaign, check **Test coverage**, then publish the report in **Report**.
7. **Retest:** create a fresh campaign with the same scenario and bindings.
   Compare results once both runs have matching analyzed phases.

## Reports and PDF export

A report opens with a one-page summary and the five findings to fix first.
Test coverage and prioritized findings follow, each finding with its owner,
status and due date as recorded at publication. The plan, commands and raw
output are in the appendix. Per-line output explanations stay in **Activity**.

**Test coverage** counts a check only when its command finished. Failed,
timed-out, disabled, deleted and unexecuted steps are listed as gaps.

To export a PDF, select **Save as PDF** in **Report history**, then choose
"Save as PDF" as the printer. Collapsed sections are opened first. Reports
published before this layout keep their original content; generate a new version.

## Campaign controls

| Action | Effect |
| --- | --- |
| Pause | Cancels active and queued work; keeps the campaign resumable |
| Resume | Reopens the campaign; cancelled attempts still need individual re-approval |
| Stop | Ends that run permanently |
| Complete | Records reviewed cleanup and workflow closure |
| Retest | Starts a new run with empty execution evidence and verdicts |

Completion does not imply every objective succeeded. Reports retain failures,
skipped branches and missing coverage. Cleanup is an operator attestation for
each attempt; retrying a prerequisite after its dependent executed requires a retest.

## Scope boundaries

| Scope | Authorizes |
| --- | --- |
| Host or CIDR | Host-level work inside the approved host/network |
| `host:port` | That service port, without whole-host discovery |
| Full HTTP(S) URL | Matching scheme, host, port and path prefix |

Exclusions and engagement restrictions apply throughout. Explicit TCP port
scans require `-Pn` and authorized ports. Commands are checked at plan review,
approval and worker execution; discovered hosts never expand permission.
See the [security model](priority_security_fixes.md).

## Evidence and review

Objectives use approved execution evidence. HTTP responses and service banners
describe observations, not proof of a vulnerability. SQL-injection confirmation
must match the executed endpoint and parameter. Missing detection telemetry is
shown as unevaluated; exported SIEM/EDR events can be imported through the API.
Resolving a finding requires retest evidence; accepting risk requires justification.

<details>
<summary><strong>Custom scenarios and technique extensions</strong></summary>

### Scenario format

This example works with native curl and can assess any explicitly scoped URL:

```json
{
  "schema_version": 1,
  "id": "team.http-review",
  "version": "1.0.0",
  "name": "HTTP response review",
  "description": "Observe a designated application response.",
  "inputs": {
    "endpoint": {"type": "url", "label": "Application endpoint"}
  },
  "steps": [
    {
      "id": "response",
      "technique": "http.headers@1.0.0",
      "inputs": {"url": "{{endpoint}}"},
      "verify": {"kind": "http_response", "endpoint": "{{endpoint}}"}
    }
  ]
}
```

Input types are `url`, `host`, `ports` and `parameter`. Bindings replace whole
values, not substrings inside shell commands. Technique versions are explicit.
Steps must be in phase order and dependencies must reference earlier IDs;
duplicate IDs, cycles, unknown adapters and mismatched input types are rejected.
An objective must match its node's technique and bound target. Response and
injection objectives use that node's execution; a database-banner objective
requires its own banner evidence and may use prior injection confirmation.

Use `depends_on: [{"step": "response", "condition": "succeeded"}]` to branch.
Conditions are `succeeded`, `failed`, `completed` and `verified`. A verified
dependency must have an objective in an earlier phase. An optional
`stop_on_failure: true` prevents further steps until the failure is resolved.

Changing a published workflow requires a new version. Existing runs retain
their definition, bindings, definition digest and compiled-plan digest.

### Extending techniques and objectives

Add a reviewed `Technique` to [techniques.py](../backend/modules/techniques.py). Its adapter declares the
tool, phase, input types, argument template, ATT&CK references and cleanup
instructions. The existing command policy must independently support the
operation. Scenario authors cannot expand the command policy.

Add objective validation and parsing in [objective_adapters.py](../backend/modules/objective_adapters.py) and
the evaluation dispatcher in `campaign_objectives.py`. A verifier must locate
the exact endpoint/resource, use approved successful execution originals,
honor analyzed phases, and return execution/attempt/hash receipts. Include
positive, negative, failed-tool, wrong-resource and missing-evidence cases.
Never use model-authored finding text as proof.

</details>

## API reference

Request formats and routes are maintained in the [API reference](api-reference.md):
[scenarios and campaign controls](api-reference.md#scenarios-and-campaign-controls),
[team and workers](api-reference.md#team-and-workers).
