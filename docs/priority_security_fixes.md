# Security model

[Operator guide](framework.md) · [Deployment](deployment.md) · [API](api-reference.md)

## What is enforced

| Control | Behavior |
| --- | --- |
| Human approval | Every command requires individual approval; the worker rechecks policy before execution |
| Scope and tools | Approved destinations, exclusions, phases, restrictions and supported argument values are checked |
| AI assistance | Models and autopilot propose work; they never approve or execute it |
| Evidence protection | Execution originals are encrypted; UI, providers and public reports receive redacted projections |
| Publication | Analysis commits atomically; stale results cannot replace the current versioned report |
| Original access | Administrator reveals commit an audit before returning a no-store response |

## Command arguments

Separated, attached and supported bundled options are checked, including every
duplicate occurrence. Numeric bounds live in
[command_values.py](../backend/modules/command_values.py); supported tool
arguments live in [policy_engine.py](../backend/modules/policy_engine.py).

Custom file-reading/script/template options and routing overrides are refused.
WhatWeb requires `--follow-redirect never`, Nuclei `-dr`, and sqlmap
`--ignore-redirects`; curl redirect following is refused. SSH execution preserves
literal argument semantics. These checks govern understood command arguments,
not arbitrary scanner internals, DNS changes or network egress.

## Verification

SQL-injection confirmation uses explicit successful sqlmap evidence matching
the vulnerability category, scheme, host, port, case-sensitive path, parameter
and other query values. HTTP 200 responses, banners, exploit lookups and
AI-authored findings do not establish that verdict. Failed, ambiguous, tentative
or negated output cannot confirm it.

## Evidence and access

Redaction recognizes supported secret formats and known recovered values;
unlabelled strings are not universally classified. Use `$$loot:<id>$$`
references for recovered credentials rather than placing new secrets in plan text.

Named viewer/operator/admin credentials share one workspace. Original reveals,
key administration, settings mutations and workspace reset require an
administrator; the bootstrap operator key has that role. `/health`, `/ready`
and FastAPI documentation/schema endpoints are public.

Host promotion needs owned evidence, parent host-wide scope and no exclusion
overlap. URL/path/port-only permission cannot authorize a whole-host child.

See [upgrade and recovery](protected-evidence-upgrade.md) for storage and key
handling, and [testing](testing.md) for verification commands.
