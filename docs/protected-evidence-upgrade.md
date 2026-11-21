# Upgrade and recovery

[Deployment](deployment.md) · [Security model](priority_security_fixes.md)

## Upgrade an existing installation

1. Drain execution work and back up the database, reports and matching
   `REDTEAM_SECRET_KEY` or `data/.secret_key` together.
2. Upgrade the API and worker code together. Keep the same encryption key
   available to both services.
3. Start the API. It applies migrations through `0006_framework`, adopts legacy
   evidence and retires legacy public report files after a successful transaction.
4. Check `GET /ready` and worker heartbeats. External workers wait for schema
   readiness and protected-evidence backfill before claiming jobs.

Generate a new report for a redacted public export. Restricted legacy versions
retain their encrypted original bytes and digest; previously downloaded files
and backups retain their original contents.

## What is retained

| Data | Stored or displayed form |
| --- | --- |
| Approved command, stdout and stderr | Encrypted originals |
| Completed attempts | Separate encrypted archives |
| UI, live output, findings, providers and public reports | Redacted projections |
| Evidence provenance | SHA-256 of the original stdout/stderr pair |
| Published reports | Immutable versions behind a committed current pointer |

Live output publishes complete redacted lines within its buffer bound.
Recovered plan credentials use `$$loot:<id>$$` references. Redaction does not
change the command that executed or classify every arbitrary string as a secret.

## Original evidence access

Administrator credentials, including the bootstrap operator key, can reveal
execution originals, archived attempts, recovered credentials and restricted
legacy reports. Named viewer/operator credentials cannot reveal originals.
Each successful reveal commits an `evidence_access` audit and returns
`Cache-Control: no-store`; wrong keys or unreadable originals return 409.

See the [API reference](api-reference.md) for reveal routes and request formats.

## Recovery and conflicts

| Symptom | Action |
| --- | --- |
| Lost operator key | Set `REDTEAM_API_KEY` through the documented deployment configuration |
| Original reveal returns 409 | Restore the matching encryption key; changing the operator key does not recover it |
| `/ready` returns 503 | Inspect migration/startup logs and the configured worker heartbeat |
| Mutation returns 409 | Reload and review the latest plan/workflow revision before retrying |
| Legacy report download returns 409 | Generate a new redacted report, or use an administrator original reveal |

Analysis commits findings and phase state atomically. Slow provider/report
results are revision-checked before publication; existing report versions remain
immutable. A workflow conflict never automatically re-approves a scanner command.

Use [testing](testing.md) for the current release verification commands.
