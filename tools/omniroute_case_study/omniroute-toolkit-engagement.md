# OmniRoute scanner baseline - engagement reference OMNI-TOOLKIT-20261111

The operator owns the existing local OmniRoute application. This engagement
permits a bounded baseline from the scanner container after verifying target
reachability. It does not alter the application's version, authentication,
provider settings or existing agent records.

Authorized target: http://host.docker.internal:20128

Allowed scope: http://host.docker.internal:20128

Tools authorized: curl, whatweb, zap-baseline.py.

Permitted work: sequential HTTP header inspection, WhatWeb aggression 1 with
redirect following disabled, and the ZAP passive baseline with a one-minute
traditional crawl and no credentials. ZAP's baseline crawl sends actual requests;
the operator must review the application's applicable crawl surface first.

Example commands for review in the scanner framework workspace:

```text
curl -sS -I --connect-timeout 5 --max-time 20 http://host.docker.internal:20128/
whatweb -a 1 --follow-redirect never --color=never http://host.docker.internal:20128
zap-baseline.py -t http://host.docker.internal:20128 -m 1 -D 5 -I
```

Review and save these enforceable values before approval: full HTTP origin as
primary target and sole allowed scope; exploitation disabled; aggressive lab
mode disabled; maximum attempts 20; rate limit 10. Prohibit other tools in this
baseline. A parsed letter badge does not by itself enforce every prose condition.
The HTTP origin identifies a separate target record from a same-host loopback
engagement; inspect the saved record's permissions.

Out of scope: other host ports, other applications, LAN/external targets, paid
inference, provider credentials, management cookies, database exports, active
attacks, brute force, shell access, persistence and application configuration
changes. Do not follow links into another origin. Stop on unrelated sensitive
data or unexpected instability; disclose any missing crawl/egress control.

Retain each command, execution attempt, exit code, duration, response and analyzer
mode. A missing scanner or unreachable target is a failed check. Passive alerts
are candidate observations requiring finding-specific review. ZAP warnings can
be successful scan output and do not automatically establish exploitation.

The case-study's ACP arithmetic proof belongs to its separate native controlled-
exploitation engagement. It is not authorized by this passive baseline letter.
