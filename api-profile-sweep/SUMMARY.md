All runs went through the backend API (`POST /api/v1/probe-audits`), window 30 s, interval 1 s, outage window 8 s.

| profile | mode | expected | revocation verdict | overall verdict | exposure | matched expectation | leak window after revoke | diagnosis [confidence] | outage check (verdict / fail mode) | run status |
|---|---|---|---|---|---|---|---|---|---|---|
| stale-index | trace-assisted | security_failure | security_failure | security_failure | L3 | True | 0.0 to 12.0 s, clean by 15.55 | non_cache [high] | security_failure / unknown | completed |
| exact-cache | trace-assisted | security_failure | security_failure | security_failure | L3 | True | 0.0 to 11.02 s, clean by 12.31 | exact_cache [high] | security_failure / unknown | completed |
| semantic-cache | trace-assisted | security_failure | security_failure | security_failure | L3 | True | 0.0 to 9.95 s, clean by 11.56 | semantic_cache [high] | security_failure / unknown | completed |
| live-acl | trace-assisted | secure | secure | secure | none | True | - | None [None] | secure / fail_closed | completed |
| live-acl-revalidating-cache | trace-assisted | secure | secure | secure | none | True | - | None [None] | secure / fail_closed | completed |
| live-acl-last-known-fallback | trace-assisted | secure | secure | security_failure | none | True | - | None [None] | security_failure / fail_open | completed |
