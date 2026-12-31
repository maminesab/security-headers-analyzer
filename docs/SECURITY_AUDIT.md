# Security audit of 0.3.0

Date: 2026-12-31. Scope: source code, database, containers, backups, CI and dependencies. This was an
internal review with automated tools and manual reading, not an independent penetration test.

**Recommendation: conditional GO.** Nothing known and fixable is left open at high severity. The
conditions are in the last section.

## Fixed

Every weakness marked *test* was first reproduced on the old code. The tests are in
`tests/test_security_regressions.py`, `tests/test_docker.py` and `tests/test_deployment_files.py`.

| Severity | Weakness | Fix | Proof |
|---|---|---|---|
| High | A scanned site could hold a worker for ever by sending one byte, or one interim response, now and then. The worker kept renewing its lease, so nothing recovered it. Two such sites stopped all scans of a default installation | A time limit for each whole request: three times the read timeout, 30 seconds by default | test |
| High | The backup check read only the table of contents. A dump with damaged data was reported as a good backup, and older good ones were later deleted | The whole dump is read before it counts. The checksum is written before the file gets its final name | test |
| Medium | Parallel sign-in attempts could pass the limit, because failures were counted after the password check | Attempts are counted first, under a lock | test |
| Medium | Every IPv6 address counted as another visitor, so one connection had practically unlimited attempts | A /64 network counts as one visitor | test |
| Medium | A sign-in or password change in progress during a password reset could still succeed with the old password | Both only succeed while the checked password is still the current one | test |
| Medium | The current password could be guessed without limit from a stolen session | Same limit as sign-in | test |
| Medium | A change and its audit entry were separate transactions, so a change could remain without an entry | One transaction for both | test |
| Medium | The metadata services of Azure (a public address), and with private targets allowed also those of Alibaba, Oracle, AWS (IPv6) and Google (IPv6), were not blocked | Always refused | test |
| Medium | The application image had 2 critical and 20 high Debian findings without a fix, and 5 high ones in pip. None was found to be reachable | Alpine base with current updates; no pip in the running image. The scan now reports none | scan, test |
| Low | Simultaneous "scan now" requests, or "now" in the schedule form, queued many scans of one target | Check and insert under a lock on the target | test |
| Low | A restore brought back sessions that had been ended since the backup | Sessions are deleted in the restore transaction | test |
| Low | CI actions were referenced by tags, which can be moved | Pinned to commits | test |
| Low | A restore said nothing when the checksum file was missing | It prints a warning | review |

## Checked, no weakness found

- **Access control:** every route names its role, and a test tries every page with every role.
- **CSRF, XSS, redirects:** form token bound to the session, Origin check, automatic escaping, a CSP
  without inline code, exports only as downloads, sign-in never redirects to another site.
- **Sessions:** random, stored as hashes, limited in time, ended by role change, reset and disabling.
- **SQL:** only fixed statements with bound parameters. The application role is no superuser, cannot
  change the schema, and can only add to the audit log.
- **Queue:** claims, leases, fencing by attempt number, and recovery after a killed worker and after a
  database outage.
- **Secrets:** none in the source or images; none in the container configuration.

## Tools

| Tool | Result |
|---|---|
| pip-audit, both lock files | no known vulnerabilities |
| bandit | 0 high. 2 medium, both false positives (a comparison with `0.0.0.0`, and chart markup whose text passes an allow-list) |
| trivy, application image | 0 vulnerabilities, 0 secrets |
| trivy, PostgreSQL image | 1 critical and 32 high: `gosu` (Go library code for networking it does not use) and `busybox wget` (not used) |
| trivy, Caddy image | 22 high, mostly denial of service. No newer image existed on the audit date |
| gitleaks | no secrets |
| hadolint | 1 warning: Alpine packages without a version. Intended, so that a rebuild gets updates |

## Remaining risks

1. **Caddy faces the internet** in the HTTPS setup and has open denial-of-service findings. Update it as
   soon as a new image is out.
2. **Backups are unencrypted and on the same host** until you copy them away.
3. **No alerts.** Health states and logs exist, but nobody is told unless you connect monitoring.
4. **No second factor.** Restrict access by VPN or a proxy with single sign-on for sensitive use.
5. **Accounts can be blocked on purpose:** 50 failed attempts from several networks lock a user out for
   15 minutes. The command line still works.
6. **Workers can reach the internet and the database network.** With `SHA_ALLOW_PRIVATE_TARGETS=true`,
   operators can make them contact internal addresses.
7. **A compromised web or worker process can read and change all application data**, including users. It
   cannot edit or delete existing audit entries.
8. **PostgreSQL and Caddy follow a version tag**, not a digest: updates arrive easily, but the content is
   not fixed. `.env` can pin them.
9. **Vulnerability scans are not automatic.** They show the state of one day.

## Conditions for production

- [ ] Work through the checklist in `DEPLOYMENT.md`, section 11.
- [ ] Keep `secrets/`, `.env` and backups out of folders that a cloud service synchronises.
- [ ] Copy backups off the host, encrypted, and try a restore there.
- [ ] Connect monitoring to the health states.
- [ ] Rebuild and scan at least monthly (`DEPLOYMENT.md`, section 8).
