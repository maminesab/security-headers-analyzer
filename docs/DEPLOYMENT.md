# Deployment guide

One host with Docker runs the whole application: PostgreSQL, the web interface, scan workers and
backups. Everything here is in `compose.yaml`; every setting is explained in `.env.example`.

```
browser ──https──> proxy (Caddy, optional) ──> web ──┐
                                                     ├──> PostgreSQL ──> backup ──> volume "backups"
              scanned sites <──────────── worker(s) ─┘
```

| Service | Job | Database role |
|---|---|---|
| `db` | PostgreSQL 17. Not reachable from outside its private network | |
| `migrate` | Creates or upgrades the schema, then ends. The others wait for it | `sha_owner` |
| `web` | Pages and sign-in. Never scans | `sha_app` |
| `worker` | Starts due schedules, runs scans, cleans up. Any number can run | `sha_app` |
| `backup` | A checked `pg_dump` every 24 hours | `sha_owner` |
| `proxy` | HTTPS certificate and forwarding (`compose.tls.yaml`) | |

## 1. Requirements

- Docker Engine 25 or newer with Compose 2.24 or newer.
- 2 CPUs, 2 GB of free memory and 10 GB of disk are a comfortable start.
- For access from other machines: a DNS name for this host, and ports 80 and 443 open.

## 2. First start

```bash
./deploy/init-secrets.sh          # Windows: .\deploy\init-secrets.ps1
docker compose build
docker compose up -d --wait
docker compose exec web security-headers-analyzer users add YOUR-NAME --role admin
```

The first command creates `.env` and two random database passwords in `secrets/`. The last one asks
for your password. Then open <http://127.0.0.1:8080>.

Keep a copy of `secrets/` and `.env` in a password manager. Neither belongs in version control
(`.gitignore` excludes both).

## 3. Access from other machines

The stack only listens on the host itself until you add HTTPS. In `.env`:

```ini
SHA_DOMAIN=headers.example.com
COMPOSE_FILE=compose.yaml:compose.tls.yaml
```

On Windows, separate the two files with `;` instead of `:`. Then run `docker compose up -d --wait`.
Caddy requests and renews the certificate. In a closed network without public DNS, set
`SHA_TLS=tls internal` and install Caddy's root certificate on the clients.

**Using your own proxy instead:** keep `compose.yaml` alone, set `SHA_PUBLIC_URL=https://…`, forward
to `127.0.0.1:8080`, keep the original `Host` header, and block `/healthz` and `/readyz`. The login
throttle then sees the proxy as the only visitor; to give it real addresses, add
`SHA_TRUSTED_PROXY` (the address the proxy connects from) to the `web` environment and make the
proxy *replace* `X-Forwarded-For`.

## 4. Users and roles

| Role | May |
|---|---|
| viewer | read targets, schedules, reports and comparisons |
| operator | also manage targets and schedules, start and cancel scans |
| admin | also manage users and read the audit log |

Admins manage users on the **Users** page. The command line works too, also when nobody can sign in:

```bash
docker compose exec web security-headers-analyzer users list
docker compose exec web security-headers-analyzer users set-password NAME
```

There are also `users add`, `set-role`, `disable` and `enable`. Five failed sign-ins for a user from
one address (for IPv6: one /64 network) block that combination for 15 minutes. The same limit applies
to the current password on the account page.

## 5. Moving over from the SQLite version

Stop the old server, then import its data directory into the **new, empty** stack:

```bash
docker compose run --rm --no-deps -v "$HOME/.security-headers-analyzer:/old:ro" \
  migrate db import-sqlite /old
```

(`migrate` is the service that signs in as the owner of the database; the application's own role may
not do this.)

In PowerShell: `-v "$HOME\.security-headers-analyzer:/old:ro"`, on one line. The old files are only
read. Codes, history, schedules and the audit log are kept. A scan that was running is marked as
failed, and imported schedules start to run at once.

On Linux the container's user (10001) must be able to read the old folder; add `--user "$(id -u)"`
if it cannot.

## 6. Backups

The `backup` service writes `sha-<UTC time>.dump` to the volume `backups`. It reads the whole
file back to check it, stores a SHA-256 next to it, and deletes files older than `SHA_BACKUP_KEEP_DAYS` only
after a new backup succeeded. The service turns *unhealthy* when no recent backup exists.

```bash
docker compose exec backup /bin/sh /deploy/backup.sh once     # now, for example before an upgrade
docker compose exec backup /bin/sh /deploy/backup.sh list
docker compose cp backup:/backups ./copy-of-backups           # copy off this host
```

**The volume is on the same disk as the database.** It protects against mistakes, not against losing
the host: copy the files elsewhere on a schedule, encrypted. A backup contains all scan results,
user names and password hashes.

You can lose up to one interval of data (24 hours by default). If that is too much, shorten
`SHA_BACKUP_INTERVAL_HOURS` or use a PostgreSQL service with point-in-time recovery (section 10).

## 7. Restore

```bash
docker compose stop web worker
docker compose run --rm --no-deps --entrypoint /bin/sh backup /deploy/restore.sh FILE.dump --yes
docker compose up -d --wait
```

This **replaces all current data**. It happens in one transaction: if the file is damaged, the
current data stays. The restore refuses to run while web or worker is connected.
Everybody has to sign in again. User accounts and passwords are those of the backup: afterwards, repeat
any password reset or user you have disabled since.

**On a new host:** copy the project, `.env`, `secrets/`, a backup file and its `.sha256` file there. Then:

```bash
docker compose up -d --wait db
docker compose run --rm --no-deps -v "$PWD:/from:ro" --entrypoint /bin/sh backup \
  -c 'cp /from/FILE.dump /from/FILE.dump.sha256 /backups/'
docker compose run --rm --no-deps --entrypoint /bin/sh backup /deploy/restore.sh FILE.dump --yes
docker compose up -d --wait
```

Practise this at least once before you rely on it.

## 8. Upgrades

```bash
docker compose exec backup /bin/sh /deploy/backup.sh once
git pull                                    # or unpack the new version
docker compose build --pull
docker compose up -d --wait
```

Migrations run before the new web and worker start. They only go forward: to return to an older
version, restore the backup you made first. If a migration fails, it is rolled back completely and
`docker compose logs migrate` shows why.

**Security updates:** at least once a month, even without a new version, rebuild with current packages
and fetch newer PostgreSQL (and Caddy) images. `--no-cache` matters: without it Docker reuses the old
packages. Then scan the result, for example with trivy and pip-audit.

```bash
docker compose build --pull --no-cache
docker compose pull --ignore-buildable
docker compose up -d --wait
```

**PostgreSQL major versions** (17 to 18) cannot read each other's data files. Make a backup, run
`docker compose down`, remove only the volume `security-headers-analyzer_db-data`, change
`SHA_POSTGRES_IMAGE`, then restore as on a new host.

**Changing a database password:** open `docker compose exec db psql -U sha_owner sha`, type
`\password sha_app` (or `sha_owner`), write the same value to the file in `secrets/`, and run
`docker compose up -d --force-recreate`.

## 9. Operation

**Health:** `docker compose ps` shows the state of every service. `/healthz` answers when the web
process works, `/readyz` only when it can also use a database with the right schema. The dashboard
warns when no worker is running. Docker restarts containers that *exit*, not those that are merely
unhealthy, so connect your monitoring to the health state.

**Logs:** one JSON object per line on stderr, limited to 5 files of 10 MB per container. Each request
has a `request_id`, which is also in the `X-Request-ID` header and on error pages. Passwords, session
cookies and search terms are never logged.

```bash
docker compose logs -f web worker
```

**When something is missing:**

| What happens | Meaning |
|---|---|
| A worker dies | Its scans go to another worker when the lease ends (2 minutes). After 3 attempts a scan is marked as failed |
| The database is down | Pages answer 503, workers wait and try again. Nothing has to be restarted |
| `docker compose stop` | Workers finish running scans for up to 45 seconds and put the rest back in the queue |
| Everything was down | A schedule that is more than 15 minutes late is skipped, not run late |

**More capacity:** raise `SHA_WORKER_CONCURRENCY` (scans at once in a worker) or
`SHA_WORKER_REPLICAS`. One target is never scanned twice at the same time. Each web and worker
container uses up to `SHA_DB_POOL_SIZE` connections; PostgreSQL accepts 80 from the application.
Workers on several machines need synchronised clocks (NTP), because leases are compared by time.

## 10. Without the bundled database, or without Docker

Every process reads the same `SHA_*` variables. Add `_FILE` to any name to read the value from a
file.

```bash
pip install --require-hashes -r requirements.lock && pip install --no-deps .
export SHA_DB_HOST=db.example.com SHA_DB_NAME=sha SHA_DB_SSLMODE=verify-full \
       SHA_DB_SSLROOTCERT=/etc/ssl/db-ca.pem SHA_DB_PASSWORD_FILE=/run/secrets/db

SHA_DB_USER=sha_owner SHA_DB_APP_ROLE=sha_app security-headers-analyzer db migrate
security-headers-analyzer web         # and in another process:
security-headers-analyzer worker
```

Create the two roles first, as `deploy/init-app-role.sh` does. Use `verify-full` for any database
that is reached over a network. `security-headers-analyzer serve` runs web and one worker in a
single process for small installations.

| Variable | Default | |
|---|---|---|
| `SHA_DB_HOST`, `_PORT`, `_NAME`, `_USER`, `_PASSWORD` | `127.0.0.1`, `5432`, `sha`, `sha_app`, none | Database |
| `SHA_DB_SSLMODE`, `SHA_DB_SSLROOTCERT` | `prefer`, none | Encryption to the database |
| `SHA_DB_APP_ROLE` | none | `db migrate` gives this role access to the data |
| `SHA_LISTEN_HOST`, `SHA_PORT` | `127.0.0.1`, `8765` | Address of the web process |
| `SHA_PUBLIC_URL` | `http://127.0.0.1:8765` | Address in the browser |
| `SHA_TRUSTED_PROXY` | none | Only this address may send `X-Forwarded-For` |
| `SHA_ALLOW_INSECURE_HTTP` | `false` | Allows `http://` for other than loopback. Passwords are then readable on the network |
| `SHA_WORKER_LEASE_SECONDS`, `SHA_WORKER_MAX_ATTEMPTS`, `SHA_WORKER_SHUTDOWN_SECONDS` | `120`, `3`, `45` | Recovery and shutdown |

The rest is in `.env.example`. A wrong value stops the process with a message that names it.

## 11. Security checklist

- [ ] HTTPS is on, and only ports 80 and 443 are open to others.
- [ ] Every person has an own account with the lowest role that works; there are two admins.
- [ ] `SHA_ALLOW_PRIVATE_TARGETS` is `false`, or you accept that operators can make the workers
      connect to every private address this host can reach.
- [ ] A firewall limits what the workers may reach, as a second line behind the built-in checks.
- [ ] `secrets/`, `.env` and backups are not in a folder that OneDrive, Dropbox or the like synchronises.
      `SHA_SECRETS_DIR` can point to another place.
- [ ] Backups leave the host, encrypted, and a restore has been tried.
- [ ] Images are rebuilt and scanned monthly (section 8). If you pin digests, somebody updates them.
- [ ] Someone gets a message when a container is unhealthy or the disk fills up.
- [ ] The disk is encrypted. The application does not encrypt the database itself.

Two roles separate the application from the schema: `web` and `worker` cannot change tables or
edit or delete audit entries. The owner role can, and so can anyone with access to Docker on the host.
