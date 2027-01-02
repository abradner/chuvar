# Operations

Runbook for operating a Chuvar deployment. Scope is deliberately narrow: this
covers procedures that are **security-sensitive**, **destructive**, or
**specific to Chuvar's own invariants**.

Anything that's standard use of an underlying tool is linked, not restated —
those projects document their own tools better than we can, and a copy here
just goes stale:

- Applying/rolling back migrations — [golang-migrate](https://github.com/golang-migrate/migrate/blob/master/README.md)
  (`cmd/migrate` is the only thing that applies them; `apiserver` and `mcpserver`
  verify the schema and refuse to start if it is behind — see AGENTS.md §3.6)
- Running `psql`, dumps, restores — [PostgreSQL client docs](https://www.postgresql.org/docs/current/app-psql.html)
- Container lifecycle — [Docker Compose CLI](https://docs.docker.com/reference/cli/docker/compose/)

---

## Least-privilege database roles

Four roles, so no service holds authority it does not use:

| Role | Used by | Can | Cannot |
|---|---|---|---|
| owner (`chuvar`) | `cmd/migrate` only | everything, including DDL | — |
| `chuvar_app` | `apiserver` | all DML, with the exceptions in the next column; read `reviewer_tokens`, `data_keys` | DDL; write `schema_migrations`; **change or delete `audit_log` rows; acknowledge, change or delete `tripwire_events` rows; clear `enrollment_latch`; delete reviewer devices or passkeys, or change which key, label or owner one has; delete `kek_wrappings` or `data_keys` rows** |
| `chuvar_agent` | **nobody, as of #82/#86** — see below | read grants/scopes/facts; append `audit_log`; stage diffs and grant requests | **write grants**; read `reviewer_tokens`, `data_keys`, `audit_log`; read **other subjects' proposals**; DDL |
| `chuvar_broker` | `brokerd` | read `grants`/`grant_scopes`/`capability_grant_identities`/`capability_grant_tokens`; append `audit_log` | anything touching `facts`/`fact_scopes`/`staged_diffs`; read `reviewer_tokens`, `data_keys`, or its own `audit_log` writes back; DDL |

`mcpserver` no longer holds a database credential at all — #82/#86 replaced `DATABASE_URL` with
a revocable agent-class API token (`CHUVAR_AGENT_TOKEN`, see "Minting and deploying an agent
token" below). `chuvar_agent` is retained rather than dropped (dropping a cluster-global
stamped role is its own migration risk; a dormant `NOLOGIN` role that nothing authenticates as
carries none — AGENTS.md §3.6), but nothing connects as it in a deployment that has adopted the
agent token. The Can/Cannot columns above describe what the role still grants on paper, not
what any running process currently exercises.

`chuvar_agent` holds only *column-level* `SELECT` (`id`, `status`, `created_at`) on
`staged_diffs` and `grant_requests`, so it can learn the id of what it wrote and nothing
else — not another subject's proposed content, nor their stated justification for wanting a
grant. That required narrowing the inserts' `RETURNING` clauses, since Postgres demands
`SELECT` on every column a `RETURNING` reads.

The one that matters: `chuvar_agent` **cannot write `grants`**. With the shared owner
credential, anything holding `DATABASE_URL` could `INSERT INTO grants` and give itself every
scope, with a matching `audit_log` row — the consent model defeated in two statements, seen
by no API-layer control.

### Roles are cluster-global — collisions are refused

Postgres roles live in the cluster, not the database. The migration stamps each role it
creates with a `COMMENT` naming the database, and **refuses to run** if a role of that name
already exists without a matching stamp. Sharing a role across two Chuvar databases would
silently grant one deployment's data to the other's credential holders; that is a decision
for someone who knows both deployments, not for whichever migration ran second.

If you hit that refusal, either drop the colliding role or give this deployment its own
cluster.

### Provisioning (required — the roles arrive unusable)

The migration creates both roles `NOLOGIN` and passwordless on purpose: a credential belongs
to a deployment, not to a repository. Until you do this, every service keeps connecting as
the owner and logs a warning on each start: that it connects as a `SUPERUSER`, or as the owner of the database.

```sh
docker compose exec postgres psql -U chuvar -d chuvar
```

```sql
ALTER ROLE chuvar_app    WITH LOGIN PASSWORD 'generate-a-real-one';
ALTER ROLE chuvar_agent  WITH LOGIN PASSWORD 'generate-a-different-one';
ALTER ROLE chuvar_broker WITH LOGIN PASSWORD 'generate-yet-another-one';
```

Then point each database-backed service at its own role — `apiserver` at `chuvar_app`,
`brokerd` at `chuvar_broker`, `cmd/migrate` at the owner — via their `DATABASE_URL`.
`mcpserver` is not part of this step: it holds no `DATABASE_URL` at all (see "Minting and
deploying an agent token" below) and never connects as `chuvar_agent`, which is why that role
now has nobody using it. The warning stops when a service is no longer over-privileged, which
is how you confirm it took effect for the services that do hold a database credential.

### Rotating the database password

If someone else may have the password, do "Shut everyone else out", below, instead: a new password ends no session. Run this
in the directory that `docker-compose.yml` is in, because `.env` belongs next to it.

The compose file interpolates `${CHUVAR_DB_PASSWORD:-chuvar_dev_only}`. The fallback exists
so a fresh clone runs with no setup; it is checked in, so treat it as public.

```sh
# Generate once and reuse, so .env and the database cannot disagree — and edit
# the existing line rather than appending a second one (the last wins, which
# makes a duplicate silently authoritative).
NEW_PW="$(openssl rand -hex 32)"

printf "ALTER ROLE chuvar WITH PASSWORD '%s';\n" "$NEW_PW" |
  docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U chuvar -d chuvar &&

touch .env &&
(umask 077; { grep -v '^CHUVAR_DB_PASSWORD=' .env || true; printf 'CHUVAR_DB_PASSWORD=%s\n' "$NEW_PW"; } > .env.new) &&
mv .env.new .env &&

docker compose up -d --force-recreate postgres
unset NEW_PW
```

Change the database first: if the `ALTER ROLE` fails you still have a working
`.env`, whereas the reverse leaves the file claiming a password the server never took.

Then update each service's connection string. Prefer a file over an environment variable.
Special characters in a password must be percent-encoded there (`@` is `%40`, `/` is `%2F`); one made with
`openssl rand -hex 32` has none:

```sh
install -m 600 /dev/null ~/.config/chuvar/apiserver.url
printf 'postgres://chuvar_app:PW@127.0.0.1:54322/chuvar?sslmode=disable\n' > ~/.config/chuvar/apiserver.url
DATABASE_URL_FILE=~/.config/chuvar/apiserver.url go run ./cmd/apiserver
```

`DATABASE_URL_FILE` wins over `DATABASE_URL` when both are set, and the service refuses to
start if the file is group- or world-readable.

Put the owner's address in `~/.config/chuvar/owner.url` in the same way, for `cmd/migrate`. Give it to that one command only, as
this guide does. If you set it for the whole terminal, an `apiserver` that you start there later runs as the owner.

### Shut everyone else out

Do this when someone may have a database password, or when another part of this guide sends you here. A new
password alone doesn't shut anyone out. It ends no session, and from an open one, in any database on the server, a role
can change its own password and settings again. So first nobody gets in, and only then do you change anything.

**First decide what they may have had. When unsure, assume that they had it.**

- *They can still run programs as your user on this machine:* end that first, or work from another machine. They can do everything that you can,
  and nothing below stops them.
- *They could read files as your user:* they have every password, key and token in those files, `.env` included. If `brokerd`'s
  signing key was among them, see step 7 of "If a key was stolen", below, before you start `brokerd`.
- *You never set `CHUVAR_DB_PASSWORD`, or `apiserver` warned at the start that it connects as a `SUPERUSER`, as the owner of the database,
  or as a role that may become one of them:* count the owner's
  password as known. This is not about you if nobody had anything, for instance after a restore of an old dump, or if this is already the new
  server with new passwords.
- *They may have had the owner's password, or another superuser's:* this section is not enough, because they could have changed anything, the
  database server included. Follow "After someone had the owner's password", below, instead.

If you are interrupted, start again at step 1. Every step can be repeated.

1. **Stop chuvar**: every `apiserver` and `brokerd`, and whatever else of yours uses the database.
2. **Let only the owner in, and only from the server itself.** The file `pg_hba.conf` says who may connect, and a
   restart ends every session:

   ```sh
   docker compose exec -u postgres postgres sh -c 'cd "$PGDATA" && { [ -e pg_hba.before ] || cp -p pg_hba.conf pg_hba.before; } && echo "local all chuvar trust" > pg_hba.conf' &&
   docker compose restart postgres
   ```

   `local` is the socket inside the container, so only someone who can already run `docker` here gets in. If Postgres doesn't
   run in the compose file, `SHOW hba_file;` says where the file is. Keep a copy, leave only a `local` line for the owner in it, and one for the superuser if that is
   another role, with the method that they have now. Then restart Postgres.
3. **Check that you are alone.** From here on, use `psql` like this:

   ```sh
   docker compose exec postgres psql -U chuvar -d chuvar
   ```

   ```sql
   SELECT pid, usename, datname FROM pg_stat_activity WHERE usename IS NOT NULL AND datname IS NOT NULL AND pid <> pg_backend_pid();
   SELECT gid, owner, database FROM pg_prepared_xacts;
   SELECT type, database, user_name, auth_method FROM pg_hba_file_rules;
   ```

   The third shows who may connect: it has to be only what step 2 left there. The first two have to be empty, except for sessions of the
   company that hosts your Postgres. The health check can show up in the first for a moment,
   so ask again. If anyone else is there, step 2 did not work. The second one lists transactions that someone prepared and left behind. They survive a restart and keep their locks. Postgres
   allows them only if `max_prepared_transactions` was raised from 0, and chuvar never uses them, so end each with
   `ROLLBACK PREPARED 'the gid';`, connected to the database in its last column.
4. **Give every role a new password, and remove the settings that someone may have left on it.** Leave this out only if you are sure that nobody
   has a password.

   ```sql
   ALTER ROLE chuvar_app RESET ALL;
   ALTER ROLE chuvar_app IN DATABASE chuvar RESET ALL;
   ALTER ROLE chuvar_app WITH PASSWORD 'generate-a-real-one';
   ```

   Do the same for `chuvar_broker`, and for each other role of yours that `SELECT rolname FROM pg_roles WHERE rolcanlogin;` lists. To
   keep a password out of `psql`'s history, use `\password chuvar_app` for the last line. For `chuvar_agent`, which nothing uses, and for a role that you don't know, use
   `ALTER ROLE the_role NOLOGIN;` instead. The owner's password goes last: only the first block of "Rotating the database password", above.
   Find out how the old password got out, or the new one will go the same way.
5. **Do the work that another section sent you here for**, if it says to do it now. "If a key was stolen" does not: go on with step 6. If
   the work needs `cmd/migrate`, put the owner's new password in `~/.config/chuvar/owner.url` (the end of "Rotating the database password", above, shows how),
   and let the owner in over the network first:

   ```sh
   docker compose exec -u postgres postgres sh -c 'echo "host all chuvar all scram-sha-256" >> "$PGDATA/pg_hba.conf"'
   docker compose exec postgres psql -U chuvar -d chuvar -c 'SELECT pg_reload_conf()'
   ```

   If someone may have had `apiserver`'s password, also do "Take back what a thief gave themselves", below, now or
   at the latest before you start chuvar.
6. **Let the others back in**, put the new passwords in their addresses, and start chuvar:

   ```sh
   docker compose exec -u postgres postgres sh -c 'cd "$PGDATA" && mv pg_hba.before pg_hba.conf'
   docker compose restart postgres
   ```

   If the first line says that there is no `pg_hba.before`, this step was already done.

**If you can't change that file or restart Postgres**, for instance because a company hosts it, do this instead of step 2. First write down which
roles may log in: `SELECT rolname FROM pg_roles WHERE rolcanlogin;`. If you start again, keep that first list. Then do this for each of them, except your own and the company's:

```sql
ALTER ROLE chuvar_app NOLOGIN;
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'chuvar_app';
```

`NOLOGIN` comes first, because a role can't take that back itself, unless it may manage roles. Repeat the second line until it finds nothing twice in a
row, a few seconds apart: a login that had already begun can still arrive. If Postgres doesn't let you end a session, restart the server
from the company's page. Then go on with step 3, and use your own way to run `psql` as the owner. In step 4, go by the list that you wrote down, because
these roles no longer show up as able to log in, and leave the company's roles alone. In steps 3, 5 and 6, leave out what is about `pg_hba.conf`.
For step 6, use `ALTER ROLE chuvar_app LOGIN;`, but only for a role that got a new password in step 4.

This way is weaker. It does not stop someone who has your own password or that of another role that may manage roles, nor a
role that you missed. And until its last session has ended, a role can still do everything that it is allowed to.

### Take back what a thief gave themselves

`apiserver`'s database password is enough to add devices, agent tokens and grants, and to change most of what is stored. A
stolen device can do much of that too, through `apiserver`. A new password removes none of it. So do this before you start chuvar again,
after the thief has been shut out. Don't go by labels or dates, because these can be false too.

1. Remove every device: follow "The procedure" under "Recovery: every enrolled device is lost", below, both of its steps. Skip "Try these first" there, and
   come back here when you reach "Immediately afterwards".
2. Set a new `REVIEWER_BOOTSTRAP_TOKEN` for `apiserver` now, or whoever knows the old one could enrol a device before
   you do. If you use `REVIEWER_BOOTSTRAP_TOKEN_FILE`, change that file: it wins over the other.
3. As the database owner, revoke every agent token and every grant:

   ```sql
   UPDATE agent_tokens SET revoked_at = now() WHERE revoked_at IS NULL;
   UPDATE grants SET revoked_at = now() WHERE revoked_at IS NULL;
   ```

4. Let the others back in, if you have not yet (step 6 of "Shut everyone else out"), but don't start chuvar. Run `vault status`, with
   `apiserver`'s new password. Exactly one custody key and one recovery phrase should be active, unless you keep more on purpose or have no
   phrase. If there are more, or if you retired one of them or don't know it, do "If a key was stolen", below, before you start chuvar.

After you have started chuvar:

- Enrol a device at once. Then enrol the others, make new agent tokens, approve the grants that you still want, and
  give `approver` and `pushbridge` new tokens.
- Look through the facts, the open proposals and requests, and the signing policies: they may have been added or changed. `sealed_now` in `apiserver`'s log
  can show that ("When sealed copies do not match", below). In `audit_log` the role can add false entries, but not change or remove any.

### After someone had the owner's password

Set up a new server from a backup that was made before the theft and that the thief could not have changed. If you have none, leave chuvar stopped and
keep the old storage: this guide has no safe way to go on with a database that the thief could change as its owner. If a company hosts your Postgres, make a new
server there instead of steps 1 and 2. If the thief could run programs on this machine, use another
one. chuvar has no tested steps for this yet, so keep the old server's storage until everything works. Then destroy it, or lock it away: a stolen key still opens it.

1. Stop chuvar and the old server: `docker compose stop postgres`. Write down its project name, which `docker compose ls -a` shows. **Never use `docker compose down -v`**, which deletes its data.
2. In the `.env` next to `docker-compose.yml`, put a new owner's password in `CHUVAR_DB_PASSWORD`, and add a line `COMPOSE_PROJECT_NAME=chuvar-new`, with a name
   that you never used before. The new server then gets storage of its own. Leave both lines there: without them, compose would
   start the old server, or the new one with the stolen password. Run `docker compose up -d postgres` from that directory, and check with
   `docker compose ls` that the new name is the one running. If you have to start again later, do it from here, with another name.
3. Follow the next section, with the backup from before the theft, and give each role a new password.
4. Point `CHUVAR_CUSTODY_*` at a key that opens that backup, which can be an older one than you use now. If a key may have been stolen too, go on with
   "If a key was stolen", below, from its step 3. That backup still opens with the stolen key.
5. Do "Take back what a thief gave themselves", above, in every case: the backup also brings back what you revoked after it was made. Then
   start chuvar.

### Restoring a dump on another server

A dump has chuvar's tables and the rights on them, but not the roles that have those rights: these belong to the
server. Without the roles, the restore reports errors and leaves the rights out. So create them first, as the owner. With your
own `psql`, keep `-v ON_ERROR_STOP=1 -1 -f -`: then it stops at the first error and changes nothing.

```sh
docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -1 -U chuvar -d chuvar -f - <<'SQL'
CREATE ROLE chuvar_app NOLOGIN;
CREATE ROLE chuvar_agent NOLOGIN;
CREATE ROLE chuvar_broker NOLOGIN;
COMMENT ON ROLE chuvar_app IS 'chuvar-role for database chuvar';
COMMENT ON ROLE chuvar_agent IS 'chuvar-role for database chuvar';
COMMENT ON ROLE chuvar_broker IS 'chuvar-role for database chuvar';
SQL
```

The comment is the stamp from "Roles are cluster-global", above, and ends with the name of your database.

**If it says that a role already exists, don't restore.** The restore would give that role the rights on your data, and whoever has its password
could use them. Only if you know that the roles are your own, leave this step out and go on: on the server that the dump came from, or if you
made them here yourself in an earlier try at this. Otherwise they belong to another chuvar on this server, or were left behind by one: use a
server of its own.

Then restore as the owner, into an empty database, and leave out neither the owners nor the rights:

```sh
docker compose exec -T postgres pg_restore -U chuvar -d chuvar --exit-on-error < chuvar.dump
```

That is for a dump made with `docker compose exec -T postgres pg_dump -U chuvar -Fc chuvar > chuvar.dump`. Afterwards run
`cmd/migrate` with the owner's address and its new password, and give `chuvar_app` and `chuvar_broker` their passwords as in
"Provisioning", above. Leave out `chuvar_agent` there: nothing uses it.

If `cmd/migrate` refuses because of the schema `public`, the dump usually comes from a database that was once on Postgres 14 or older: see "When
chuvar refuses because of the schema public", below.

**If you have already restored it without the roles**, create them now, and restore again into an empty database. Creating them alone does not
bring the rights back.

### What this does and does not do

It converts **ambient reach** (credentials sitting in the process's environment) into an
**attack-shaped action**: on a single-user host, `docker exec` still yields a superuser
shell, and nothing here prevents that. It is not claimed to — detecting it is the
fail-closed tripwire work (ticket E4). What it removes is the ability to do real damage
*through the credentials the service legitimately holds*.

---

## Minting and deploying an agent token

`mcpserver` (ticket E3, #82/#86) authenticates to `apiserver`'s agent-only listener with a
revocable **agent-class token** instead of holding `DATABASE_URL`. This section is the
procedure for minting one, deploying it, and rotating it — the credential `mcpserver`'s launch
environment needs now, and the two it no longer should.

### Minting

`POST /api/agent-tokens` is gated by `requireStrongFactor` **unconditionally** — unlike
`POST /api/tokens`'s reviewer-token minting, there is **no bootstrap carve-out** here. A
reviewer bearer token with no enrolled second factor (including the `REVIEWER_BOOTSTRAP_TOKEN`
itself) is refused outright, on purpose: an agent-class token is pure standing authority handed
to a long-running, unattended process, with no ongoing human-presence check of its own, so the
one moment a human factor can be demanded is the moment of minting it. A confused or injected
agent holding only a factorless bootstrap token must not be able to mint itself — or another
agent — a standing credential.

Call it against the **reviewer** listener (`HTTP_ADDR`, default `127.0.0.1:8080`), with a
reviewer token and a current TOTP code or WebAuthn assertion, same as any other
`requireStrongFactor`-gated mutation:

```sh
curl -X POST http://127.0.0.1:8080/api/agent-tokens \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN" \
  -H "X-Chuvar-TOTP-Code: 123456" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"agent:mcpserver-prod","label":"mcpserver-prod"}'
```

The response carries the token **plaintext exactly once** — capture it now, the server only
ever persists its hash and cannot show it again. Losing it means revoking and minting a
replacement (see "Rotating" below), not recovering it.

`GET /api/agent-tokens` (bearer-only, no second factor) lists every agent token's `subject`,
`label`, and active/revoked state without ever returning `token_hash` or a plaintext.
`POST /api/agent-tokens/{id}/revoke` (also bearer-only — revocation only ever reduces
authority) revokes one immediately.

### ⚠️ `subject` must match what existing grants are keyed on

`subject` is a separate column from the credential itself — it's the identity every grant and
audit row this token's holder produces gets attributed to, **not** a description of the
physical token (that's what `label` is for). Before deploying a newly minted token, confirm its
`subject` is exactly the string this deployment's grants already use — pre-cutover, that was
whatever `MCP_SUBJECT` was set to at launch. If it differs, existing grants silently stop
matching: `mcpserver` authenticates fine, `GET /api/agent/whoami` returns a subject, every tool
call runs — but every scope check comes back empty, because it's checking grants for a subject
nothing was ever granted to. There is no error for this; it looks exactly like a
correctly-authenticating agent with no grants.

Check before minting or deploying:

```sql
SELECT DISTINCT subject FROM grants;
```

Mint (or rotate into) a token whose `subject` matches one of those rows exactly.

### Deploying

On the agent host, in place of `DATABASE_URL` and `MCP_SUBJECT` (both gone — see below):

```sh
install -d -m 700 ~/.config/chuvar
install -m 600 /dev/null ~/.config/chuvar/mcpserver.token
printf '%s' '<the plaintext from minting, no trailing newline needed>' > ~/.config/chuvar/mcpserver.token

CHUVAR_AGENT_TOKEN_FILE=~/.config/chuvar/mcpserver.token \
CHUVAR_AGENT_API_URL=http://127.0.0.1:8081 \
go run ./cmd/mcpserver
```

`install -d -m 700 ~/.config/chuvar` first: `install -m 600 /dev/null <path>` does not create
the parent directory, so on a fresh host with no prior `~/.config/chuvar` this snippet used to
fail on its second line (found in review, #121 Copilot).

- **`CHUVAR_AGENT_TOKEN_FILE`** at mode `0600` — a file beats an environment variable here for
  the same reason as everywhere else in this codebase (AGENTS.md §3.7): an env var is readable
  via `/proc` by anything running as the same user and is inherited by every child process,
  which is precisely the ambient-reach shape this credential exists to avoid. Plain
  `CHUVAR_AGENT_TOKEN` still works for local development.
- **`CHUVAR_AGENT_API_URL`** (read by `mcpserver`) must name the **agent** listener's origin,
  matching `apiserver`'s own `CHUVAR_AGENT_ADDR` (default `127.0.0.1:8081`, no scheme — it's an
  `http.Server.Addr`) — so with defaults on both sides, `CHUVAR_AGENT_API_URL=http://127.0.0.1:8081`.
  Never the reviewer listener (`HTTP_ADDR`, default `127.0.0.1:8080`). The two are separate
  `http.Server`s specifically so a process holding only an agent token cannot reach reviewer
  routes even at the network layer; pointing `mcpserver` at the reviewer port doesn't escalate
  anything (the agent token still won't authenticate there), it just fails to connect. Unset,
  `mcpserver` falls back to its own built-in default of `http://127.0.0.1:8081`, which matches
  `apiserver`'s own default and so is correct for a single-host deployment with nothing
  overridden — but should be set explicitly the moment either side's default is overridden, so
  the two can't silently drift apart.
- **Remove `DATABASE_URL`** from the agent host's launch environment — `mcpserver` no longer
  reads it, and leaving a live database credential sitting in an agent's environment for a
  process that no longer consults it is exactly the ambient-reach residue #82/#86 exists to
  close.
- **Remove `MCP_SUBJECT`** too — it no longer exists as a concept. Identity now comes from the
  token, resolved server-side on every request; there is nothing left for it to override, and a
  stale value sitting in the environment is a footgun for a future reader, not a no-op.
- **Naming collision: resolved.** `cmd/approver` and `cmd/pushbridge` still read
  `CHUVAR_API_TOKEN`/`CHUVAR_API_BASE_URL` for their own *reviewer* credential and listener
  (`:8080`) — a structurally different credential from `mcpserver`'s. `mcpserver` itself was
  renamed off those same names to `CHUVAR_AGENT_TOKEN`/`CHUVAR_AGENT_API_URL` (closes #120): the
  two binaries no longer share a variable name for two incompatible values, so exporting one for
  one binary can no longer silently break the other. There is deliberately no back-compat
  fallback to the old mcpserver-side names — nothing was deployed yet, and a fallback would just
  reintroduce the exact ambiguity this rename removes.

### Verifying a deployment

On success, `mcpserver` logs `mcpserver: authenticated, serving on stdio` with the resolved
`subject` and `api_base_url` — confirm the subject matches what you expected before treating
the deployment as done. A bad or revoked token fails boot immediately with a message naming the
token as the problem (distinct from the message for an unreachable or misconfigured
`CHUVAR_AGENT_API_URL`), so a startup failure already tells you which of the two to check first.

### Rotating

Revoke the old token and mint a new one with the **same** `subject`:

```sh
curl -X POST http://127.0.0.1:8080/api/agent-tokens/<old-id>/revoke \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN"

curl -X POST http://127.0.0.1:8080/api/agent-tokens \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN" \
  -H "X-Chuvar-TOTP-Code: 123456" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"agent:mcpserver-prod","label":"mcpserver-prod-2026-08"}'
```

Grants are unaffected: `subject` persists across rotation because it lives in its own column,
independent of `token_hash` — a fresh token minted with the old `subject` picks up exactly the
grants the old token's holder had, with no re-approval needed. Deploy the new plaintext via
`CHUVAR_AGENT_TOKEN_FILE` and restart `mcpserver`; the revoked token stops authenticating
immediately.

If you no longer trust the agent, a new token is not enough, because it gets the same grants. Take
those away too: ["Taking access away from an agent"](#taking-access-away-from-an-agent), below.

### Naming convention (not enforced)

Namespacing agent subjects as `agent:<name>` (as in the examples above) is a **convention**,
not a schema constraint — `subject` is plain `TEXT` on both `agent_tokens` and `grants`, with
no format check. It's worth following anyway: `audit_log.subject` is a single shared column
that reviewer mutations populate with the acting reviewer's `label` and agent routes populate
with the acting agent token's `subject` — nothing stops a reviewer label and an agent subject
from colliding as bare strings (`"prod"` meaning two different things in two different audit
rows), and namespacing the agent side is the cheap way to keep that column's values
unambiguous at a glance.

---

## Taking access away from an agent

**If something is going wrong**, run this in `backend`, with the path of your own reviewer token's file
(mode `0600`) and the agent's `subject`, exactly as its grants have it:

```sh
CHUVAR_API_TOKEN_FILE=~/.config/chuvar/reviewer.token \
  go run ./cmd/grants revoke agent:mcpserver-prod -all
```

It shows the grants that it is about to revoke and asks once. `-yes` leaves the question out, and then
it needs no terminal either. Revoking needs no one-time code.

- **If it ends with anything but 0,** the agent may still have access. Read why. If it lists grants that
  are still active or not known, run it again: doing it twice is safe.
- **If it ends with 0,** the agent had no active grant when the command last looked. That covers every
  grant made until the moment that it names, but not one that somebody approves or creates after that. So
  stop approving requests for this agent first. If somebody else might have approved one, look again with
  `list`.
- **The agent's tokens still work.** With one, the agent can go on asking for access. If you no longer
  trust the agent, revoke its tokens as well. It can have several: list them as "Minting", above, says,
  and revoke every active one with this `subject`. Look at the agent's pending requests on the Grants
  page, and deny what you don't want.

`-all` also takes grants that ended in the last five minutes, because `apiserver` says which grants are
active by its own clock, and Postgres decides by another which ones work. If those two are further apart
than that, put the clocks right. To be sure about a grant that is shown as expired, revoke it by its id.

The same command does three more things:

- `list <subject>` shows every grant that the agent has or had, with its id.
- `revoke <subject> <grant>` takes one grant away, without a question. Another active grant may cover the
  same scopes, so it also shows what is left. Here 0 is only about the grant that you named.
- `renew <subject> <grant> -for 8h` lets an active grant run until 8 hours from now, which can be earlier
  than it would have ended. The most is `8760h`, a year, and only grants for memories can be renewed. It
  asks for a one-time code, from the device whose token you use, and only at a terminal. With a passkey,
  use the Grants page instead. Read the scopes and the new end before you type the code, above all if an
  agent asked you to run this.

`help` lists the exit codes. `go run` turns every code but 0 into 1, so a script that needs to tell them
apart has to run a program made with `go build`.

If `apiserver` runs on another machine, put its address into `CHUVAR_API_BASE_URL`. It has to be https. If
`apiserver` has none, open an ssh tunnel in another terminal:

```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 that-machine
```

Wait until you are logged in there, and leave it open. Then run the command with
`CHUVAR_API_BASE_URL=http://127.0.0.1:8080`. If port 8080 is already in use on your machine, ssh ends with
an error. Don't run the command then, because your token would go to whatever uses that port. Take another
free port instead of the first 8080, and put the same one into the address.

The command connects directly, even if the environment names a proxy.

---

## The master key

Reviewer TOTP secrets are encrypted in the database. The keys that open them are
layered, so that the one you hold can be replaced without re-encrypting anything:

- A **custody key**, kept outside the database. This is "the master key" in the
  settings below. `apiserver` needs it at every start.
- A **recovery phrase**, for the day the custody key is lost.
- Either one opens a random root key, stored in the database only in locked form.
  The root key opens the data keys, and the data keys open the secrets.

Someone who reaches Postgres without a custody key or the phrase reads those
secrets as ciphertext. That is the attacker this closes: one holding `DATABASE_URL` who could
otherwise read a secret, mint a valid code, and approve its own grant request.

**Facts, proposals and the reasons agents give for wanting access are still
readable in the database.** New ones are stored encrypted as well, in preparation
for removing the readable copies (issue #85), and until then the encrypted copy
protects nothing.

Only `apiserver` and the `vault` command need these keys. `mcpserver` — the
process an agent host spawns — never receives them, which is the point.

### Choosing where the key lives — required, no default

`CHUVAR_CUSTODY_BACKEND` must be `file`, `age` or `1password`. Without it
`apiserver` refuses to start.

| Backend | Protects the key from someone who can read files as your user? | Can restart without you? |
|---|---|---|
| `1password` | **Yes**, as long as 1Password itself asks you before releasing it. | No |
| `age`, passphrase typed at start | **Yes**, as far as the passphrase is hard to guess. Nothing checks its strength. | No |
| `age` with `CHUVAR_CUSTODY_PASSPHRASE_FILE` | **No.** The same reader opens both files. | Yes |
| `file` | **No.** The key is in the file, unencrypted. | Yes |

All four protect against someone who has only the database or a backup of it.
None protects against root, or against someone who can already read
`apiserver`'s memory. Every agent runs as your user, so for real use choose one
of the first two.

Under a launcher with no terminal (systemd, launchd) nobody can type a
passphrase, and `apiserver` refuses to start rather than wait. `1password` is
meant for that case, with the desktop app running to show its approval prompt,
but nobody has tried it under a launcher yet.

| Setting | Applies to | Value |
|---|---|---|
| `CHUVAR_CUSTODY_BACKEND` | all | `file`, `age` or `1password`. Required. |
| `CHUVAR_CUSTODY_FILE` | `file`, `age` | Path of the key file, with no group or other access (`0600` or `0400`). Required for `age`. For `file` it defaults to `$XDG_STATE_HOME/chuvar/master.key`, else `~/.local/state/chuvar/master.key`. |
| `CHUVAR_CUSTODY_CREATE` | `file`, `age` | `1` lets `vault init` and `vault recover` make a new key if the file does not exist. `apiserver` refuses to start while it is set. |
| `CHUVAR_CUSTODY_PASSPHRASE_FILE` | `age` | A file holding the passphrase. Leave it unset to be asked at start. |
| `CHUVAR_CUSTODY_1PASSWORD_REFERENCE` | `1password` | `op://vault/item/field`. The field holds 32 random bytes in base64. |
| `CHUVAR_CUSTODY_ALLOW_UNSEALED` | all | `1` allows the two "No" rows above. Development only; `apiserver` warns on every start. |

`CHUVAR_CUSTODY_KEY_FILE` was the old name for the file path. `apiserver`
refuses to start while it is set, so that it is never silently ignored.

### First start

Run these from `backend/`, after `go run ./cmd/migrate`. `vault init` makes the
keys, shows the recovery phrase once, and asks you to type it back.

With a passphrase you type:

```sh
export CHUVAR_CUSTODY_BACKEND=age CHUVAR_CUSTODY_FILE=~/.local/state/chuvar/master.age
```

```sh
CHUVAR_CUSTODY_CREATE=1 go run ./cmd/vault init
```

```sh
go run ./cmd/apiserver
```

With 1Password, chuvar does not create the key. This puts a new one on the
clipboard without showing it; paste it into a password field in the 1Password
app, set `CHUVAR_CUSTODY_BACKEND=1password` and
`CHUVAR_CUSTODY_1PASSWORD_REFERENCE`, and run `vault init` without
`CHUVAR_CUSTODY_CREATE`. On Linux, use `wl-copy` or `xclip -selection clipboard`
in place of `pbcopy`. Copy something else over it afterwards, and turn off
clipboard history and clipboard sharing with other devices first: both keep a
copy.

```sh
openssl rand -base64 32 | tr -d '\n' | pbcopy
```

For development only, with the key in a plain file and no recovery phrase:

```sh
export CHUVAR_CUSTODY_BACKEND=file CHUVAR_CUSTODY_ALLOW_UNSEALED=1
```

```sh
CHUVAR_CUSTODY_CREATE=1 go run ./cmd/vault init -without-recovery-phrase
```

**Keep the phrase somewhere that survives losing this machine and your custody
key.** Kept in the same 1Password account as the custody key, it is lost with it.

### A database from before `vault init` existed

`apiserver` will not start until you run `vault init` once, with
`CHUVAR_CUSTODY_*` describing the key you already use and `CHUVAR_CUSTODY_CREATE`
unset. For a plaintext key file that is `CHUVAR_CUSTODY_BACKEND=file` and
`CHUVAR_CUSTODY_ALLOW_UNSEALED=1`. Enrolled devices keep working.

Stop the old `apiserver` before you run it: a device enrolled there afterwards
would never be accepted. Take a database backup first. An older `apiserver` cannot open the database
afterwards, and restoring that backup is the only way back.

A version from before device secrets were tied to their devices (2026-12-22) may
have run `vault init`, or enrolled a device after it. Codes are refused for every
device enrolled before that `init`, and for any that version enrolled.
Use a passkey to add a device again, or follow "Recovery: every enrolled device is
lost" below.

### When `apiserver` says a data key is missing

A newer version of chuvar can need a key that did not exist when you ran `vault
init`. This adds it, using the custody key you already have:

```sh
go run ./cmd/vault upgrade
```

It refuses if the database holds anything encrypted with the missing key. Then the
key existed and was lost, and only a database backup has it.

### When sealed copies do not match

`apiserver` keeps a sealed copy of every fact, proposal and request beside the
readable one. Each time it starts it seals the rows that have none, then opens
every copy and compares it. The first start after an upgrade therefore takes
longer. You can interrupt it: the next start carries on where it stopped. Stop any
other `apiserver` on the same database first.

If a copy is wrong it refuses to start, and names the first few rows and what is
wrong with them:

- *is missing*: an older `apiserver` is probably still writing. Stop it and start
  the new one again. If it stays, someone removed the copy, or added a summary or
  a search vector to a fact that had none.
- *does not open*: the copy is damaged, belongs to another row, or was sealed under
  a key that is gone.
- *differs*: someone changed the readable text or the copy after it was written.
  chuvar never does.

Find out why before you repair it, because someone may have edited the database.
If you do not trust the readable text, restore the database from a backup. If you
do, clear the copies as the database owner, and the next start makes new ones. For
a fact, clear all three together:

```sql
UPDATE facts SET content_enc = NULL, summary_enc = NULL, embedding_enc = NULL WHERE id = '...';
UPDATE staged_diffs SET content_enc = NULL WHERE id = '...';
UPDATE grant_requests SET justification_enc = NULL WHERE id = '...';
```

The message names at most five. If there are many and all have the same harmless
cause, such as a key that is gone, leave out `WHERE` to clear every copy at once.

Each start logs how many rows it sealed, as `sealed_now`, also when it then refuses
to go on. Only a start that was killed logs nothing. After the first complete run
the number should be 0, unless you cleared copies yourself. Otherwise an older
`apiserver` wrote rows, or someone else cleared copies, which would also hide a
change to the readable text. Find out which.

### What `apiserver` loads when it starts

After that check `apiserver` opens the sealed copy of every fact and keeps the
current ones in memory. Search runs there. It logs `facts loaded for search` with
the number it opened, the number it holds and the time it took. A fact that
lacks a sealed copy, or has one that does not open, stops the start, and the message
names the row. That goes for its text, its summary and its search vector. A summary or
vector counts as lacking if the readable column still has one: if someone cleared both,
`apiserver` does not notice. Do what the section above says.

If a sealed copy is damaged while `apiserver` runs, nothing changes as long as the fact is
in memory. If it isn't, a search that may return the fact fails. So does **every approval**,
because each one compares its text with all current facts, except for a proposal that
replaces this very fact. The reviewer sees only "could not approve" then. The log of
`apiserver` names the row and the column.

With 100,000 facts this took 3 seconds and 223 MB on a Mac. The time of the
check before it comes on top.

The decrypted facts are ordinary memory. They can reach swap, so use encrypted swap.
Stopping `apiserver` is the only way to get them out of memory.

### Facts without a summary

A caller with "summary" depth finds a fact by its summary alone. A fact without one
can't be found at that depth. There is no real summarizer yet, so this is true of
every fact that is approved now, and of older ones, whose summary is only a
placeholder (`[stub summary: …]`). The list of proposals says so beside each one, in
the browser and in `approver`. `GET /api/summaries` gives the number of current facts
without a summary as `facts_without`, and `written` says whether new ones get one.

### Replacing the custody key

Do this to move from a plaintext file to `age` or 1Password. If the key may have
been seen, do "If a key was stolen", below, instead. Something works at every step, so you can stop anywhere and
run the same command again.

1. Describe the new key with `CHUVAR_CUSTODY_NEW_BACKEND`,
   `CHUVAR_CUSTODY_NEW_FILE` and the rest: the same settings as above, with `NEW_`
   in the middle. Leave `CHUVAR_CUSTODY_*` on the current key. Then:

   ```sh
   CHUVAR_CUSTODY_NEW_CREATE=1 go run ./cmd/vault add-key
   ```

2. Move the new settings to `CHUVAR_CUSTODY_*`, restart `apiserver`, and check
   that it starts.
3. Run the `vault retire <id>` command that step 1 printed. It asks for the
   recovery phrase, because retiring cannot be undone: it goes ahead only after
   the new key and the phrase have each opened the vault. If the vault has no
   phrase, `retire` refuses; make one first with `vault new-recovery-phrase`, or
   put `-without-recovery-phrase` before the id.
4. Run `go run ./cmd/migrate` again, as the database owner. Until then Postgres's files
   still hold a copy that the old key opens. Check that it says that no copy is left.
5. Make a new database backup. **Keep the old key, offline, until every backup
   made before step 4 is gone**: those may open only with the old key or with the
   recovery phrase of that time. A backup made before the first `vault init` opens
   only with the custody key of that time, never with a phrase.

`vault status` lists every key and which are still active. Look for any you do not
recognise: someone who once held a key could have added one of their own.
`vault retire` refuses the key you are using, so a working key always remains.

If you retired a key or replaced the recovery phrase before `cmd/migrate` did step 4,
run it once now, and make a new backup after it. Until then the old key or phrase may
still open a copy of the database's files, also one made since you retired it.

**This does not undo a theft.** Someone who has the old key *and* a copy of the
database from before you retired it can still open that copy, and the data keys in
it are the ones still in use, so they could open any later copy they get as well.
Someone who can write to the database as `chuvar_app` or its owner can also put a
saved copy of a retired key's row back. The next section is for that.

### If a key was stolen

`vault replace-keys` replaces everything that opens the vault: the custody key, the
recovery phrase, the root key and the data keys. Then it encrypts every sealed value
again. No key or phrase from before opens the database after that, nor any dump that is
made after it. Postgres's own files keep old values for longer: see step 5.

First decide what the thief may have had, with the list at the start of "Shut everyone else out", above. If that includes the owner's
password, begin with "After someone had the owner's password", also above.

1. Stop every `apiserver`. One that is left running keeps the old keys. Once they are
   replaced it refuses to enrol a device or take a fact, a proposal or a request. But
   one built before `vault replace-keys` existed does not notice: it goes on encrypting
   with the old key, without an error, and nobody can open what it stores. Stop
   `brokerd` too: step 5 needs the database to itself.
2. Stop the thief reaching the database. Do steps 1 to 6 of "Shut everyone else out", but don't start chuvar
   at the end. Its step 5 has nothing for you to do. Then move the backups to a place that the thief can't
   reach, and make one more: it is the only way back from step 3.
3. Describe a new custody key with `CHUVAR_CUSTODY_NEW_*`, as for "Replacing the
   custody key". It has to be one that never opened this vault, which chuvar cannot
   check: a stolen key that you retired or replaced earlier would open it again. Leave
   `CHUVAR_CUSTODY_*` on the current key. If that is lost, run `vault recover` first, as in "If the custody key is lost", below. Then
   don't start `apiserver`, and use yet another new key here. Then:

   ```sh
   CHUVAR_CUSTODY_NEW_CREATE=1 go run ./cmd/vault replace-keys
   ```

   It shows a new recovery phrase and asks you to type it back.

   **If it asks whether you finished a replacement yourself,** answer for yourself, because it can't know. It found a record
   of one in `audit_log`, and each of chuvar's database passwords is enough to add a false one. If you are not sure, do what it
   says under "No, or not sure".

   **If it says that neither key opens the vault, or that a data key does not open,** first check that `CHUVAR_CUSTODY_*` describes the
   key that `apiserver` last started with; after `vault recover`, the key that it added; after a restore, the key of that backup. If it does, and you did not replace the keys yourself, the thief may have damaged them. Then
   there are two ways on. Either way, do step 6 in any case.

   *Restore a backup from before the theft that the thief could not have changed.* You lose what was stored since. chuvar's roles are still there, so all you need is an empty
   database. Make one with `docker compose exec postgres psql -U chuvar -d postgres`:

   ```sql
   ALTER DATABASE chuvar RENAME TO chuvar_damaged;
   ALTER DATABASE chuvar_damaged ALLOW_CONNECTIONS false;
   CREATE DATABASE chuvar;
   ```

   The second line closes the old database to everyone. Without it, every role that could use the old one still can. To look at it
   later, run the same line with `true`, and close it again after that. A dump of all databases leaves a closed one out, and `pg_upgrade`
   refuses while there is one.

   Then use the `pg_restore` command from "Restoring a dump on another server", above, and run `cmd/migrate` as the owner (step 5 shows
   how to give it the owner's address; leave out `-rewrite-sealed`). Point
   `CHUVAR_CUSTODY_*` at the key that was in use when the backup was made, and do this step again.

   *Or start the vault again.* For now that loses only the devices, but it keeps whatever the thief changed. First point `CHUVAR_CUSTODY_*`
   at a key that never opened this vault. `vault init` does not read the `NEW_` settings, and **would take the stolen key without a word**.
   Do steps 1 to 4 of the list under "If the custody key is lost", below, with `CHUVAR_CUSTODY_CREATE=1` for `vault init` if that key does
   not exist yet. Don't start `apiserver`. Skip step 4 here and go on with step 5.
4. Move the new settings to `CHUVAR_CUSTODY_*`, without `_CREATE`, but do not start
   `apiserver` yet. **From step 3 on, never run `vault recover` while `CHUVAR_CUSTODY_*`
   still describes the old key.** It enrols the key it finds there, so the stolen key
   would open the vault again.
5. As the database owner, rewrite the tables. First put the owner's address, with the new password, in the file that the command
   below names (the end of "Rotating the database password", above, shows how). Until then Postgres's files still hold
   the old encrypted values and the old locked keys, which someone who copies the
   files could open with a stolen key. It refuses while anything else is connected.

   ```sh
   DATABASE_URL_FILE=~/.config/chuvar/owner.url go run ./cmd/migrate -rewrite-sealed
   ```

   It cannot reach the write-ahead log or freed disk space ("What stays on the disk",
   below). If the thief may have the disk, or get it, move to a new database as
   described there. Do step 6 first, because the move starts `apiserver`.
6. If the thief may have had a copy of the database, they have the secrets that your
   devices use now, and encrypting those again does not change them. The old devices still
   work, but for the thief too. So do "Take back what a thief gave themselves", above, before `apiserver` starts. Do the same if they may have had
   `apiserver`'s password or one of your devices.
7. Start `apiserver`. If you did step 6, enrol a device at once. Then start `brokerd`, unless the thief may have had its
   signing key too: with that they can sign commits without `brokerd`. In that case first remove its public key everywhere
   that trusts it, and make a new key at a new path ("brokerd's signing key", below).
8. Make a new backup. Every older one still opens with the old keys, so destroy them,
   or lock them away together with the old key. If you made `chuvar_damaged` in step 3, the old keys open that too: run
   `DROP DATABASE chuvar_damaged;`.

You can stop step 3 at any moment, or lose the machine: either everything was replaced
or nothing was. **Keep the old and the new custody key, and both phrases, until you have
run the command again.** It then says which key works, and asks what step 3 describes. If it was cut off just after it
finished, only the new ones do. Once every key was replaced, it replaces them again only
with `-again`. If that run is cut off, repeat it with `-again`. After a run that was cut off it can
say that the new key was there already. That is expected, as long as you made that key for this.
It asks about `-again` only while the key that it made is in use. With another key, that warning about the new key is all you get.

It locks the tables while it works and needs free disk space for a second copy of every
sealed value. It changes nothing if it finds a value that does not open, because sealing
the rest again would hide that one is lost. It names the row. Restore that value from a
backup made with the same data key, or give it up as the owner and run the command again:

- For a device after a theft, do "Take back what a thief gave themselves", above, first. Otherwise set its `totp_secret_enc` to `NULL`. Then revoke it and enrol it again
  from another device. If there is no other, follow "Recovery: every enrolled device is
  lost", below.
- For a fact, a proposal or a request, first check that you trust its readable text, as
  in "When sealed copies do not match", above. Then set every `_enc` column of that row
  to `NULL`, and `apiserver` seals the readable text again when it starts.

There is no undo. Going back means restoring a backup from before, with the old keys,
the stolen one included.

It cannot take back what the thief could already read. And while facts, proposals and
justifications are also stored readable, it protects only the devices' secrets.
`brokerd`'s signing key is separate, and `replace-keys` does not touch it: see step 7.

### Replacing the recovery phrase

If someone else may have seen the phrase, this is not enough: with an old copy of the
database it opens as much as a stolen key. Do "If a key was stolen", above, instead.

```sh
go run ./cmd/vault new-recovery-phrase
```

The earlier phrase stops working at the same moment, except on older copies. Run
`go run ./cmd/migrate` again and make a new backup, as in steps 4 and 5 of
"Replacing the custody key". Keep the
earlier phrase until every older backup is gone. To check that you still have a working phrase, run
`vault recover` with your current custody key configured: it answers "The recovery
phrase works".

### What stays on the disk

Postgres does not erase a value when chuvar replaces or clears it. Where the old one
can still be, and what removes it:

| Place | What removes it |
|---|---|
| The tables with the vault's locked keys, and Postgres's statistics | `cmd/migrate`, each time it runs. If Postgres kept old rows, it says so, and what to look for. |
| The other tables with encrypted values | `cmd/migrate -rewrite-sealed`, with chuvar stopped. If Postgres kept old rows, it fails, and says what to look for. |
| The write-ahead log | Nothing chuvar runs. Postgres overwrites it in time, which can take very long on a quiet database. A copy of the data directory includes it, so make backups with `pg_dump`. An archive of it, if you set one up, keeps it for as long as the archive exists. |
| Freed disk space | Nothing chuvar runs. It lasts until something else uses the space. |
| Postgres's own log | Nothing chuvar runs. It can hold parts of a row when storing it fails, and whole values if you turn statement logging on. Leave that off. |

So if someone could get at the disk later, do not rely on cleaning up. Move to a new
database on fresh, encrypted storage: a dump carries only the current values, none of
these. It does not carry the `chuvar_*` roles, so create those first ("Restoring a dump on another server", above). Destroy the old
storage only after the restore has finished without an error, `apiserver` has started on
the new database, and `vault recover` has accepted the recovery phrase there. This guide
has no tested steps for the move yet.

If someone may already have a copy, moving is not enough. The data keys that they can
open in it are the ones the new database uses too. Replace them before you make the dump:
see "If a key was stolen", above.

### Rolling migrations back

chuvar has no command for that. golang-migrate has one of its own. A rollback past `kek_wrappings` would destroy the only copies of the root key, so it
refuses while there are any. Row security can hide them from it. So first stop chuvar and look, as the database owner:

```sql
SELECT oid::regclass, relowner::regrole FROM pg_class WHERE (relrowsecurity OR relforcerowsecurity) AND relnamespace = 'public'::regnamespace;
```

It should list nothing: chuvar doesn't use row security. If it lists a table, find out who did that, and take it back with
`ALTER TABLE <table> DISABLE ROW LEVEL SECURITY, NO FORCE ROW LEVEL SECURITY`. `SHOW default_transaction_isolation;` should say `read committed`: at another level the rollback can miss
keys that were saved just before. If it says something else, find out who changed that, and set it back. Then make a backup.

The migration `no_rows_hidden_from_owner` takes forced row security off `kek_wrappings`, `reviewer_tokens`, `webauthn_credentials` and `enrollment_latch`, without saying so, and its rollback takes it off
`kek_wrappings` once more. That does not help a database without this migration, nor if somebody hides the rows again later and its own rollback is skipped or already done.

If a step fails:

- *It says that the vault is initialised:* stop, and restore the backup that you just made. That brings you back to where you started; only a backup from
  before `vault init` gets you further back. Don't go past this step by hand: the later ones drop
  the data keys, without which nothing sealed can be read.
- *Anything else:* chuvar's table `schema_migrations` now names the version below the step that failed. Put right what it complains about. Then write in the version of the step that
  failed, not the one it shows, and try again. If the connection broke and the step now complains that something does not exist, or exists already, the step had worked:
  write in the version that was shown.

To write in a version, as the database owner, here for example 20261222200000:

```sql
UPDATE public.schema_migrations SET version = 20261222200000, dirty = false;
```

It should answer `UPDATE 1`. That is what golang-migrate's `force` does, but that tool can pick a table of that name in another schema. Whenever you use it, end the address that you give it with `?search_path=public`, or with `&search_path=public` if it has a `?` already.

**If `cmd/migrate` itself fails at `no_rows_hidden_from_owner`**, it changed nothing, unless the connection broke. The error contains the text of that file, and from then on `cmd/migrate` says `Dirty database version 20261224100000`.

- *`must be owner of table`, `permission denied for table`, or `query would be affected by row-level security policy`:* the table that it names belongs to another role. `\dt public.*` shows which. That role or a superuser has to hand it to the owner of the
  database: `ALTER TABLE <table> OWNER TO <owner>;`. If you have neither, ask the company that hosts the database.
- *Anything else,* such as a broken connection: there is nothing to put right.

In both cases then write in version 20261222200000, as shown above, and run `cmd/migrate` again. It does no harm if the step had worked after all.

### If the custody key is lost

If someone else may have the key, begin with "If a key was stolen", above: its step 3 says when to come here.

With the recovery phrase, point `CHUVAR_CUSTODY_*` at a new key and run:

```sh
CHUVAR_CUSTODY_CREATE=1 go run ./cmd/vault recover
```

It asks for the phrase, enrols the new key, and prints what to do next.

Without the phrase, sealed secrets are unrecoverable — that is what sealing means.
Nothing in the database can open them, and no procedure here can either. What
remains is to start the vault again, in this order:

1. Stop `apiserver`. It still has the keys that step 3 deletes, so afterwards it would
   refuse to store a device, a fact, a proposal or a request. One built before
   `vault replace-keys` existed would store them without an error, and lose them.
2. Do steps 1 and 2 of "Recovery: every enrolled device is lost", below, but do
   not start `apiserver` yet.
3. As the database owner, delete the keys and everything only they could open. For
   now facts, proposals and justifications are also stored readable, so this loses
   none of them:

   ```sql
   BEGIN;
   TRUNCATE kek_wrappings, data_keys;
   UPDATE facts SET content_enc = NULL, summary_enc = NULL, embedding_enc = NULL;
   UPDATE staged_diffs SET content_enc = NULL;
   UPDATE grant_requests SET justification_enc = NULL;
   COMMIT;
   ```

4. Run `vault init` with a new custody key.
5. Start `apiserver`, which seals the rows again, and enrol a device at once.

### Migrating to sealed TOTP secrets

The `seal_totp_secret` migration **refuses to run** while any plaintext
`totp_secret` is present, and reports how many. That refusal is deliberate:
dropping populated secrets would reset the ever-enrolled count to zero and
reopen the token-enrollment gate (see "Why there is no API path for this"
below), silently, during what looks like a routine upgrade.

To proceed, re-enrolment must be a decision rather than a side effect:

1. Confirm you can re-enrol every device you care about — you will be scanning
   fresh QR codes for all of them.
2. Run the break-glass procedure below to clear the secrets deliberately, in a
   transaction you inspect before committing.
3. Re-run the migration. With no plaintext secrets left, the guard passes.
4. **Enrol a device immediately** — between steps 2 and 4 the deployment is in
   the ungated state, and any bearer token can mint and self-enrol.

---

### Keys in memory

`apiserver`, `brokerd` and `vault` switch off core files at start and, on Linux, mark
themselves non-dumpable, so another process of the same user cannot attach a
debugger or read their memory and environment through `/proc`. To debug one of
them on Linux you need root, or a build without that call. If either protection
fails to apply, the process does not start.

**On macOS there is no equivalent wired up.** `apiserver` and `vault` log a warning
and run anyway: use macOS for development only.

Each key has one copy in a locked page that does not reach swap. Other copies
can: the ones Go makes while encrypting, the signer `brokerd` keeps for its whole
life, a typed passphrase, and all decrypted content. Use encrypted swap.

An error at boot naming the locked-memory limit means `ulimit -l` (systemd:
`LimitMEMLOCK=`) is too low. Each key needs one memory page.

## When chuvar refuses because of the schema public

chuvar's tables are in the schema `public`. A function, an operator or a trigger that another role puts there can end up
running with the rights of whoever is connected, and for `cmd/migrate` that is the owner. So none of chuvar's programs
uses the database while other roles can make things in `public`, or while something there belongs to one. The message
lists what it found, and nothing was changed:

    other roles have, or can make, things in the schema public …: every role (PUBLIC) can create things in public

"The owner" here is the owner of the database, a superuser, or a role that may become one of them with `SET ROLE`. `chuvar_app`,
`chuvar_agent` and `chuvar_broker` never are.

Postgres 15 and later do not let every role create things there. But a database keeps the old setting when it comes from
Postgres 14 or older, by `pg_upgrade` or from a dump. chuvar itself needs Postgres 18. If yours is older, make a dump and restore it on a
server with 18 ("Restoring a dump on another server", above).

**If the message begins with `SOMETHING CHANGED`, or speaks of a transaction that is open,** go to the end of this section first.

**If you came from another section,** such as "If a key was stolen", or have just restored a dump: do these steps too, but **don't start chuvar** in step 7. Go
back to where you were instead. Leave out step 4 of "Shut everyone else out" if you have just done it, unless the message speaks of a
transaction that is open: then someone may have the new passwords too. A role that has its new password already may log in again in step 6 there.
If "When a tripwire stopped chuvar" sent you, go back there before step 7.

1. **Follow "Shut everyone else out", under "Least-privilege database roles" above, up to its step 5**, before you change anything. What someone has begun can still
   arrive after you took their right away, and a session can keep a role that it no longer has. Steps 2 to 6 here are the work that its
   step 5 speaks of. Do them in `psql`, as a superuser if you have one, otherwise as the owner, and begin with this line. It keeps your own commands from
   using anything in `public`, so name the schema everywhere:

   ```sql
   SET search_path = pg_catalog, pg_temp;
   ```

   If you are a superuser, also run `SET event_triggers = off;`, so that nobody's event trigger runs while you work.

   If that step also sends you to "Take back what a thief gave themselves", do that after step 6 here, in a new `psql`.

2. **Take the right away.** Use the role that the message names:

   ```sql
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
   ```

   If Postgres warns that `no privileges could be revoked`, nothing has changed: `public` belongs to another role, as it does in a database
   from Postgres 14 or older. A superuser has to run this once, and then the owner can do it. If only the company that hosts your
   Postgres has one, ask them:

   ```sql
   ALTER SCHEMA public OWNER TO pg_database_owner;
   ```

   | The message says | The statement |
   |---|---|
   | `can put triggers on public.facts` | `REVOKE TRIGGER ON public.facts FROM the_role;` |
   | `can tie tables of its own to public.facts` | `REVOKE REFERENCES ON public.facts FROM the_role;` |
   | `will have TRIGGER or REFERENCES on every new table of the_owner` | `ALTER DEFAULT PRIVILEGES FOR ROLE the_owner REVOKE TRIGGER, REFERENCES ON TABLES FROM the_role;`, and the same with `IN SCHEMA public` before `REVOKE` |
   | `can act as the owner of the database` | `REVOKE the_owner FROM the_role;`, or `ALTER ROLE the_role NOSUPERUSER;`, or if it owns the database, `ALTER DATABASE chuvar OWNER TO the_owner;` |
   | the same, for a role that should count as the owner | `GRANT the_owner TO the_role WITH SET TRUE;` |
   | `schema public belongs to the_role` | `ALTER SCHEMA public OWNER TO pg_database_owner;`, then `GRANT CREATE ON SCHEMA public TO pg_database_owner;` |
   | the role that you migrate with | that role should own the database: `ALTER DATABASE chuvar OWNER TO the_role;` |

   If the same line is still there afterwards, another role gave that right. `\dn+`, `\dp public.*` or `\drg` shows which one: use
   `SET ROLE that_role;`, the same statement again, and then `RESET ROLE;`. Without a superuser, first run
   `GRANT that_role TO CURRENT_USER WITH SET TRUE;`. If Postgres refuses that, ask the company.

   The check covers what a role could leave behind with rights that can be granted on chuvar's things, on the schema `public` or on the
   database. If a role other than the owner ever owned anything of chuvar's, no check can tell what it left there: restore. The same goes for
   a role that could act as the owner, unless you gave it that yourself. "After someone had the owner's password", above, says how. Follow that instead of the rest of this.
3. **Run `DATABASE_URL_FILE=~/.config/chuvar/owner.url go run ./cmd/migrate`.** It now lists what is already there, and whose it is. Go through steps 4 to 6 for
   each, until it lists nothing. For `schema public belongs to`, use the table in step 2. **Don't run it if your version of chuvar kept its tables in another
   schema:** see "When chuvar's tables are in another schema", below.

   **Never drop a table or a sequence, whoever it belongs to:** Postgres may do that at once, and what was in it is gone. Move it out of the way
   instead, as steps 5 and 6 show. For anything else that you drop in those steps, never add `CASCADE`, and never do what a `HINT` of Postgres's suggests. If Postgres refuses to drop
   something because others depend on it, go by what it names:
   - *A trigger*, such as `trigger t on table facts`: that is on the list too, so drop the trigger first. But if it is `grants_notify_revoked on
     table grants`, stop: the thing is chuvar's, see step 4.
   - *Something that you added yourself*, such as a view, a function, an event trigger, an index or a constraint: drop that first, and nothing else.
   - *An extension* (`because extension vector requires it`): leave both. If the role is one of yours, let it count as the owner, as the table in step 2 shows.
   - *Anything else, above all a table or a column:* **drop nothing. That could delete your data.** Someone who owned that table tied the two together,
     so restore, as "After someone had the owner's password", above, says.
4. **If something of chuvar's own is on the list, don't drop it and don't move it.** These tables are chuvar's:

   `agent_tokens`, `audit_log`, `capability_grant_identities`, `capability_grant_tokens`, `data_keys`, `enrollment_latch`,
   `fact_scopes`, `facts`, `grant_requests`, `grant_scopes`, `grants`, `kek_wrappings`, `propose_write_rate_limits`,
   `reviewer_tokens`, `schema_migrations`, `signing_policies`, `staged_diffs`, `tripwire_events`,
   `webauthn_challenges`, `webauthn_credentials`.

   So are the function `chuvar_notify_grant_revoked` and the trigger `grants_notify_revoked` on `public.grants`.

   - *They belong to another role, and you restored this database from a dump:* that was done as the wrong role. Restore it again as the
     owner, into an empty database. **Don't drop the present one:** the dump lacks whatever was stored after it was made. Rename and close it, as step 3 of
     "If a key was stolen", above, shows, but call it `chuvar_kept` in both lines. There are no tested steps for moving newer data over. If you need that data, or no longer
     have the dump, stop here, and leave chuvar stopped and the database as it is.
   - *They belong to another role otherwise, or the function is `not as chuvar made it`, or the trigger `is switched off` or `is missing`:* a role owned something of
     chuvar's. Restore, as "After someone had the owner's password", above, says. The exceptions: if the role is one of yours and should count as
     the owner, use the table in step 2. If you switched the trigger off yourself, switch it on:
     `ALTER TABLE public.grants ENABLE TRIGGER grants_notify_revoked;`. If you have just dropped it yourself, make it again, as below. If it is missing after a restore,
     that stopped halfway: restore again into an empty database.
   - *The trigger `is not chuvar's`:* someone changed it. Run `DROP TRIGGER grants_notify_revoked ON public.grants;`, and then make it again as the owner:

     ```sql
     CREATE TRIGGER grants_notify_revoked AFTER UPDATE OF revoked_at ON public.grants FOR EACH ROW
       WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
       EXECUTE FUNCTION public.chuvar_notify_grant_revoked();
     ```

     Then go on with step 6, because someone has the password of a role that had this right.
5. **Something that you made yourself**: move it to a schema of its own, as a superuser or as the role that it belongs to.

   ```sql
   CREATE SCHEMA mine;
   ALTER TABLE public.my_table SET SCHEMA mine;
   ```

   Without a superuser, become that role for the second line: `GRANT CREATE, USAGE ON SCHEMA mine TO the_role;`,
   `GRANT the_role TO CURRENT_USER WITH SET TRUE;`, `SET ROLE the_role;`, and `RESET ROLE;` after it.

   These can't be moved, so they stay on the list until you drop them:

   | The message says | The statement |
   |---|---|
   | `trigger t on public.facts is not chuvar's` | `DROP TRIGGER t ON public.facts;` |
   | `table constraint c on mine.t ties a table outside public to public.facts` | `ALTER TABLE mine.t DROP CONSTRAINT c;` |
   | `table mine.t is outside public and a child of public.facts` | `ALTER TABLE mine.t NO INHERIT public.facts;` |
   | the same, and Postgres answers `cannot change inheritance of a partition` | `ALTER TABLE public.my_table DETACH PARTITION mine.t;`. It keeps its rows, but queries on `my_table` no longer show them |
   | `event trigger e belongs to the_role` | `DROP EVENT TRIGGER e;`, as a superuser |

   `function mine.f() is used from public or by an event trigger` names what is used, not what uses it. `DROP FUNCTION mine.f();` says what does,
   and drops nothing as long as something does. If that is a view, a function or an event trigger of your own, drop it first. Otherwise go by the list before step 4.
   If it is a table that is used from public, restore, as "After someone had the owner's password", above, says.
6. **Something that you don't know**: someone has the password of the role that owns it. Drop it, for example with
   `DROP FUNCTION public.f(text);` or `DROP TRIGGER t ON public.facts;`, or with a statement from the table in step 5. If it is a table, a view or a sequence, move it out of the way instead:
   `CREATE SCHEMA quarantine;`, and `ALTER TABLE public.x SET SCHEMA quarantine;`, which also works for a view and a sequence. Without a superuser, become the role that it belongs to for the second one, as step 5 shows, with `quarantine` for `mine`;
   if Postgres refuses that, ask the company that hosts it. If a type can't be dropped because such a table uses it, move it too: `ALTER TYPE public.kind SET SCHEMA quarantine;`. Don't read from a table or view that you moved: that can run its owner's code.
   If you left out step 4 of "Shut everyone else out", do it now: whoever has that password must not get back in.
7. **Do step 6 of "Shut everyone else out".** That lets the others back in and starts chuvar. If another section sent you
   here, only let the others back in.

**Never give such a thing to the owner**, with `OWNER TO` or `REASSIGN OWNED`. A function can be made so that it runs
with its owner's rights, and a view always does.

**If the message says that others have had a transaction open for a while**, it names them. It can be a long job of chuvar's own, such as
`vault replace-keys`: wait for that. Otherwise do steps 1, 3 and 7 here, and don't leave out the new passwords: someone who does this on purpose has one.
If it was `cmd/migrate -rewrite-sealed` that said this, close `psql` and run it again before step 7. Any other command needs its own role: run it once
the others are back in, before you start chuvar.

**If it says `SOMETHING CHANGED WHILE THIS RAN`**, someone got in between, and their code may have run with the owner's rights. Treat it as a
break-in by someone with the owner's password: see "After someone had the owner's password", above. Keep a copy of the database to look at.

If it says that the last look at the database failed, nobody knows yet. Run the same command again: it looks first. If it then refuses because
of the schema `public`, treat that as `SOMETHING CHANGED WHILE THIS RAN`.

## When chuvar's tables are in another schema

    db: chuvar's tables are not in the schema public, and it looks for them only there …. Nothing was changed. They are in old_schema

Older versions put chuvar's tables in a schema named after the role that they connected as, if there was one, or in one that
the address named. This version looks only in `public`. It would find nothing there, and `cmd/migrate` would start a second,
empty store. So every program of chuvar's stops instead.

**Go back to the version that you had.** Your data is untouched, and that version still works with it. There are no tested steps for moving
the tables to `public` yet.

If those tables are only an old copy and you want to start with an empty store, rename and close this database and make an empty one, as step 3
of "If a key was stolen", above, shows, but call it `chuvar_kept` in both lines.

**If chuvar only warns** that `another schema has tables like chuvar's`, it can't tell which ones you use. It goes on with `public`. That is right if the others are a
copy. If your data is in the others, stop chuvar at once and go back to the version that you had. It warns when
- `public` has chuvar's tables too, or
- the others belong to a role that isn't the owner of the database, a superuser, or a role that may become one of them with `SET ROLE`. If `public` has none,
  chuvar says that the database `has never been migrated`. **Don't run `cmd/migrate` then.** It would start an empty store.

## When a tripwire stopped chuvar

A tripwire stops chuvar when something looks like an attack on it. `apiserver` then destroys its keys, closes its
addresses, records why, and ends. It does not start again until a person has acknowledged the event. It says
which events there are:

    a tripwire stopped chuvar, and it stays down until a person has looked into it …
    Unacknowledged events: 1: <id> at <time>, "<what tripped>": "<detail>"

| What tripped | What it means |
|---|---|
| `refused_query` | Postgres refused one of `apiserver`'s own queries for lack of rights. Its queries never need a right that the migrations don't give it. |

**After `refused_query`**, look at these in step 1 below, in this order. All of it works while chuvar is down.

1. *Did `apiserver` record it?* Then its log has a line with `SECURITY`, this signal and the same detail, from the minutes before the event. If the log is complete and has no such line, someone with a database password added the
   event, whatever it says. Follow "Shut everyone else out", as step 1 below says.
2. *Which right is it?* The detail names the table, as in `permission denied for table grants`. `\dp public.grants`, in `psql` as the owner, shows who has which rights on it now. What `chuvar_app` should have is in
   `backend/internal/db/apiserver_rights.txt`.
3. *Is a right missing there?* Only the owner of the tables or a superuser can take it away. If you or a script changed rights, restored something or migrated at the time of the event, then that was it: acknowledge the event, run
   `cmd/migrate -reset-rights`, under "When apiserver has too many rights" below, and start `apiserver`. If not, assume that someone has the owner's password, and follow "After someone had the owner's password", above, instead
   of the steps here.
4. *Is every right there, and had you just started another version of chuvar?* Then a query of the new version may need a right that no migration gives. Acknowledge the event, and go back to the version before.
   `-reset-rights` doesn't help with that. If the older one doesn't start either, leave chuvar stopped.
5. *Is every right there, and it is no new version?* If you or a script changed rights or restored something at the time of the event, then that was it: a restore gives the rights back last. Acknowledge the event. If not, follow
   "After someone had the owner's password": with it one can take a right away for a moment, or make a query fail in other ways.

An event with another name was added by someone with a database password. Connections that aren't chuvar's don't trip it yet (issue #84).

**The exit code** tells the program that runs `apiserver` what to do. Have it restart `apiserver` after neither 3 nor 4. `go run` always ends with 1, so build `apiserver` for this:

| Code | Meaning |
|---|---|
| 1 | It could not start, or stopped after an ordinary error. The log says why. |
| 3 | There is an event that nobody has acknowledged. |
| 4 | It looks like an attack, but the event may be missing from the record. The log has it: look for `SECURITY`. **`apiserver` may start again without a question**, so do step 1 here before you start it. If there is no event, leave out step 2. |

**Let `apiserver` end by itself.** Recording the event can take minutes, for example if something has the table locked or keeps ending its connections. Until then `apiserver` is still there, but it has no
keys and answers nobody. Ctrl-C and `kill` don't end it then. `kill -9` does, and the event may then be missing. Many programs that run others,
such as Docker and systemd, do that by themselves some time after they were told to stop one.

1. **Find out what it was before you do anything else.** `apiserver`'s log shows what happened
   just before. Did you, or a script, connect to the database at that time? If you can't
   explain it, assume that someone has a database password and has copied the database. Follow "Shut everyone else out",
   under "Least-privilege database roles" above, with new passwords for every role. Step 2 here is then the work that its step 5
   speaks of. If they could have had a custody key or the recovery phrase too, do step 2 here, and then "If a key was stolen", above, instead of step 3.
2. **Acknowledge the event**, with the owner's address, as for a migration:

   ```bash
   DATABASE_URL_FILE=~/.config/chuvar/owner.url go run ./cmd/migrate -acknowledge <id>
   ```

   It shows the event and asks you to type `yes`. It needs neither `apiserver` nor the custody
   key. The event stays on record. If there are more, it lists the first few; each needs its
   own acknowledgement. This shows them all, in `psql` as the owner:

   ```sql
   SELECT id, happened_at, signal, left(detail, 200) FROM public.tripwire_events WHERE acknowledged_at IS NULL ORDER BY id;
   ```

   If the command says that others have had a transaction open for a while, someone is in the way. Do step 1 of the next part, then come back to this step.
3. **Start `apiserver`**, or do step 6 of "Shut everyone else out" if you followed that.

`brokerd` and the `vault` command do not look at the events, so both still work.

`apiserver` cannot acknowledge an event itself, and nor can anyone who has only its password, as
long as it connects as `chuvar_app` ("Provisioning" above) and not as the owner. Whoever
has the owner's password can. The question at the terminal is there so that a helpful
agent or script doesn't do it in passing. It protects nothing.

### When the record of events cannot be used, or holds far too many

`apiserver` also stays down when an event could be missed: when it cannot read the record or
add to it, when its own role could acknowledge events, or when the table is `UNLOGGED` or has a parent or a child table. The message says
`the record of tripwire events cannot be used`, and why.

If it, or `cmd/migrate`, lists things in the schema `public` that others have or can make, follow "When chuvar refuses because of the schema public" above
first, and come back here before its step 7: until then `cmd/migrate -acknowledge` refuses too.

**Did someone have the owner's password?** `apiserver`'s password is not enough to remove or replace the table, to put a trigger, a rule or row
security on it, to make it `UNLOGGED` or give it a parent or a child table, or to give `chuvar_app` more rights. If the message says that one of these happened, and it was not you, something
that you ran or a damaged disk, follow "After someone had the owner's password", above, instead of the steps here.

**If the message speaks of something read-only,** first run this in `psql` as the owner:

```sql
SHOW default_transaction_read_only;
SET default_transaction_read_only = off;
ALTER DATABASE chuvar RESET default_transaction_read_only;
```

If the last line fails too, you are connected to a read-only copy of the server: use the address of the main one. Otherwise go by what the first line says:

- *`off`:* if the message came from `apiserver`, the setting is on its role, and step 1 removes it. If it came from `cmd/migrate`, look at the owner's address.
- *`on`:* it was usually on the whole database, and none of the steps here would have worked. `apiserver`'s password is not enough for that either, so ask the same
  question about the owner's password.

If a new `psql` still says `on`, this shows where that comes from: `SELECT source FROM pg_settings WHERE name = 'default_transaction_read_only';`

- *`user` or `database user`:* the owner's own role. After the `SET` line, run `ALTER ROLE chuvar RESET ALL;` and `ALTER ROLE chuvar IN DATABASE chuvar RESET ALL;`.
- *`configuration file`:* the whole server. A company that hosts Postgres may do that when the disk is full: free some space, or ask them. On your own server, run
  `ALTER SYSTEM RESET default_transaction_read_only;` and `SELECT pg_reload_conf();`.

1. **If someone else may have `apiserver`'s password, follow "Shut everyone else out", under "Least-privilege database roles" above, up to its
   step 5.** The steps below are the work that it speaks of there. Someone with that password can keep the table busy, and can leave settings on the role that a new password
   doesn't remove. Do this too if the message speaks of something cancelled, timed out or read-only, or says that others have
   had a transaction open for a while. Leave out nothing there, also not the new passwords, nor "Take back what a thief gave themselves".
   If you came from "When chuvar refuses because of the schema public", you have done this already.
2. **If the message says that `chuvar_app` could acknowledge events**, follow "When
   apiserver has too many rights" below. Setting the record aside does not help with that. Until now, whoever had `apiserver`'s password could have deleted
   events without a trace. If you can't rule that out, do step 1 too. When that section tells you to start `apiserver`, come back here.
   Then look at `\dp public.tripwire_events`, in `psql` as the owner. `apiserver` does not check what other roles can do to this table, and one that can change or delete
   events can hide them. If it shows a role other than the owner and `chuvar_app`, take its rights away: `REVOKE ALL ON public.tripwire_events FROM that_role CASCADE;`. Go on
   with step 5.

   **If it says that the role `chuvar_app` does not
   exist**, chuvar's roles are missing on this server: see "Restoring a dump on another server" above, also if you have restored it already.
3. **Otherwise, or if there are more events than you can go through, set the whole record
   aside**, again with the owner's address:

   ```bash
   DATABASE_URL_FILE=~/.config/chuvar/owner.url go run ./cmd/migrate -acknowledge all
   ```

   It does this also for a table that is damaged, missing or not the one chuvar made. It shows
   what is unacknowledged, if it can read that, and asks. It waits two minutes for your answer, because nothing can be recorded meanwhile. Then the table is called
   `tripwire_events_<date>_<time>`, and an empty one takes its place. Nothing is deleted. The command takes the rights on the old table from everyone but
   the owner. If others had some that chuvar had not given, it says who. It also cuts the table's link to a parent table and names that. If it says that the table is still linked,
   whoever may change the parent may be able to change the old events there. Step 4 shows how to cut the link by hand: use the new name of the table there, and `psql` says what is in the way.

   If it can't show the events because of a trigger or a rule that you have already dropped, Postgres still remembers the trigger or rule:
   `VACUUM public.tripwire_events;` as the owner, and try again.

   If the message said that the table is unlogged, Postgres would empty the old one too after a crash. Keep it with
   `ALTER TABLE public.tripwire_events_<date>_<time> SET LOGGED;`, as the owner.
4. **If that command fails too**, do the same by hand, from the top folder of the repository. If
   the name `tripwire_events_old` is taken, use another. If Postgres doesn't run in the compose file, use your own `psql`, as the owner.

   ```bash
   docker compose exec -T postgres psql -U chuvar -d chuvar -c "SET lock_timeout = '10s'; ALTER TABLE public.tripwire_events RENAME TO tripwire_events_old; REVOKE ALL ON public.tripwire_events_old FROM PUBLIC, chuvar_app, chuvar_agent, chuvar_broker CASCADE"
   ```

   Then `\dp public.tripwire_events_old`, in `psql` as the owner, should show nobody but the owner. If it shows another role, take its rights away in the same way, so that
   they cannot change the old events.

   If it says `lock timeout`, someone is using the table: do step 1 first. If the table is missing, leave this one out. If
   `chuvar_agent` or `chuvar_broker` does not exist on this server, take that name out of the command.

   If the message said that the table has a parent or a child, `\d+ public.tripwire_events_old` shows them. After `Inherits`: `ALTER TABLE public.tripwire_events_old NO INHERIT that_table;`.
   After `Partition of`: `ALTER TABLE that_table DETACH PARTITION public.tripwire_events_old;`. If that line ends with `DETACH PENDING`, an earlier
   attempt was interrupted: put `FINALIZE` before the semicolon. chuvar never writes to a child table, so one can stay. If the message said that the table is
   unlogged: `ALTER TABLE public.tripwire_events_old SET LOGGED;`.

   Then make the new table:

   ```bash
   docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -1 -U chuvar -d chuvar -f - < backend/internal/db/migrations/20261222200000_tripwire_events.up.sql
   ```

5. **Start `apiserver`**, with step 6 of "Shut everyone else out" if you followed that. If someone could have had a custody key or the recovery phrase,
   do "If a key was stolen", above, before you start it.

Some roles can use every table without a right on it, so neither way keeps them from the old one, and nothing here lists them: superusers, and whoever belongs to
`pg_read_all_data` or `pg_write_all_data`. In `psql`, `\du` shows the superusers, and `\drg` who belongs to which role. If one of them can change every table and
you don't trust it, don't rely on the old one as evidence.

A table that was damaged on the disk is a reason to check the disk and the rest of the
database, and `pg_dump` may fail on it. Once you have looked at an old table, you can drop it.

## When apiserver has too many rights

**If it says that `apiserver`'s role lacks rights,** do step 3 here: it gives them back. But if it adds that `apiserver` is older than the database, use the newer version instead. It doesn't start without them, because the first query that needs one would trip a tripwire.
The usual cause is a dump that was restored without its rights, or only in part. If you can't explain it, look at the lines: `chuvar_app` can give up those with `still to be made` itself, so if there are no others, someone may have its password. Follow "Shut everyone else out", above: step 3 here is then the work that its step 5 speaks of. Any
other line takes the owner's password: follow "After someone had the owner's password", above. If `brokerd` is in use, its role may lack rights too, and that command doesn't see to those: go by step 2.

At each start `apiserver` compares what its database role can do with what the migrations let it
do (`backend/internal/db/apiserver_rights.txt`), and does not start if it can do more. It names each
right, and who has it:

    the database gives apiserver rights that chuvar's migrations do not …:
    chuvar_app: DELETE on table public.audit_log; PUBLIC: SELECT on table public.data_keys

`PUBLIC` means every role, so `chuvar_app` too, and `brokerd`'s. If you connect `apiserver` as a role of your own,
that role is compared as well. It may be a member of `chuvar_app`, and of nothing else.

If the message speaks of the schema `public` instead, follow "When chuvar refuses because of the schema public" above first. That check comes
before this one, also for the command below.

1. **Find out where the right came from.** The usual causes are harmless:
   - A dump restored over a database that was already migrated. The tables then get chuvar's
     default for new tables, which is every right to read and write.
   - A table that you made yourself in the schema `public`, such as a copy, or an extension that
     you added there. They get that default too. Use another schema for your own things.
   - A `GRANT` of your own, or a function of your own with `SECURITY DEFINER`: everyone may call a new function.
   - Something that the company that hosts your Postgres set up.
   - An `apiserver` that is older than the database, for instance after you went back a version. A later migration can have given it that right, and the old one can't know.
     Look for the line in `backend/internal/db/apiserver_rights.txt` of the newer version. If it's there, use that version, and take nothing away.

   If it is none of these, someone probably has a database password. "The owner" here is the owner of the database, a superuser, or a role that may become one of them.
   - *The line names a role other than the owner* (after `granted by`, `it belongs to` or `with the rights of`), *or says that `chuvar_app` is the `owner of`
     something,* **and you had once given that role a right that explains this very line**: `CREATE` on that schema or on the database, or the same right to hand on. Then it was
     probably that role. So it was if `chuvar_app` is a `member of` a role that you don't know, and you had given it `CREATEROLE`.
     Follow "Shut everyone else out", under "Least-privilege database roles" above. Steps 2 to 6 here are the work that its step 5 speaks of.
   - *Anything else, or you aren't sure:* chuvar's roles can't bring this about by themselves, so it was probably someone with the owner's password. Follow "After
     someone had the owner's password", above, instead of the steps here.

   Don't trust `audit_log` in either case. Whoever had `apiserver`'s password while the rights were wrong could change it.
2. **After a restore, restore once more, but only if nothing was stored since**: as the owner, into an empty database, and without
   `--no-acl`. Then every role has its rights back, `brokerd`'s too. **Don't drop the present database:** rename and close it, as step 3 of "If a key was stolen", above,
   shows, but call it `chuvar_kept` in both lines. Then go on with step 6. If anything was stored since, or if you aren't sure, go on with step 3.
3. **Otherwise, put the rights right**, with the owner's address:

   ```bash
   DATABASE_URL_FILE=~/.config/chuvar/owner.url go run ./cmd/migrate -reset-rights
   ```

   It gives `chuvar_app` what the migrations do, takes away the rest on tables, and lists what
   it took. Keep that list: it shows who had what, and a second run no longer does. It touches no data. What it takes from `PUBLIC`, others lose too, and so do those to whom
   `chuvar_app` had handed something on. It doesn't put `brokerd`'s rights right, nor those of a role of
   your own: if `apiserver` still names such a role afterwards, do step 4 for it.

   If it says that only a superuser or the owner of a table or schema can give a right, it changed nothing. First check that you gave it the owner's address, not
   `apiserver`'s. If you did, run the same command with a superuser's address. If you have none, ask the company that hosts the database. `\dt public.*` and `\dn` show whom the tables and the schema belong to.

   If it says that `tripwire_events` does not exist, first follow step 3 of "When the record of events cannot be used", above. If the command there says that `chuvar_app` could
   acknowledge events, `chuvar_app` is a member of another role: take that away first, as step 4 here shows.
4. **Take away by hand what it leaves.** It lists that too. Look at each line first. Then type the statement yourself, in `psql` as the owner, and run the command again:

   | The line | The statement |
   |---|---|
   | `chuvar_app: CREATE on schema other` | `REVOKE CREATE ON SCHEMA other FROM chuvar_app;` |
   | any other with `on`, except those with `still to be made` | the same: `REVOKE`, the line, `FROM` and the role or `PUBLIC` |
   | `chuvar_app: TRUNCATE on all tables still to be made in schema public (when chuvar makes them)` | `ALTER DEFAULT PRIVILEGES FOR ROLE chuvar IN SCHEMA public REVOKE TRUNCATE ON TABLES FROM chuvar_app;` The same for every line with `still to be made`: put in its right, its kind (`SEQUENCES`, `ROUTINES` and so on), its role, and who makes them. Leave out `IN SCHEMA` if the line names none. |
   | `chuvar_app: member of the role x` | `REVOKE x FROM chuvar_app;` |
   | `my_login: member of the role chuvar_app WITH ADMIN OPTION` | `REVOKE ADMIN OPTION FOR chuvar_app FROM my_login;` Without the first words, `apiserver` could no longer use the database. |
   | `chuvar_app: CREATEROLE`, or another single word | `ALTER ROLE chuvar_app NOCREATEROLE;` |
   | `chuvar_app: owner of` something | step 5 |

   Leave out `WITH GRANT OPTION` and `WITH ADMIN OPTION`, and what is in brackets at the end. If Postgres says that dependent privileges exist, add `CASCADE` to the `REVOKE`: that takes the
   right from those to whom it was handed on. Someone else may have chosen a name, so don't paste a line that you don't understand. A `?` in a name can stand for a hidden character, and
   then the name can't be typed. Someone with a password did that on purpose, so see step 1. `SELECT oid, quote_ident(rolname) FROM pg_roles;` finds such a role, and
   `SELECT format('REVOKE %I FROM chuvar_app', rolname) FROM pg_roles WHERE oid = 12345 \gexec` takes it away by its number.

   If the line stays, or Postgres refuses, another role gave the right or has to take it away. The line names it, unless it is a superuser: then `\dp`, `\df+`
   or `\dn+` shows it. Use `SET ROLE that_role;`, the same statement, and then
   `RESET ROLE;`. Without a superuser, first run `GRANT that_role TO CURRENT_USER WITH SET TRUE;`. If Postgres refuses that too, ask the company that hosts it. If they can't
   take the right away, chuvar can't use that database: give it a Postgres of its own.
5. **For something that `chuvar_app` owns:**
   - *You didn't make it:* see step 1, then drop it, for example with `DROP FUNCTION other.f(text);`. **Never add `CASCADE`**, although Postgres suggests it: that can
     delete chuvar's own tables. Don't read from a table or view that you don't know: that can run its owner's code. Without a superuser, become `chuvar_app` for it, as in step 4.
   - *You made it, and nobody else had `apiserver`'s password:* copy it as yourself, for example with `CREATE TABLE other.copy AS SELECT * FROM other.t;`, and drop the old one.

   **Never hand it to another role** with `REASSIGN OWNED` or
   `OWNER TO`: a function can be made so that it runs with its owner's rights, and it
   would then run with yours.
6. **Look at `\dp public.tripwire_events`**, in `psql` as the owner. Only the owner and `chuvar_app` should be listed. `apiserver` doesn't check what other roles can do to this table, and one that
   can change or delete its rows can hide an event. If you find one, take its rights away with `REVOKE ALL ON public.tripwire_events FROM that_role CASCADE;`.
7. **Start `apiserver`**, with step 6 of "Shut everyone else out" if you followed that.

The same command helps when `apiserver` says `permission denied for table schema_migrations`. That is
what a dump restored with `--no-acl` into an empty database leads to: `chuvar_app` has no rights at all. `brokerd`'s role has none then either, and the command does not
change that. If you use `brokerd`, restore again as in step 2.

What this does not see:

- It looks once, at the start. A right that someone adds later shows at the next start.
- While `apiserver` connects as the owner, or as a role that may become the owner, it can do everything anyway. That only logs a warning
  ("Provisioning" above).
- It does not judge what else the owner may have set up: triggers, functions in C or another language that Postgres does not trust, an extension's functions that
  run with their owner's rights, things added to an extension, a table that inherits from one of chuvar's, or settings on the role such as `session_replication_role`, which turns triggers off.
- It leaves out types and languages, and what any role can make by itself, such as large objects and temporary tables. It also leaves out the default rights on what a role makes that is not
  chuvar's owner, such as a superuser of the company that hosts your Postgres. It does see the rights on what that role has made.
- It sees only this database. Give chuvar a Postgres of its own.

## brokerd's signing key

`brokerd` (the Agent Capability Broker, issues #95/#79) holds one decrypted
ed25519 git-signing seed in guarded process memory for its whole lifetime —
see `internal/broker/keyring`'s package doc. Whoever can read that seed can
forge an arbitrary git commit signature directly, with no grant token, no
scope check, no commit-payload parsing, no rate limit, and no audit entry —
the broker's entire purpose, bypassed in one file read. This is a sharper
adversary than the master key section above: that key only unlocks TOTP
secrets at rest; this one unlocks unbounded signing authority. Round-2
review flagged that `brokerd` unconditionally used the plaintext file
backend with no way to choose anything else — see `internal/custody`'s
`BackendFromEnv` (`internal/custody/select.go`) and its use in
`cmd/brokerd/main.go`'s `loadSigningKey` for the fix this section documents.

### Choosing a backend — required, no default

`CHUVAR_BROKER_SIGNING_KEY_BACKEND` selects the custody backend and **must**
be set to one of `file`, `age`, or `1password`. There is no default: an
unconfigured `brokerd` refuses to boot rather than silently falling back to
the plaintext file backend, per CLAUDE.md principle 5 ("missing config ⇒ no
boot"). The refusal names the variable to set.

| Backend | `Sealed()` | What it actually protects against |
|---|---|---|
| `file` | **false**, always | Nothing at rest. The seed sits base64-encoded in a `0600` file; any process running as the operator's OS user — including any agent, since every agent on this deployment shares that user (AGENTS.md §3.0) — reads it and forges signatures directly. Development and low-value PoC use only. |
| `age`, with `..._PASSPHRASE_FILE` set | **false** | The same same-OS-user adversary as `file`: the passphrase sits in a second `0600` file the same reader can already open, with no human interaction. Ciphertext-at-rest against a narrower adversary (a stolen backup, a `pgdata` scrape) only. |
| `age`, prompted interactively | **true** | The passphrase is read once from the controlling terminal (no echo, via `golang.org/x/term`) and never touches disk or an environment variable. Genuinely denies the same-OS-user filesystem reader. Requires a real terminal at boot — refuses cleanly (not a hang) under a non-interactive launcher (systemd, CI) with no passphrase file configured. |
| `1password` | **true**, always | The seed lives in a 1Password vault, encrypted under the account's own Secret Key and password, independent of this codebase. `Unseal` also refuses outright if `OP_SERVICE_ACCOUNT_TOKEN` or an `OP_SESSION_*` variable is present in the environment — either would let `op read` succeed with zero human interaction, defeating the point. See `OnePasswordBackend`'s doc comment (`internal/custody/onepassword.go`) for full setup. |

None of these protect against a process that can read `brokerd`'s own
memory once the seed is unsealed — that is the runtime residual
`internal/custody`'s package doc states plainly, not a gap this selector
closes.

### Per-backend configuration

All variables are namespaced under `CHUVAR_BROKER_SIGNING_KEY_` — deliberately
distinct from apiserver's `CHUVAR_CUSTODY_*` (see "The master key" above).

| Setting | Applies to | Value |
|---|---|---|
| `CHUVAR_BROKER_SIGNING_KEY_BACKEND` | all | `file` \| `age` \| `1password` — required |
| `CHUVAR_BROKER_SIGNING_KEY_FILE` | `file`, `age` | Key file path (`file`) or age-ciphertext path (`age`). Both default to `$XDG_STATE_HOME/chuvar/broker-signing.key`, else `~/.local/state/chuvar/broker-signing.key`, when unset — the filename doesn't change with the backend, only its contents (raw base64 for `file`, age ciphertext for `age`), so set this explicitly if that's confusing for your deployment. |
| `CHUVAR_BROKER_SIGNING_KEY_CREATE` | `file`, `age` | `1` mints a fresh key/ciphertext on first run if none exists. Opt-in on purpose: a silently-minted replacement cannot decrypt anything sealed under a previous key, so a missing key must fail loudly, not regenerate. |
| `CHUVAR_BROKER_SIGNING_KEY_PASSPHRASE_FILE` | `age` | Path to a file holding the decryption passphrase. **Not sealed** (see table above) — set this only when the narrower guarantee, plus restart-without-a-human, is the accepted trade. Omit it to be prompted interactively instead. |
| `CHUVAR_BROKER_SIGNING_KEY_1PASSWORD_REFERENCE` | `1password` | An `op://` secret reference, e.g. `op://Private/chuvar-broker-signing-key/password`. The referenced field must hold base64-encoded key material, same encoding `file` uses. |
| `CHUVAR_BROKER_ALLOW_UNSEALED_KEY` | all | `1` is the explicit development escape hatch: without it, `brokerd` refuses to boot with any backend that reports `Sealed() == false`. With it, `brokerd` boots but logs a loud warning naming the same forging-and-bypass consequence documented above, on every start. |

### First start (development, plaintext)

```sh
cd backend && \
CHUVAR_BROKER_SIGNING_KEY_BACKEND=file \
CHUVAR_BROKER_SIGNING_KEY_CREATE=1 \
CHUVAR_BROKER_ALLOW_UNSEALED_KEY=1 \
go run ./cmd/brokerd
```

### First start (sealed, age with an interactive passphrase)

```sh
cd backend && \
CHUVAR_BROKER_SIGNING_KEY_BACKEND=age \
CHUVAR_BROKER_SIGNING_KEY_FILE=~/.local/state/chuvar/broker-signing.age \
CHUVAR_BROKER_SIGNING_KEY_CREATE=1 \
go run ./cmd/brokerd
```

`brokerd` prompts for the new passphrase on the controlling terminal, with echo
disabled, twice so that a typo is caught here and not at the next restart. Later
starts ask once. Back that passphrase up somewhere outside this machine, alongside the ciphertext file — losing
either loses every signature this key could ever have produced.

### Duplicate capability token hashes

Migration `20260811100000_capability_token_hash_unique` makes
`capability_grant_tokens.token_hash` genuinely `UNIQUE`. If two rows already
share a hash, it **refuses to apply** and names the colliding grant ids
rather than resolving the collision itself.

That refusal is deliberate. A shared token hash means one credential derives
more than one grant, so which scope, committer identity and audit
attribution that credential carries is already ambiguous — and the migration
cannot know which grant you intended. Picking a winner automatically would
relocate the ambiguity into the migration; revoking the losers would be a
migration exercising authority on your behalf (principle 4); deleting their
token rows would erase the evidence of what was actually provisioned
(principle 12). So it stops and hands the decision back to you, the same way
`20260802000000_seal_totp_secret` refuses to drop enrolled TOTP secrets.

To resolve, for each colliding hash decide which grant was intended, then:

```sql
-- Inspect what collided.
SELECT t.grant_id, t.token_hash, t.created_at, g.subject, g.revoked_at
FROM capability_grant_tokens t
JOIN grants g ON g.id = t.grant_id
WHERE t.token_hash IN (
    SELECT token_hash FROM capability_grant_tokens
    GROUP BY token_hash HAVING count(*) > 1
)
ORDER BY t.token_hash, t.created_at;

-- Revoke each grant you did not intend (revocation only reduces authority,
-- and the grant row survives as history), then drop its token row so the
-- credential stops deriving it.
UPDATE grants SET revoked_at = now() WHERE id = '<unintended-grant-id>';
DELETE FROM capability_grant_tokens WHERE grant_id = '<unintended-grant-id>';
```

Re-run the migration once one row remains per hash. Note this state is only
reachable while direct SQL is the provisioning path — issue #96 replaces it
with a real creation surface that mints a distinct token per grant.

---

## Reviewer devices and the second factor (TOTP and passkeys)

Mutations that **grant or extend authority** — approving a grant request,
creating a grant directly, approving a staged diff, renewing a grant — require
a device-local second factor on top of the bearer token: a TOTP code
(`X-Chuvar-TOTP-Code`) or, since 2026-08-09, a WebAuthn passkey assertion
(`X-Chuvar-WebAuthn-Assertion`); either satisfies the same server-side gate
(see the 2026-08-09 entry in [decisions.md](decisions.md)). A bearer token is
readable by anything with shell access to the environment holding it; the
second factor is the part a compromised agent session cannot produce.

### Enrolling the first device

Do this **immediately after first start**, and **immediately after upgrading a
deployment that predates the `reviewer_totp` migration**.

That migration adds the secret column as nullable with no backfill, so an
upgraded deployment starts with *zero* enrolled devices. While zero devices are
enrolled, `POST /api/tokens` accepts a bearer token alone — so anything holding
that token can mint a new one and enrol it, defeating every gate above. The API
cannot close that gap by itself: with no enrolled device there is nothing to
check a code against.

`apiserver` logs a `SECURITY`-level warning on every start until this is done.

```sh
curl -X POST http://127.0.0.1:8080/api/tokens \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"label":"alex-phone"}'
```

The response carries the token plaintext (**shown once — store it now**) and a
`totp_enroll_uri`. Scan that into an authenticator app.

From then on the enrolment gate is closed permanently: minting any further
token requires a valid factor from an already-enrolled device (TOTP code or
passkey assertion). The counts it checks — TOTP-enrolled tokens *and* passkey
credentials, both including revoked rows — are monotonic, so revoking devices
or credentials cannot reopen it. Belt and suspenders: a **durable append-only
latch** (`enrollment_latch`) is also set the first time any factor is enrolled,
and the gate stays closed if *either* the latch is set or the counts are
nonzero — so even the break-glass factor reset below, which drops the counts to
zero, cannot reopen enrollment until the latch is *separately and deliberately*
cleared.

> The Tokens page in the approval UI (PR #56) now provides this flow,
> including the first (bootstrap) enrolment; the curl calls above document
> the underlying API and remain valid as a UI-less fallback.

### Adding a passkey

Enroll from the Tokens page in the approval UI ("Passkeys"), or via the API:
`POST /api/webauthn/register/begin` then `/finish`. Registration **always**
requires proving a factor the calling device token has already enrolled — its
TOTP code, or an assertion of a passkey it already holds. There is no
factorless path: every token minted through `POST /api/tokens` gets a TOTP
secret at mint time, so every legitimate device has a factor to prove, and
the tokens that don't (the bootstrap token, tokens predating the
`reviewer_totp` migration) are refused outright with a 403. That refusal is
the point: a bearer token that could mint itself a passkey would pass every
gate above, so "add a passkey" must never be reachable with less proof than
the gates it unlocks.

Passkey assertions are single-use and challenge-bound (`POST
/api/webauthn/assert/begin`, five-minute expiry), validated against the RP
ID/origin derived from `CORS_ALLOWED_ORIGIN` (`WEBAUTHN_RP_ID` overrides). A
passkey whose signature counter regresses — the standard cloned-authenticator
signal — is **revoked automatically in the same statement that detects it**
and the event is audited (`webauthn_clone_suspected`); enroll a replacement
rather than expecting it to recover. Revoking a passkey
(`POST /api/webauthn/credentials/{id}/revoke`) is bearer-only, like device
revocation, and like it does not un-enrol the deployment.

### Adding another device

Same call, from an already-enrolled device, with a current code:

```sh
curl -X POST http://127.0.0.1:8080/api/tokens \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN" \
  -H "X-Chuvar-TOTP-Code: 123456" \
  -H 'Content-Type: application/json' \
  -d '{"label":"alex-laptop"}'
```

### Revoking a device

**Each one-time code works once.** For the next action, wait for the next code, at most half a minute, or use a passkey. An action that fails doesn't use its code up, except that adding a passkey does so at its first step. If chuvar says that a code has been used,
and you have used neither that one nor a later one on this device, someone has seen it and has the device's token: revoke the token. If it is your only device, that leaves only "Recovery: every enrolled device is lost", below. Such a try is in the audit log as `second_factor_reused`.

If it says that the last code is from the future, look at the clock of this computer first.

- **It is behind:** put it right. That is all.
- **It was ahead when you used that code:** make sure that it is right now. The device's codes work again by themselves a minute
  after the time that it showed then. The list at the end of this part has that time, at `second_factor_used`
  (in UTC, if the database runs in Docker). If you can't wait:
  1. Use a passkey, if you have one. That works at once.
  2. Or add this device again from another one whose codes still work ("Adding another device", above). Only then revoke its old entry.
  3. If you have neither, and the time is too far off to wait for, only "Recovery: every enrolled device is lost", below, is left.
- **Neither:** someone has changed the database. Follow "Shut everyone else out", above.

**After five wrong codes within 24 hours a token has to wait** before its next one counts: a minute, then twice as long after each further wrong code, up to an hour. Until then the answer is `429`, even to the right code. Each
wrong code is forgotten after 24 hours. A right one doesn't clear the others, and neither does restarting `apiserver`.

- Your other devices go on working, and so does a passkey.
- **If it wasn't you, someone has that device's token.** Codes for that device can only be tried with it. Revoke it, from any device: that needs no code. Then enrol the device again. Until you do, they can keep its codes from working,
  and can disturb its passkey as well. If it is your only device, revoking it leaves only "Recovery: every enrolled device is lost", below.

Every code that is looked at is in the audit log: `second_factor_used` for a right one, also if the action then failed, `second_factor_reused`, `second_factor_ahead` if the last one is from the future, or `second_factor_failed` with how many there were in 24 hours. `paused_seconds` is there when the token had to wait. Codes that are sent while it waits
aren't recorded, and a passkey that keeps failing is recorded only at that same pace.

```sql
SELECT created_at, event_type, subject, detail FROM audit_log WHERE event_type LIKE 'second_factor%' ORDER BY id DESC LIMIT 20;
```

Revocation is **not** TOTP-gated — it only ever reduces authority, and gating it
would break "revoke a lost device from a working one".

```sh
curl -X POST http://127.0.0.1:8080/api/tokens/<id>/revoke \
  -H "Authorization: Bearer $CHUVAR_API_TOKEN"
```

Revoking a device does **not** un-enrol the deployment. That is intentional —
see the recovery section below for why, and what it costs you.

---

## ⚠️ Recovery: every enrolled device is lost

> **This procedure disables the second factor for the entire deployment and
> destroys every bearer token along with it.** It is the one operation that
> intentionally weakens a security control, and it is **not recorded in
> `audit_log`** — Chuvar's audit trail is written by the application layer, and
> this bypasses it. Nothing in the system will show that it happened. Treat it
> as a break-glass action: note it wherever you record operational incidents,
> and re-bootstrap immediately.
>
> Unlike earlier versions of this runbook, recovery no longer leaves existing
> bearer tokens working: it revokes **every** reviewer token in the same
> transaction that clears the factors, so no surviving token — yours or a
> stolen one — can race you through the moment enrollment is reopened. You
> re-bootstrap from `REVIEWER_BOOTSTRAP_TOKEN` afterward, exactly like a fresh
> install.

### Try these first

Work down this list. Only reach the last step if the ones above genuinely don't apply.

1. **Any other enrolled device still working?** Use it to mint a replacement
   ("Adding another device" above). No recovery needed.
2. **Any passkey still working?** A passkey assertion satisfies the same gates
   a TOTP code does, including minting a replacement token — a surviving
   passkey means no recovery is needed either.
3. **Authenticator app backed up?** Most (Authy, 1Password, Google Authenticator)
   sync or export TOTP seeds. Restoring the app restores the code. Synced
   passkeys (iCloud Keychain, a password manager) restore the same way.
4. **Clock drift?** A code rejected as invalid on an otherwise-good device is
   usually skew, not loss. Check the device's time sync before assuming the
   device is gone.

### Why there is no API path for this

There isn't one, by design. Any API-reachable reset would be indistinguishable
from the attack the gate exists to stop — an attacker holding a stolen bearer
token driving the same reset. `REVIEWER_BOOTSTRAP_TOKEN` does not help either: a
fresh bootstrap token still faces a nonzero ever-enrolled count and cannot mint.

The cost of that choice is this section. It assumes the operator has database
access, which suits the current deployment shape (single operator, own
hardware) and would need revisiting for anything multi-tenant.

### The procedure

Recovery is **two deliberate steps, in order**: first clear every factor and
every bearer token; then, separately and by hand, reset the durable enrollment
latch. Step 1 alone does **not** reopen enrollment — the latch (below) keeps the
token-mint gate closed until you take step 2. That separation is the whole
point: clearing factors must never *by itself* reopen the gate, or a
break-glass reset and an attacker's self-mint would be the same event.

**Step 1 — clear factors and revoke every token.** Both steps need the database
owner, as below; `chuvar_app` is not allowed to do either. Run it inside a
transaction and **inspect before committing**:

```sh
docker compose exec postgres psql -U chuvar -d chuvar
```

```sql
BEGIN;

-- 1. See what you are about to affect. Expect one row per device that has ever
--    enrolled, revoked ones included — and every passkey ever registered.
SELECT id, label, revoked_at, (totp_secret_enc IS NOT NULL) AS enrolled
FROM reviewer_tokens ORDER BY created_at;
SELECT id, label, revoked_at FROM webauthn_credentials ORDER BY created_at;

-- 2. Delete every reviewer token. ON DELETE CASCADE takes every passkey and
--    every pending challenge with it, so this one statement both clears the
--    second factor AND revokes every bearer token. Deliberately all of them,
--    with no WHERE clause: any token left alive is a token that could mint an
--    enrolled device the instant step 2 (the latch reset) runs — including a
--    stolen one racing you. You re-bootstrap from REVIEWER_BOOTSTRAP_TOKEN
--    afterward, so losing your own tokens here is expected, not collateral.
DELETE FROM reviewer_tokens;

-- 3. Confirm the factor counts are actually zero. BOTH MUST return 0, or the
--    reset has not worked and committing achieves nothing.
SELECT count(*) AS ever_enrolled
FROM reviewer_tokens WHERE totp_secret_enc IS NOT NULL;
SELECT count(*) AS ever_enrolled_passkeys FROM webauthn_credentials;

COMMIT;  -- or ROLLBACK; if step 3 did not return 0 twice
```

Deleting rows here (rather than nulling secrets or setting `revoked_at`) is the
one sanctioned break-glass deletion of otherwise-append-only history — and it is
exactly as invisible to `audit_log` as the rest of this procedure, which is why
the warning at the top of this section exists. It is safe *only* because the
durable latch, not these mutable rows, is now what preserves the enrollment gate
across a reset (see the `enrollment_latch` migration) — **and only on a
deployment that has actually applied both `20260810000000_enrollment_latch`
and `20260811110000_enrollment_latch_backfill`.** The first migration only
creates the table; on its own it does not set the latch for a factor that was
enrolled before either migration ran, so a deployment that upgraded straight
to `20260810000000` and never applied the backfill would have an unset latch
despite genuine prior enrollment — and Step 1 above would, by itself, fully
reopen `POST /api/tokens` instead of leaving Step 2 as the only thing standing
between recovery and re-exposure. `go run ./cmd/migrate` applies every pending
migration in order, so any deployment migrated after both landed is covered
automatically; this is only a trap for a deployment frozen between the two.
Confirm before relying on this claim: `SELECT version FROM schema_migrations`
should read `20260811110000` or later.

**Step 2 — reset the durable latch, on purpose, as a separate statement.** The
latch is set the first time any factor is ever enrolled and is **not** touched by
step 1: until you clear it, `POST /api/tokens` stays gated even though every
factor is gone — which is exactly what stops a bearer token from self-enrolling
the instant the factors are cleared. Resetting it is your explicit signal that
this is a sanctioned re-bootstrap, not that attack:

```sql
DELETE FROM enrollment_latch;
```

Do this only when you are certain, and only after step 1 has committed. It is
never folded into the transaction above and never a byproduct of clearing
factors — that single-statement, hand-run separation is the control.

### Immediately afterwards

Every bearer token is gone, so API access is down until you re-bootstrap. With
no active tokens, `apiserver` mints a fresh bootstrap token from
`REVIEWER_BOOTSTRAP_TOKEN` on next start (see "Enrolling the first device"), and
because you cleared the latch in step 2 the deployment is back in the ungated
bootstrap state — that first token can enrol without a factor. **Enrol a device
now**, not later: `apiserver` logs the `SECURITY` warning on each start as a
backstop, but the window is open from the moment you reset the latch.
