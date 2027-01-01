# Chuvar

Consent-based memory management for AI agents — think **1Password meets OAuth
scopes**, applied to the personal and organisational knowledge you feed into AI
agents on demand.

Memories are broken into hierarchical, dotted **scopes** (`identity.basic`,
`projects.spritz.read`). Agents request scopes; a human approves time-boxed,
revocable, audited **grants**. Agents never write memory directly — every
proposed fact is staged as a diff and requires explicit human approval before
it commits. Exposed as an [MCP server](https://modelcontextprotocol.io) with a
companion approval UI.

**Status: early/v0.** The core write-path (scope model, staged-diff approval,
hybrid retrieval in memory, filtered by scope in Postgres) and the four v0 MCP tools
(`read_with_scope_check`, `propose_write`, `list_grants`, `request_grant`) work
end to end and are tested. There is nothing packaged to install yet: a `v…` tag
only marks a point in the history. Among what is still missing:

- The embedding model, the scope classifier and the summariser are placeholders,
  and each says so in the code. `AGENTS.md` §3.3 has more on the first two.
- Facts and proposals are still stored readable in the database, beside their
  sealed copies. `AGENTS.md` §3.5 says what is left to do.

## License and how this project makes money

Chuvar is licensed under [Apache 2.0](LICENSE) — the full project, source
available, free for any use including running it yourself commercially, for
as long as this project exists. That's not a promise with an asterisk: there's
no time-limited license, no revenue-threshold clause, no separate gated
directory of "enterprise" code hiding functionality from the free version.

The plan for actually generating revenue, roughly in the order it'll likely
happen:

1. **Hosted SaaS** — a managed version for people who'd rather not run
   Postgres and an MCP server themselves.
2. **Support contracts** — for self-hosted deployments that want guaranteed
   response times.
3. **Enterprise-only features** — only once (1) or (2) surface a specific,
   real need for them. Nothing here today is being held back for a future
   paywall; it just doesn't exist yet.

None of (1)–(3) exist as code yet, deliberately — they get built when there's
an actual customer need to build them for, not speculatively ahead of it.

## Development

See [`AGENTS.md`](AGENTS.md) for the full architecture, stack, dev commands,
and coding conventions — it's written as onboarding for both human and AI
contributors and is the actual source of truth for how to work in this repo.

### Quick start

For development only: the vault's key is kept in a plain file, and everything
connects as the owner of the database. Before chuvar holds anything you care
about, follow [`docs/operations.md`](docs/operations.md) instead ("Least-privilege
database roles" and "The master key").

**Never start an agent from a terminal that you use for these steps.** It would
inherit whatever is set there. That is why the steps keep the database's address
and the tokens in files, and name a file only for the command that needs it. An
agent that runs as your user can still read those files, which is one more reason
to keep this setup for development.

1. Install the tools and start the database:

   ```sh
   mise install                  # the versions in mise.toml
   docker compose up -d --wait   # Postgres + pgvector on 127.0.0.1:54322
   ```

2. Put the database's address in a file that only you can read:

   ```sh
   mkdir -p ~/.config/chuvar
   (umask 077 && echo 'postgres://chuvar:chuvar_dev_only@127.0.0.1:54322/chuvar?sslmode=disable' > ~/.config/chuvar/dev-owner.url)
   ```

   If you set `CHUVAR_DB_PASSWORD` in `.env`, open this file in an editor and put
   that password in place of `chuvar_dev_only`. Typed into a command, it would
   stay in your shell's history.

3. Create the tables and the vault's keys. Only `cmd/migrate` changes the schema,
   and only `vault init` creates the first keys; `apiserver` refuses to start
   without either.

   ```sh
   cd backend
   export CHUVAR_CUSTODY_BACKEND=file CHUVAR_CUSTODY_ALLOW_UNSEALED=1
   DATABASE_URL_FILE=~/.config/chuvar/dev-owner.url go run ./cmd/migrate
   DATABASE_URL_FILE=~/.config/chuvar/dev-owner.url CHUVAR_CUSTODY_CREATE=1 \
     go run ./cmd/vault init -without-recovery-phrase
   ```

4. Start the API in the same terminal. The first start needs a token to let you
   in. A later start needs only the last line, and in a new terminal the `cd` and
   the `export` from step 3 before it.

   ```sh
   (umask 077 && openssl rand -hex 32 > ~/.config/chuvar/dev-bootstrap.token)
   REVIEWER_BOOTSTRAP_TOKEN_FILE=~/.config/chuvar/dev-bootstrap.token \
   DATABASE_URL_FILE=~/.config/chuvar/dev-owner.url go run ./cmd/apiserver
   ```

5. In a second terminal, enrol a device at once, with the call under
   "Enrolling the first device" below. It uses the token from step 4. Leave out
   `export`, so that programs started from this terminal don't inherit it:

   ```sh
   CHUVAR_API_TOKEN="$(cat ~/.config/chuvar/dev-bootstrap.token)"
   ```

6. Give the approval UI the token that this call returned, by putting this line in
   `frontend/.env.local` (git ignores that file):

   ```
   VITE_API_AUTH_TOKEN=<the new token>
   ```

   Then start it from the repository's root, and open <http://localhost:5173>:

   ```sh
   cd frontend && bun install && bun run dev
   ```

7. The token from step 4 has done its job. On the UI's Tokens page, revoke
   `bootstrap`, and delete its file:

   ```sh
   rm ~/.config/chuvar/dev-bootstrap.token
   ```

An agent's host starts the MCP server, `backend/cmd/mcpserver`. That one talks to
`apiserver` and not to the database, and needs only an agent token
(`CHUVAR_AGENT_TOKEN_FILE`). See "Minting and deploying an agent token" in
[`docs/operations.md`](docs/operations.md).

## Enrolling the first device

Mutations that grant or extend authority — approving a grant request, creating a
grant directly, approving a staged diff, renewing a grant — require a
device-local TOTP code on top of the bearer token.

**Enrol one device immediately after first start, and immediately after
upgrading a deployment that predates the `reviewer_totp` migration.** Until you
do, the deployment sits in a state where a bearer token alone is enough to mint
a token and enrol it, which defeats those gates. `apiserver` logs a `SECURITY`
warning on every start until it's done.

```sh
printf 'Authorization: Bearer %s\n' "$CHUVAR_API_TOKEN" |
  curl -X POST http://127.0.0.1:8080/api/tokens -H @- \
    -H 'Content-Type: application/json' \
    -d '{"label":"alex-phone"}'
```

The token goes in on standard input because every program on the machine can read
another's arguments.

Scan the returned `totp_enroll_uri` into an authenticator app; the token
plaintext is shown once.

See [`docs/operations.md`](docs/operations.md) for adding and revoking devices,
and for the break-glass procedure if every enrolled device is lost.

## Passkeys (WebAuthn)

Decided 2026-08-09 ([docs/decisions.md](docs/decisions.md)): a passkey is an
additional, additive second factor alongside TOTP, not a replacement — every
mutation gate above accepts either a valid TOTP code or a valid WebAuthn
assertion. Enroll one from the tokens page in the approval UI once a device
token is authenticated; adding a passkey **always** requires proving a factor
the calling device token has already enrolled (its TOTP code, or an existing
passkey), so a stolen bearer token alone can never add its own second factor
— including the bootstrap token, which has no factor and is refused outright.

The Relying Party ID/origin default to the same host `CORS_ALLOWED_ORIGIN`
already trusts (`http://localhost:5173` → RP ID `localhost` in dev); override
with `WEBAUTHN_RP_ID`/`WEBAUTHN_RP_DISPLAY_NAME` if the deployment's real
origin differs. A regressed sign counter on any credential (the standard
cloned-authenticator signal) revokes that credential immediately — enroll a
replacement rather than expecting it to recover.
