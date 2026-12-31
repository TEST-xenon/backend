# backend

Python microservices for the scanner release pipeline, grouped under `backend/oss-build/`. The website (a separate repo, hosted on Cloudflare) is not part of it. One service layer, `oss-build`, builds, signs and publishes the open-source scanner (`../../Encryp`). It is the new design for what runs on Oracle; it replaces the current single build container (`Encryp/deploy/build-server`, `Encryp/oracle-handoff`).

Status (2026-12-28): **the whole release chain is built; nothing runs on Oracle yet and nothing real has been touched.** Nothing here touches the scanner repo's history, the live site or the public repository.

| Part | State |
|---|---|
| Postgres (schema, least-privilege logins) | built, tested against the real grants |
| `gateway`: webhook (signature, size cap, replay, strict tag name, rate limit, throttled alerts) | built, tested |
| `notifier` (the only holder of the Discord webhooks; no pings) | built, tested |
| `oss-build` 1-2: queue, daily check every 24 h, verify with GitHub, clean checkout of the tag | built, tested |
| `builder` + `oss-build` 3-5: checks, six-platform build, verification (a dry run in a sandbox without secrets) | built, tested; ran for real in Docker |
| `signer` + `publisher` + `oss-build` 6: sign through the signer, deploy, live check, update test, rollback | built, tested; see "Rehearsal" for what ran |
| `oss-build` 7: public export, last, retried by the daily check if it fails | built, tested; see "Rehearsal" |
| `oss-build` 8: Discord reports (start, progress, success, failure with the last lines) | built; **not built:** expiry warnings and the Monday summary |
| gateway route table for new services (`routes.yml`) | **not built**; today the gateway has two fixed routes |
| Cloudflare Tunnel, daily Postgres backup, the Oracle machine, the real secrets | **not built / not done** |

There is **no approval step** (owner decision, 2026-12-28): a tag that passes the gates goes all the way to the public repository. The gates are: the tag exists, is annotated and is on `main` (asked from GitHub, not taken from the webhook), its version is higher than the live one, the checks and six-platform build pass in the sandbox, and the signer signs only for that one release.

## How a release flows

1. A tag `vX.Y.Z` on `main` of the private repo. GitHub calls the gateway (webhook, doorbell only) or the daily check finds it.
2. `oss-build` asks GitHub about the tag, checks it out clean (only that tag is fetched, the token travels in the environment, never on a command line).
3. `builder` (no secrets) runs the scanner's own `publish release -dry-run`: version checks, gofmt, vet, tests, six-platform build, verification, with a throwaway key made for the run. A failure here is final for that tag (`rejected`); trouble on our side is `failed` and retried.
4. `oss-build` opens a **grant** at the `signer` for this version, then asks the `publisher` to run the real `publish release`. The scanner's release tool calls `encrypp-sign-client`, which gets signatures from the signer. The signer signs exactly one `release.json` for that version and one signed checksum list, refuses everything else, and sends an alert for every signature. Then the release tool deploys, checks the live site, runs the update test and rolls back on failure. The grant is closed afterwards.
5. `oss-build` asks the `publisher` for the export: the clean source and the tag go to the public repository, last. If that fails the release stays `deployed` and the daily check retries the export.

Statuses: `requested`, `claimed`, `deployed` (live, export pending), `published`, `rejected` (a final verdict), `failed` (retried by the daily check, at most 3 attempts).

### What each container can reach

| Container | Secrets | Can sign? | Internet | Runs code from the tag? |
|---|---|---|---|---|
| gateway | webhook secret, its DB login | no | no (only the tunnel in) | no |
| oss-build | GitHub token, its DB login, signer admin secret | no | yes | no |
| builder | none | no | yes | yes (tests, build) |
| publisher | Cloudflare token, public-repo key | no, only through a grant | yes | yes (tests, build) |
| signer | the signing key, signer admin secret | yes | no | no |
| notifier | Discord webhooks | no | yes | no |

The publisher runs the tag's code, so a bad dependency there could take the Cloudflare token or the public-repo key. It still cannot make an update users accept, because that needs a signature, and the signer gives one only for the single release that passed the sandbox.

### Known limits (honest)

- A restart in the middle of a release marks it `failed` ("interrupted") instead of running it again, because it may already be live. The daily retry then rejects it ("version not higher") if it is live; check the site and, if needed, run the export by hand.
- The first real deploy needs the publisher's copy of the live site seeded once: the full folder that is live now (page, archives, data, the demo video, which is not in the repository) copied to `<publishstate>/publish-state/site` (or seeded via `publish adopt -from <folder>`).
- The retired `deploy/build-server` entrypoint also ran a daily `publish status -notify` check (and `publish status -notify -summary` on Mondays) for expiry warnings and weekly summaries; those scheduled checks are not yet wired into `oss-build`.
- `builder` and `publisher` set `PUBLISH_EDGE_DIR=/app/edge` (packaged from `backend/oss-build/edge/`) and mount the approved `frontend/oss-download-host/public/` snapshot read-only at `/frontend`. Set `PUBLISH_FRONTEND_PUBLIC_HOST_DIR` to an existing immutable checkout or copied snapshot before starting Compose. Keep that snapshot fixed throughout a release; a missing mount fails startup. Wrangler uploads use `WRANGLER_HIDE_BANNER=true`.
- Dry runs need the scanner's rehearsal mode (the only way to accept a throwaway key); the builder treats any warning that mode tolerates as a failure.
- `publish data` (knowledge data updates) and `publish static` still sign with a key file, not through the signer. Data updates are not part of this chain yet.
- gitleaks, govulncheck and the race detector run in the scanner's CI, not in this chain.
- Go (`golang:1.24-bookworm`) and Node (`node:24-bookworm-slim`, Wrangler 4.177.0 needs 22.19+) come from images pinned by tag, not by digest: pin by digest before the real deploy.
- Not tried: the real GitHub webhook and API, Cloudflare Pages and Wrangler, the real public repository over SSH, Discord, the Cloudflare Tunnel, the Oracle machine.

## Run it

```
python -m venv .venv && .venv/Scripts/activate        # Windows; use .venv/bin/activate elsewhere
pip install -e libs/common -e services/notifier -e services/gateway -e services/builder -e services/signer -e services/publisher -e services/oss-build pytest pgserver
python -m pytest                                       # tests, own throwaway Postgres
python scripts/make-secrets.py                         # creates secrets/ (git-ignored); fill in github_token and the Discord webhooks
cp .env.example .env                                   # then:  docker compose up -d --build
```

Dependencies (each one reasoned): `fastapi`+`uvicorn` (the web services, owner decision), `psycopg` (Postgres driver), `httpx` (calls to GitHub, Discord and between services), `pgserver` and `pytest` (tests only). The Docker images are `python:3.12-slim` and `postgres:16-alpine`, pinned by tag, not by digest (pin by digest before the real deploy).

## Where it runs

A private server on Oracle (no public hosting of its own). It calls out to GitHub, Cloudflare and Discord. The only thing that may be reachable from outside is the `gateway`, and only if a client (the website, a webhook) needs it; otherwise no port is open.

## Layout

```
backend/oss-build/
  services/
    gateway/      only public door: auth, rate limits, routes to services; the website talks to this
    oss-build/    release pipeline orchestrator for the scanner (details below)
    builder/      sandbox that runs the scanner's checks and build; holds no secrets
    notifier/     Discord messages for every service (one place holds the webhooks)
    signer/       holds the signing key; signs only what a release grant allows, alerts on every signature
    publisher/    runs the real release (deploy, live check, rollback) and the public export; no signing key
  libs/common/    shared code: config, logging, signed-job envelope, health endpoint
  db/init/        release database schema and grants
  rehearsal/      isolated release-flow rehearsal
  scripts/        local setup helpers
  secrets/        local secret files (ignored by Git)
  docker-compose.yml   release stack
```

Rules: each service has its own folder, own `pyproject.toml`, own tests, own image. Services talk over HTTP or a queue, never by importing each other; shared code lives only in `libs/common`. Secrets are files mounted into one service, never in git, never in logs.

## oss-build (the release pipeline on Oracle)

It does not rewrite the release logic. The scanner repo owns it in Go (`tools/publish`, `tools/release`) and stays the single source of truth; `oss-build` orchestrates it. The stages and who does them are in "How a release flows" above. Every run leaves rows in `release_requests` and `run_steps` (what ran, how long it took, the last lines of a failure).

## Decisions (owner, 2026-12-28)

**Trigger: GitHub webhook, used as a doorbell only.** A webhook message says "go look"; it never carries orders. After it, `oss-build` asks GitHub itself (outbound, with its own login) whether the tag exists, is annotated, is on `main`, and is higher than the live version. A forged message can therefore only make the server look and find nothing.

Security design for the webhook:

1. **Signature check.** GitHub signs each message (HMAC-SHA256, shared secret). The gateway rejects a bad or missing signature before it reads the body, with a constant-time compare. It caps the body size, accepts only the expected event type, and remembers delivery IDs, so a replayed message is ignored.
2. **No open port.** The gateway is reached through a Cloudflare Tunnel (the server connects out to Cloudflare; no inbound port on Oracle). Cloudflare rate limits, and a rule that only allows GitHub's published webhook addresses. *Not yet checked against the Oracle setup.*
3. **Gateway and builder are split.** The gateway container is the only one exposed. It writes "a release may be requested" into the queue and holds no signing key and no tokens. The `oss-build` container holds the key, accepts no connections from outside, and sits on an internal network only.
4. **One build at a time, rate limited.** A flood of messages cannot pile up builds.
5. **No approval step (owner decision).** Releases are fully automatic; the signer's grant is the gate.
6. **Alerts.** Every rejected message goes to the Discord alerts channel. No secrets in it.
7. **Safety net: a check once every 24 hours.** `oss-build` asks GitHub once a day whether a release tag is waiting, so a missed webhook still gets handled. The webhook can be switched off without breaking releases.

**Accepted risk (owner):** a stolen GitHub account, a hacked Oracle machine, or a bug in the web framework are not covered by the design above. Still recommended, and cheap: two-factor sign-in on GitHub and Oracle, tag protection, and only your account allowed to create tags.

**Database: Postgres (owner).** One local container on the Oracle server, data in a volume on its disk, internal network only, no published port. It holds the job queue, run history and webhook delivery IDs. Each service gets its own database login with the least it needs: the gateway can only add "release requested" rows; `oss-build` reads and writes requests and run steps. Backups: a nightly dump kept apart from the signing key, with no secrets in it.

**Deployment: one stack (owner).** One Oracle server, one folder, one command (`docker compose up`). The gateway, `oss-build`, the signer, the notifier and Postgres each run in their own small container; a new service is one more container. Containers share the server's CPU and RAM, so each gets a CPU and memory cap (for example the build cannot starve the gateway). Only the gateway is ever reachable from outside (through the Cloudflare Tunnel); the others sit on an internal network. Separate machines are not needed now; the signer could move to a second VM later unchanged.

**Framework: FastAPI + uvicorn per service (owner).** New dependencies each get a written reason before they are added.

**`PQCPlatform` is out of scope (owner).** It has no backend service decided yet. Nothing here refers to it.

**MCP is hosted in the sibling `mcp/` folder of the backend repository.** See [`../mcp/README.md`](../mcp/README.md). It has a separate Compose project, database, networks, volumes and logins. Its runtime must remain isolated from release signing credentials. Local MCP development is in [`../mcp-development/`](../mcp-development/README.md).

**Extensible by design (owner):** any new feature must be addable as a new service without changing the others. See "Adding a service" below.

## Adding a service

A new feature = a new folder under `services/<name>/` and nothing else changes.

1. **Folder:** `services/<name>/` with its own `pyproject.toml`, `Dockerfile`, tests and README. It imports nothing from another service; shared code comes only from `libs/common`.
2. **Contract:** it exposes `GET /healthz` and `GET /openapi.json` (FastAPI does this), and speaks to others only over HTTP or by writing a job row. Never by reading another service's tables.
3. **Registration:** one entry in the gateway's route table (`services/gateway/routes.yml`: path prefix, target service, who may call, rate limit) and one block in `docker-compose.yml`. The gateway code does not change. *The route table is not built yet; the gateway has two fixed routes today.*
4. **Database:** its own schema and its own database login in Postgres, with the least it needs.
5. **Secrets:** only the files it needs, mounted into its container alone.
6. **Reporting:** it sends messages through `notifier`, not straight to Discord.
7. **Network:** internal network by default; only the gateway is ever exposed.

## Signing key (owner decision, 2026-12-28): it stays on Oracle

The primary signing key lives on the Oracle server, in the `signer` container only. Access to that server is one person only (the owner). The scanner trusts one primary and one backup key for data and releases alike. To keep the key out of the build, the scanner's release tool gained `-sign-command` (it asks a program for signatures, so the key is never on the build machine); that change is in the scanner repository.

How it is kept on the server:

1. **Separate signer.** The key sits in its own `signer` container. The build, the gateway and every other service never see the file; they send it the message to sign and get a signature back. A bad dependency running in the build cannot read the key. The scanner's tool also checks every signature against the signer's public key before using it.
2. **The signer signs only what a grant allows.** `oss-build` opens a grant for one version only after the tag was verified with GitHub and the dry run passed. A grant lives two hours and allows exactly one `release.json` (that version, issued now, valid at most 100 days, the six expected downloads) and one signed checksum list (release namespace). Everything else is refused (data manifests included), and a check on the grant, the size and the format happens before any signature is made.
3. **Alert on every signature.** The signer sends a Discord message first, then returns the signature. A signature you did not expect shows up as a message you did not expect.
4. **No approval step (owner decision):** the signer's per-release grant is the gate.
5. **File handling:** readable only by the signer's user, never in an environment variable, a log, a backup or a snapshot, never in git.
6. **Server access:** one person, SSH keys only, no password login, two-factor on the Oracle account, nothing else running on the machine.
7. **Backup key stays offline** (not on any server). It is the way to switch to a new signer list if the primary is ever lost or stolen. Write the rotation steps down before they are needed.

Research behind this (2026-12-28): industry practice says keep signing apart from building and behind a controlled signing service; TUF keeps release keys offline, which the owner has chosen not to do; Oracle Vault lists RSA and NIST-curve ECDSA signing keys and I found no Ed25519 there (not confirmed in Oracle's reference), so the key stays a file for now; hardware security keys need a touch and PIN per signature and suit manual signing only.
