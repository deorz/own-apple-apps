# Own Apple Apps

## What this is

A small service that delivers a customer's own App Store app to their iPhone,
one order at a time: operator creates an order → client opens it with an access
code → signs in to their Apple Account (2FA) → picks an app → the system
downloads and verifies the IPA → publishes it for 7 days → the client installs
over OTA → the order is closed and cleaned up.

One order occupies the single slot at a time. Nothing else is stored.

## The flow

| Step | Who | What happens |
|---|---|---|
| Create | operator | `POST /operator/orders` → access code shown once on `created.html` |
| Login | client | `/orders/{id}/login`: access code, PBKDF2-verified, rate-limited 5/15 min |
| Apple sign-in | client | worker logs in via ipatool bridge; 2FA code or cancel |
| Select | operator | App Store ID or apps.apple.com URL |
| Download | worker | bridge downloads, `verify_ipa` checks the archive (see below) |
| Publish | operator | IPA copied to `/published/{order}/{app}.ipa`, order live for 7 days |
| Install | client | status page offers `itms-services://` link; OTA manifest + package |
| Result | client | installed / first_launch_ok / failed form |
| Close + cleanup | operator / tick | sessions and login limits deleted, worker removes files, order deleted 30 days later |

`tick()` runs every 30 s: refreshes active jobs, closes expired orders, runs
cleanup, prunes sessions and login limits.

## Structure

```
src/ownapps/          # app process (FastAPI, uvicorn): domain → services → infra → web
  domain/             # Order, Application, Job, DeviceResult; states, error codes
  services/           # lifecycle, access_codes, ota, audit
  infra/              # SQLite storage, security, worker_client, known_apps
  web/                # routes (operator, orders, ota), middleware, templates
src/ownapps_worker/   # worker process (own FastAPI, port 8001, worker network only)
worker/bridge/        # Go binary wrapping pinned ipatool/v2, built and tested in the worker image
tests/                # mirrors src, plus worker/bridge fixtures
deploy/               # compose stack: app + worker + nginx (TLS)
integration/          # local e2e stack with a synthetic Apple transport
```

Dependencies point inward only: `web → services → domain`; `infra` implements
what domain declares. The worker is a separate process with its own package.

**App ↔ worker contract:** `POST {worker_url}/v1/{action}`, bearer secret,
10 s timeout, no retries. Actions: `login, code, cancel, status, download,
prepare, cleanup, auth_cleanup, icon`. Worker enforces single instance (flock),
one action thread, single-order, stale-generation fences, and startup recovery
(a recorded auth session is never trusted from disk — it is re-checked).

**Go bridge:** spawned as a subprocess with a clean env; the keyring key
reaches it via an inherited FD, never argv. JSON-lines protocol with fixed
error codes; the Apple password is blanked after use. On Linux the bridge dies
with the worker (PDEATHSIG). ipatool is pinned in `worker/bridge/go.mod`
(`github.com/majd/ipatool/v2 v2.8.1`, release tag).

## Security posture

Verified by the audit of 2026-11-29 (`security-audit-2026-11-29.md`, exploit-driven, no exploitable findings):

- Auth: PBKDF2-SHA256 600k rounds; `__Host-*` cookies; sessions stored only as
  SHA-256 digests; client session bound to order + access generation.
- CSRF: token per session + Origin check on all POST.
- Access codes: AES-256-GCM with AAD binding to order UUID + generation;
  revealed only via POST + CSRF with `no-store`.
- OTA tokens: HMAC-SHA256, TTL 1 h, bound to order/app/resource/generation;
  install links work without browser cookies by design.
- Files: UUID-validated paths; delivery via nginx `X-Accel-Redirect` to the
  internal `/_protected/` location with `disable_symlinks on`.
- `verify_ipa` rejects traversal, duplicates, absolute paths, encrypted or
  oversized archives, wrong `itemId`; full CRC + sha256 before publication.
- Icons are re-encoded to a fresh 256×256 PNG; nothing is passed through.
- Containers: non-root, read-only rootfs, `cap_drop ALL`, no-new-privileges;
  nginx has no route to the worker; secrets are file-based.

## Development

Python 3.13, [uv](https://docs.astral.sh/uv/) for the environment.

```sh
uv sync          # create .venv with dev tooling (ruff, mypy, pytest)
make check       # full gate: ruff + ruff format + mypy + pytest
```

Run the e2e stack locally:

```sh
uv run python integration/run.py        # builds, starts, checks, tears down
uv run python integration/run.py --keep # keep it up for manual browser checks
```

The integration stack swaps the Go bridge for `synthetic_bridge.py` (same
protocol, fake Apple transport), then asserts the full HTTPS scenario, secret
canaries in logs, and container isolation via `docker inspect`.

## Tests and CI

- 168 Python tests in `tests/` mirroring `src/`, plus Go tests in
  `worker/bridge/` and Node frontend behavior tests (`tests/frontend_behavior.cjs`).
- CI (`.github/workflows/ci.yml`): on push to master and PRs — `make check`,
  the frontend behavior test, and `go test ./...` for the bridge.
  Docker builds and the e2e harness stay local.

## Deployment

Two images from the repository root: `Dockerfile` (app) and `worker/Dockerfile`
(worker: Go bridge + `src/ownapps_worker`). Both images run `uv sync --locked
--no-dev --no-install-project` from `pyproject.toml`/`uv.lock`, so `uv.lock` is
the single pinned source of runtime dependencies. The ipatool version is pinned
in `worker/bridge/go.mod`; override it at build time with
`docker build --build-arg IPATOOL_VERSION=<version> -f worker/Dockerfile .`.
Stack wiring and host-side environment variables (`OWNAPPS_*`) live in
`deploy/compose.yaml`; nginx listens on 443 inside the stack and the published
host port defaults to `OWNAPPS_HTTPS_PORT=443`.

When the stack is fronted by a reverse proxy (SNI edge router), large IPA
delivery requires streaming through it: `proxy_buffering off` and
`proxy_request_buffering off` for the site locations. Buffering a full IPA
(hundreds of MB) into a small proxy temp filesystem breaks downloads into
failed Range retries.

## Known boundaries and open items

- A valid manifest or install prompt does **not** prove a successful install
  or first launch on a physical iPhone; the integration harness covers
  everything up to that point.
- `operation_conflict` worker code is unmapped in `WORKER_REJECTION_CODES`
  (pre-existing; revisit post-freeze).
- Customer-order isolation beyond the single shared slot is future work.
- UI-driven ipatool update with rebuild and auto-rollback is an open design
  item (conflicts with the no-docker.sock isolation invariant).
- nginx serves `/_protected/` with default static behavior; Range support is
  not explicitly configured.
- One shared catalog (`known_apps.py`, 18 RU apps) — hints for selection,
  not an inventory.
