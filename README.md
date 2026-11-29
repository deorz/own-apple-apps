# Own Apple Apps

One order at a time: individual access code → Apple Account/2FA → App Store ID
selection → IPA download and verification → 7-day publication → installation
result → close and verified cleanup.

## Development

Python 3.13, [uv](https://docs.astral.sh/uv/) for the environment.

```sh
uv sync          # create .venv with dev tooling (ruff, mypy, pytest)
make check       # full gate: ruff + mypy + pytest
```

## Structure

```
src/ownapps/        # app process: domain → services → infra → web
src/ownapps_worker/ # worker process (drives the Go ipatool bridge)
worker/bridge/      # Go bridge binary, built and tested in the worker image
tests/              # mirrors src, plus worker/bridge fixtures
deploy/             # compose stack: app + worker + nginx (HTTPS, 443 by default)
integration/        # local e2e stack with a synthetic Apple transport
```

Dependencies point inward only: `web → services → domain`; `infra` implements
what domain declares. The worker is a separate process.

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

CI (GitHub Actions) runs the gates (`make check`, the frontend behavior test)
and the Go bridge tests for pushes to master and pull requests.
