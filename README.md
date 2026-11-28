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
src/ownapps_worker/ # worker process (ipatool)
tests/             # mirrors src
```

Dependencies point inward only: `web → services → domain`; `infra` implements
what domain declares. The worker is a separate process.
