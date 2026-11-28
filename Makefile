PYTHON ?= python3.13

.PHONY: check lint format type test venv

# Full local gate: lint, format, types, tests.
check: lint format-check type test

lint:
	uv run ruff check .

format:
	uv run ruff format .

format-check:
	uv run ruff format --check .

type:
	uv run mypy src

test:
	uv run pytest

# Create/refresh the dev tooling environment.
venv:
	uv sync
