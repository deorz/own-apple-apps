FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS bridge
WORKDIR /build
COPY worker/bridge/go.mod worker/bridge/go.sum ./
RUN go mod download && go mod verify
COPY worker/bridge/*.go ./
# Override the pinned ipatool version at build time:
#   docker build --build-arg IPATOOL_VERSION=<version> -f worker/Dockerfile .
# Empty (default) keeps the version pinned in go.mod/go.sum.
ARG IPATOOL_VERSION=
RUN if [ -n "$IPATOOL_VERSION" ]; then go get github.com/majd/ipatool/v2@${IPATOOL_VERSION} && go mod tidy \
    && go mod download && go mod verify; fi
RUN go test ./... && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/ipatool-bridge . \
    && sha256sum /out/ipatool-bridge > /out/ipatool-bridge.sha256

FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src PATH="/app/.venv/bin:$PATH"
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project \
    && groupadd --gid 10002 worker && useradd --uid 10002 --gid worker --no-create-home worker \
    && mkdir /worker-data /published && chown worker:worker /worker-data /published \
    && chmod 700 /worker-data && chmod 755 /published
COPY --from=bridge /out/ipatool-bridge /usr/local/bin/ipatool-bridge
COPY --from=bridge /out/ipatool-bridge.sha256 /usr/local/share/ipatool-bridge.sha256
COPY --chown=worker:worker src /app/src
COPY logging.json /app/
USER 10002:10002
EXPOSE 8001
CMD ["uvicorn", "ownapps_worker.api:from_environment", "--factory", "--host", "0.0.0.0", "--port", "8001", "--no-access-log", "--no-proxy-headers", "--log-config", "/app/logging.json"]
