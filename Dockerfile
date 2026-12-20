# syntax=docker/dockerfile:1
# Vigil: passive early warning for domains you have proven you own.

# --- build stage: turn the source tree into wheels -----------------------
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels .

# --- runtime stage: only the installed package, no build tooling ---------
FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
LABEL org.opencontainers.image.title="vigil" \
      org.opencontainers.image.description="Open source early warning for your own attack surface" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-index --find-links=/wheels vigil \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin vigil \
 && mkdir -p /data && chown vigil:vigil /data

USER vigil
WORKDIR /data
VOLUME /data
ENV VIGIL_CONFIG=/data/vigil.yaml \
    VIGIL_STATE_DIR=/data/.vigil

# No HEALTHCHECK: `watch` sleeps between runs and exposes no port, so a
# liveness probe would only restate "the process exists".
ENTRYPOINT ["vigil"]
CMD ["watch", "--every", "24"]
