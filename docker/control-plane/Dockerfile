# syntax=docker/dockerfile:1
# ==========================================================
# Reference image for the py-authz control-plane API (REL3-23)
# ----------------------------------------------------------
# Build from the repository root:
#   docker build -f docker/control-plane/Dockerfile -t py-authz-control-plane .
#
# Dependencies come from uv.lock (`uv sync --locked`), so the image runs
# exactly what CI tested. The runtime stage has no build tools, runs as
# an unprivileged user, and stops gracefully on SIGTERM: uvicorn drains
# in-flight requests for up to 30 s, then the lifespan flushes audit
# writes and closes pools (REL3-8/REL3-12).
#
# Your own `@ResourceModel` classes: install your package into this
# image (or build FROM it) and set CONTROL_PLANE_MODEL_MODULE.
# ==========================================================

ARG PYTHON_IMAGE=python:3.13-slim-bookworm
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.10.9

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src

# Third-party dependencies first, so source edits don't bust this layer.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project --extra control-plane --extra prometheus

COPY README.md LICENSE ./
COPY py_authz ./py_authz
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable --extra control-plane --extra prometheus

FROM ${PYTHON_IMAGE} AS runtime
RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER app
EXPOSE 8000

# Readiness (Postgres, Redis, OpenFGA) rather than liveness: compose and
# orchestrators should only route traffic once every dependency answers.
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=2)"]

CMD ["uvicorn", "py_authz.control_plane.app:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--timeout-graceful-shutdown", "30", "--no-server-header"]
