# xgpu-plugin-artex: the out-of-process plugin service the xgpu backend calls (base_url :8000).
# Needs XGPU_DELEGATION_SECRET (the backend's) and XGPU_ARTEX_EMITTER_SECRET.
FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/TBS093A/xgpu-plugin-artex" \
      org.opencontainers.image.description="xgpu artex security plugin service"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
# The service reads plugin.manifest.json next to its package, so it runs from /app (--app-dir);
# installing the project only brings its dependencies.
COPY pyproject.toml plugin.manifest.json ./
COPY xgpu_artex ./xgpu_artex
RUN pip install . \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin plugin

USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"]
CMD ["uvicorn", "xgpu_artex.app:app", "--app-dir", "/app", "--host", "0.0.0.0", "--port", "8000"]
