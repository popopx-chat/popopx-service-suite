# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
# Lightweight loopback payment engine for the one-click installer.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ENGINE_BIND=0.0.0.0 \
    ENGINE_PORT=8080 \
    ENGINE_STATE_PATH=/data/state.json

RUN groupadd --gid 1001 popopx \
 && useradd --uid 1001 --gid 1001 --create-home --shell /usr/sbin/nologin popopx \
 && mkdir -p /data \
 && chown -R popopx:popopx /data

WORKDIR /srv/payment-engine
COPY engine.py ./engine.py

USER popopx
EXPOSE 8080
HEALTHCHECK --interval=20s --timeout=4s --start-period=8s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)" || exit 1

CMD ["python", "engine.py"]
