# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Make `app` importable when pytest is started from anywhere."""

import os
import sys
from pathlib import Path

import pytest

GATEWAY_DIR = Path(__file__).resolve().parents[1]
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

ADMIN_TOKEN = "pytest-admin-token-0123456789abcdef"


@pytest.fixture()
def gateway_client(tmp_path, monkeypatch):
    """A real FastAPI app over a temporary SQLite file and a dead node socket.

    The environment is written here rather than inherited, exactly like
    ``http_self_test``: a developer's live ``.env`` must not be able to satisfy an
    assertion this suite is not making. TestClient's host is ``testclient``, not
    loopback, so the catalog's local-writes rule is relaxed for the fixture and
    every *other* guard stays on.
    """
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_CATALOG_LOCAL_WRITES=0\n"
        "POPOPX_CONNECTOR_ALLOWED_DOMAINS=sheets.googleapis.com\n"
        "POPOPX_PAYMENT_WEBHOOK_SECRET=pytest-payment-secret-0123456789ab\n"
        "POPOPX_COMMERCE_WEBHOOK_SECRET=pytest-commerce-secret-0123456789ab\n"
        % (tmp_path / "gateway.db", ADMIN_TOKEN),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))

    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    wrapper = {
        "client": client,
        "gateway": gateway,
        "app": app,
        "root": {"X-Admin-Token": ADMIN_TOKEN},
    }
    try:
        yield wrapper
    finally:
        gateway.db.close()
