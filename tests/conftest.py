import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "arctic-wolf-aurora"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))


class ConnectorError(Exception):
    pass


class Connector:
    pass


def get_logger(name):
    import logging
    return logging.getLogger(name)


def _install_fake_connectors_package():
    connectors = types.ModuleType("connectors")
    core = types.ModuleType("connectors.core")
    connector_mod = types.ModuleType("connectors.core.connector")
    connector_mod.Connector = Connector
    connector_mod.ConnectorError = ConnectorError
    connector_mod.get_logger = get_logger
    connectors.core = core
    core.connector = connector_mod
    sys.modules["connectors"] = connectors
    sys.modules["connectors.core"] = core
    sys.modules["connectors.core.connector"] = connector_mod


_install_fake_connectors_package()


def load_operations():
    spec = importlib.util.spec_from_file_location(
        "operations", CONNECTOR_DIR / "operations.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def ops():
    module = load_operations()
    module._TOKEN_CACHE.clear()
    yield module
    module._TOKEN_CACHE.clear()


class FakeResponse:
    def __init__(self, status_code=200, payload=None, content=b"{}"):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.content = content if content else (b"" if payload is None else json.dumps(self._payload).encode())
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


class FakeRequests:
    """Records calls; serves queued responses."""

    def __init__(self):
        self.posts = []       # token endpoint calls
        self.requests = []    # api calls
        self.post_responses = []
        self.request_responses = []
        self.RequestException = Exception

    def queue_token(self, payload=None, status=200):
        self.post_responses.append(FakeResponse(status, payload or {"access_token": "test-access-token"}))

    def queue_request(self, status, payload=None):
        self.request_responses.append(FakeResponse(status, payload))

    def post(self, url, json=None, headers=None, timeout=None, verify=None):
        self.posts.append({"url": url, "json": json, "headers": headers, "verify": verify})
        if not self.post_responses:
            raise AssertionError("unexpected token request to " + url)
        return self.post_responses.pop(0)

    def request(self, method, url, headers=None, params=None, json=None, timeout=None, verify=None):
        self.requests.append({"method": method, "url": url, "headers": headers,
                              "params": params, "json": json, "verify": verify})
        if not self.request_responses:
            raise AssertionError("unexpected request {0} {1}".format(method, url))
        return self.request_responses.pop(0)


@pytest.fixture()
def fake_http(ops, monkeypatch):
    fake = FakeRequests()
    monkeypatch.setattr(ops, "requests", fake)
    return fake


CONFIG = {
    "region": "North America",
    "application_id": "app-id-123",
    "application_secret": "app-secret-xyz",
    "tenant_id": "tenant-456",
    "verify_ssl": True,
}


def decode_jwt_part(part):
    padding = "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part + padding))


def sign(secret, signing_input):
    digest = hmac.new(secret.encode(), signing_input.encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
