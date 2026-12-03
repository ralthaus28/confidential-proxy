"""ASGI app: liveness and deny-by-default routing (FR-A-04, FR-P-05)."""

from __future__ import annotations

import logging

import pytest
from starlette.testclient import TestClient

from confidential_proxy.app import create_app
from confidential_proxy.config import Config


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(Config()))


def test_healthz(client: TestClient) -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_healthz_head(client: TestClient) -> None:
    assert client.head("/healthz").status_code == 200


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/"), ("POST", "/v1/complete"), ("GET", "/v1/files"), ("DELETE", "/x/y")],
)
def test_unknown_paths_are_404_anthropic_style(client: TestClient, method: str, path: str) -> None:
    resp = client.request(method, path)
    assert resp.status_code == 404
    body = resp.json()
    assert body["type"] == "error"
    assert body["error"]["type"] == "not_found_error"


def test_wrong_method_is_405(client: TestClient) -> None:
    resp = client.post("/healthz")
    assert resp.status_code == 405
    assert resp.json()["error"]["type"] == "invalid_request_error"


def test_rejected_path_logged_without_query(
    client: TestClient, caplog: pytest.LogCaptureFixture, canaries: list[str]
) -> None:  # FR-P-05, FR-A-02
    with caplog.at_level(logging.INFO, logger="confidential_proxy.app"):
        client.get("/unknown", params={"q": canaries[0]})
    assert "/unknown" in caplog.text
    assert canaries[0] not in caplog.text
