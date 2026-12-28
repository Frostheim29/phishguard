from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient


BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes.scan import scan_url, scan_urls_batch
from app.schemas.scan import BatchScanRequest, ScanRequest
from app.services import history_service


def engine_result(url: str, *, model_score: float | None = 12.5) -> dict:
    return {
        "url": url,
        "risk_score": 18,
        "risk_level": "Low",
        "verdict": "Likely Safe",
        "model_score": model_score,
        "heuristic_score": 20,
        "signals": ["Uses HTTPS"],
        "positive_signals": ["Uses HTTPS"],
        "negative_signals": [],
        "strong_malicious_signals": [],
        "analysis": {"valid": True, "host": "example.test"},
    }


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide the real app without requiring external Supabase configuration."""
    monkeypatch.setattr(
        history_service,
        "DB_PATH",
        tmp_path / "phishguard-test.db",
        raising=False,
    )
    from app.main import app

    history_service.init_database()
    with TestClient(app) as test_client:
        yield test_client


def test_health_reports_engine_mode_without_network(client: TestClient) -> None:
    with patch("app.api.routes.health.analyze_url_risk", return_value=engine_result("https://example.test")):
        response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "model_status": "ready", "analysis_mode": "ml_and_heuristic"}


def test_scan_returns_contract_without_authentication(client: TestClient) -> None:
    with patch("app.api.routes.scan.analyze_url_risk", side_effect=lambda url: engine_result(url)):
        response = client.post("/api/scan", json={"url": "https://example.test"})
    assert response.status_code == 200
    body = response.json()
    assert body["url"] == "https://example.test"
    assert body["risk_score"] == 18
    assert body["analysis_mode"] == "ml_and_heuristic"
    assert body["scanned_at"]


@patch("app.api.routes.scan.save_scan")
@patch("app.api.routes.scan.analyze_url_risk")
def test_authenticated_individual_scan_saves_with_verified_user_id(analyze, save) -> None:
    user = {"sub": "verified-user-id"}
    analyze.return_value = engine_result("https://example.invalid", model_score=None) | {
        "risk_level": "Unverifiable",
        "verdict": "Unverifiable",
        "heuristic_score": None,
    }

    response = scan_url.__wrapped__(
        None,
        ScanRequest(url="https://example.invalid"),
        user,
    )

    assert response.verdict == "Unverifiable"
    assert response.analysis_mode == "unverifiable"
    saved_result = save.call_args.args[0]
    assert save.call_args.kwargs == {"user_id": "verified-user-id"}
    assert saved_result["verdict"] == "Unverifiable"
    assert saved_result["risk_level"] == "Unverifiable"
    assert saved_result["analysis_mode"] == "unverifiable"


@patch("app.api.routes.scan.save_scan")
@patch("app.api.routes.scan.analyze_url_risk")
def test_authenticated_batch_saves_successful_assessments_with_verified_user_id(analyze, save) -> None:
    user = {"sub": "verified-user-id"}
    analyze.side_effect = [
        engine_result("https://example.invalid", model_score=None) | {
            "risk_level": "Unverifiable",
            "verdict": "Unverifiable",
            "heuristic_score": None,
        },
        RuntimeError("engine failure"),
    ]

    response = scan_urls_batch.__wrapped__(
        None,
        BatchScanRequest(urls=["https://example.invalid", "https://bad.example"]),
        user,
    )

    assert response.summary.successful == 1
    assert response.items[0].result is not None
    assert response.items[0].result.verdict == "Unverifiable"
    assert save.call_count == 1
    saved_result = save.call_args.args[0]
    assert save.call_args.kwargs == {"user_id": "verified-user-id"}
    assert saved_result["analysis_mode"] == "unverifiable"


@patch("app.api.routes.scan.save_scan")
@patch("app.api.routes.scan.analyze_url_risk")
def test_public_scan_does_not_save_personal_history(analyze, save) -> None:
    analyze.return_value = engine_result("https://example.com")

    scan_url.__wrapped__(None, ScanRequest(url="https://example.com"), None)

    save.assert_not_called()


def test_unverifiable_history_record_keeps_status_and_legacy_numeric_score(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record: dict = {}

    class InsertQuery:
        def insert(self, value: dict):
            record.update(value)
            return self

        def execute(self):
            return SimpleNamespace(data=[{"id": 1}])

    class FakeClient:
        def table(self, name: str):
            assert name == "scan_history"
            return InsertQuery()

    monkeypatch.setattr(history_service, "get_supabase_client", lambda: FakeClient())
    history_service.save_scan(
        {
            "url": "https://example.invalid",
            "risk_score": 0,
            "risk_level": "Unverifiable",
            "verdict": "Unverifiable",
            "model_score": None,
            "heuristic_score": None,
            "analysis_mode": "unverifiable",
            "scanned_at": "2026-12-28T00:00:00Z",
        },
        user_id="verified-user-id",
    )

    assert record["user_id"] == "verified-user-id"
    assert record["verdict"] == "Unverifiable"
    assert record["risk_level"] == "Unverifiable"
    assert record["analysis_mode"] == "unverifiable"
    assert record["heuristic_score"] == 0


@pytest.mark.parametrize("payload", [{}, {"url": "   "}, {"url": "x" * 2049}])
def test_scan_rejects_invalid_payloads(client: TestClient, payload: dict) -> None:
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 422
    assert response.json()["detail"] == "Invalid scan request."


def test_batch_rejects_more_than_25_urls(client: TestClient) -> None:
    response = client.post("/api/scan/batch", json={"urls": ["https://example.test"] * 26})
    assert response.status_code == 422
    assert response.json()["detail"] == "Invalid scan request."


def test_batch_keeps_successes_when_one_item_fails(client: TestClient) -> None:
    side_effect = [engine_result("https://good.test"), RuntimeError("unexpected engine failure")]
    with patch("app.api.routes.scan.analyze_url_risk", side_effect=side_effect):
        response = client.post("/api/scan/batch", json={"urls": ["https://good.test", "https://bad.test"]})
    assert response.status_code == 200
    body = response.json()
    assert body["summary"] == {"processed": 2, "successful": 1, "failed": 1}
    assert body["items"][0]["success"] is True
    assert body["items"][1] == {"url": "https://bad.test", "success": False, "result": None, "error": "URL assessment could not be completed."}


def test_request_body_over_64_kb_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/scan",
        content=b" " * (64 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Request body is too large."



def test_request_body_over_64_kb_without_content_length_is_rejected() -> None:
    import asyncio

    from app.main import RequestBodyLimitMiddleware

    body = b" " * (64 * 1024 + 1)
    sent_messages = []
    app_called = False

    async def downstream_app(scope, receive, send):
        nonlocal app_called
        app_called = True

    async def receive():
        return {
            "type": "http.request",
            "body": body,
            "more_body": False,
        }

    async def send(message):
        sent_messages.append(message)

    async def run_test():
        middleware = RequestBodyLimitMiddleware(downstream_app)

        # Deliberately omit the Content-Length header.
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/scan",
            "raw_path": b"/api/scan",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 12345),
        }

        await middleware(scope, receive, send)

    asyncio.run(run_test())

    assert not app_called
    assert sent_messages[0]["status"] == 413

    response_body = sent_messages[1]["body"]
    assert b"Request body is too large." in response_body


