from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest


ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
for directory in (ROOT_DIR, BACKEND_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from app.api.routes.scan import make_scan_response, scan_urls_batch
from app.schemas.scan import BatchScanRequest
from risk_engine import analyze_url_risk


def test_reserved_domains_are_unverifiable_without_ml() -> None:
    urls = [
        "https://example.invalid",
        "https://example.test",
        "https://example.example",
        "http://localhost",
        "https://subdomain.localhost",
        "HTTPS://EXAMPLE.INVALID.",
        "https://SUBDOMAIN.LOCALHOST.",
    ]
    with patch("risk_engine.calculate_ml_score", side_effect=AssertionError("ML must not run")):
        for url in urls:
            result = analyze_url_risk(url)
            assert result["verdict"] == "Unverifiable"
            assert result["risk_level"] == "Unverifiable"
            assert result["model_score"] is None
            assert result["heuristic_score"] is None
            assert result["analysis"]["is_reserved_domain"] is True
            assert "Reserved domains are not assessed as public websites" in result["signals"][0]


@pytest.mark.parametrize(
    "url",
    [
        "https://invalid.com",
        "https://notinvalid",
        "https://exampleinvalid",
        "https://localhost.com",
        "https://notlocalhost",
        "https://sub.example.com",
    ],
)
def test_reserved_domain_detection_respects_label_boundaries(url: str) -> None:
    result = analyze_url_risk(url)
    assert result["analysis"]["is_reserved_domain"] is False
    assert result["verdict"] != "Unverifiable"


def test_public_and_suspicious_urls_continue_to_use_normal_classification() -> None:
    for url in ("https://www.google.com", "https://github.com", "http://paypal-login-account-verify.example.com@evil.tk/login"):
        result = analyze_url_risk(url)
        assert result["analysis"]["is_reserved_domain"] is False
        assert result["verdict"] != "Unverifiable"
        assert result["risk_level"] != "Unverifiable"


def test_individual_response_uses_unverifiable_analysis_mode() -> None:
    response = make_scan_response(analyze_url_risk("https://example.invalid"))
    assert response.verdict == "Unverifiable"
    assert response.analysis_mode == "unverifiable"


def test_batch_preserves_unverifiable_results() -> None:
    request = BatchScanRequest(urls=["https://example.invalid", "https://github.com"])
    response = scan_urls_batch.__wrapped__(None, request, None)
    assert response.summary.processed == 2
    assert response.summary.successful == 2
    assert response.items[0].result is not None
    assert response.items[0].result.verdict == "Unverifiable"
    assert response.items[0].result.analysis_mode == "unverifiable"
    assert response.items[1].result is not None
    assert response.items[1].result.verdict != "Unverifiable"
