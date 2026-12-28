
"""Public URL scanning with optional personal-history saving."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request

from app.core.auth import get_optional_current_user
from app.core.limits import limiter
from app.schemas.scan import (
    BatchScanItem,
    BatchScanRequest,
    BatchScanResponse,
    BatchScanSummary,
    ScanRequest,
    ScanResponse,
)
from app.services.history_service import save_scan
from risk_engine import analyze_url_risk

router = APIRouter(prefix="/api", tags=["scan"])


def make_scan_response(result: dict) -> ScanResponse:
    model_score = result.get("model_score")
    return ScanResponse(
        url=str(result.get("url", "")),
        risk_score=result.get("risk_score", 0),
        risk_level=str(result.get("risk_level", "Medium")),
        verdict=str(result.get("verdict", "Suspicious")),
        model_score=model_score,
        heuristic_score=result.get("heuristic_score"),
        analysis_mode=(
            "unverifiable"
            if result.get("verdict") == "Unverifiable"
            else "ml_and_heuristic" if model_score is not None else "heuristic_only"
        ),
        signals=list(result.get("signals", [])),
        positive_signals=list(result.get("positive_signals", [])),
        negative_signals=list(result.get("negative_signals", [])),
        strong_malicious_signals=list(
            result.get("strong_malicious_signals", [])
        ),
        analysis=dict(result.get("analysis", {})),
        scanned_at=datetime.now(timezone.utc),
    )


def save_if_authenticated(response: ScanResponse, user: dict | None) -> None:
    if user is not None:
        save_scan(
            response.model_dump(mode="json"),
            user_id=user["sub"],
        )


@router.post("/scan", response_model=ScanResponse)
@limiter.limit("20/minute")
def scan_url(
    request: Request,
    payload: ScanRequest,
    current_user: dict | None = Depends(get_optional_current_user),
) -> ScanResponse:
    try:
        response = make_scan_response(analyze_url_risk(payload.url))
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="URL assessment could not be completed.",
        ) from exc

    if current_user is not None:
        try:
            save_if_authenticated(response, current_user)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail="The scan completed, but its history could not be saved.",
            ) from exc

    return response


@router.post("/scan/batch", response_model=BatchScanResponse)
@limiter.limit("5/minute")

def scan_urls_batch(
    request: Request,
    payload: BatchScanRequest,
    current_user: dict | None = Depends(get_optional_current_user),
) -> BatchScanResponse:
    items: list[BatchScanItem] = []

    for url in payload.urls:
        try:
            response = make_scan_response(analyze_url_risk(url))

            if current_user is not None:
                save_if_authenticated(response, current_user)

            items.append(
                BatchScanItem(url=url, success=True, result=response)
            )
        except Exception:
            items.append(
                BatchScanItem(
                    url=url,
                    success=False,
                    error="URL assessment could not be completed.",
                )
            )

    successful = sum(item.success for item in items)

    return BatchScanResponse(
        items=items,
        summary=BatchScanSummary(
            processed=len(items),
            successful=successful,
            failed=len(items) - successful,
        ),
    )
