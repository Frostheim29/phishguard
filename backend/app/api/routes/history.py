
"""Authenticated scan history endpoints."""

from fastapi import APIRouter, Depends, Query

from app.core.auth import get_current_user
from app.schemas.history import HistoryResponse
from app.services.history_service import get_history, get_history_count

router = APIRouter(prefix="/api/history", tags=["history"])


@router.get("", response_model=HistoryResponse)
def history(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
) -> HistoryResponse:
    user_id = current_user["sub"]

    return HistoryResponse(
        items=get_history(user_id, limit),
        total=get_history_count(user_id),
    )
