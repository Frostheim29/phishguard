
"""Supabase-backed scan history scoped to authenticated users."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from supabase import Client, create_client


@lru_cache(maxsize=1)
def get_supabase_client() -> Client:
    url = os.getenv("SUPABASE_URL", "").strip()
    key = os.getenv("SUPABASE_SECRET_KEY", "").strip()

    if not url or not key:
        raise RuntimeError("Supabase backend configuration is missing.")

    return create_client(url, key)


def init_database() -> None:
    """Kept for compatibility with main.py; Supabase manages the schema."""
    return None


def save_scan(result: dict[str, Any], user_id: str) -> int:
    """Save a scan under the verified owner's Supabase user ID."""
    record = {
        "user_id": user_id,
        "url": result["url"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "verdict": result["verdict"],
        "model_score": result.get("model_score"),
        # Keep legacy history columns compatible when an Unverifiable result
        # intentionally has no heuristic score. The verdict remains explicit.
        "heuristic_score": result.get("heuristic_score") or 0,
        "analysis_mode": result["analysis_mode"],
        "signals": result.get("signals", []),
        "positive_signals": result.get("positive_signals", []),
        "negative_signals": result.get("negative_signals", []),
        "strong_malicious_signals": result.get("strong_malicious_signals", []),
        "analysis": result.get("analysis", {}),
        "scanned_at": result["scanned_at"],
    }

    response = (
        get_supabase_client()
        .table("scan_history")
        .insert(record)
        .execute()
    )

    if not response.data:
        raise RuntimeError("Scan history could not be saved.")

    return int(response.data[0]["id"])


def get_history(user_id: str, limit: int = 50) -> list[dict[str, Any]]:
    """Return only records belonging to the supplied verified user."""
    response = (
        get_supabase_client()
        .table("scan_history")
        .select(
            "id,url,risk_score,risk_level,verdict,model_score,"
            "heuristic_score,analysis_mode,scanned_at",
            count="exact",
        )
        .eq("user_id", user_id)
        .order("scanned_at", desc=True)
        .limit(limit)
        .execute()
    )

    return [dict(row) for row in (response.data or [])]


def get_history_count(user_id: str) -> int:
    """Count only records belonging to the supplied verified user."""
    response = (
        get_supabase_client()
        .table("scan_history")
        .select("id", count="exact")
        .eq("user_id", user_id)
        .limit(1)
        .execute()
    )

    return int(response.count or 0)
