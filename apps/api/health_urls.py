"""
apps/api/health_urls.py

Health check endpoint — unauthenticated, used by Docker HEALTHCHECK and
load balancer probes.
"""

from django.urls import path
from django.http import JsonResponse
from django.db import connection
from django.core.cache import cache


def health_check(request):
    """
    GET /api/health/

    Returns HTTP 200 with JSON status if all required services are reachable.
    Returns HTTP 503 if database or cache is unavailable.
    """
    status = {
        "status": "ok",
        "database": "ok",
        "cache": "ok",
        "crypto_engine": "ok",
    }
    http_status = 200

    # Database check
    try:
        connection.ensure_connection()
    except Exception as exc:
        status["database"] = f"error: {exc}"
        status["status"]   = "degraded"
        http_status = 503

    # Cache / Redis check
    try:
        cache.set("health:ping", "pong", timeout=5)
        assert cache.get("health:ping") == "pong"
    except Exception as exc:
        status["cache"] = f"error: {exc}"
        status["status"] = "degraded"
        http_status = 503

    # Crypto engine check
    try:
        from apps.crypto_bridge.pqc import get_crypto
        get_crypto()
    except Exception as exc:
        status["crypto_engine"] = f"unavailable: {exc}"
        # Not fatal — services can run without the C++ module in dev

    return JsonResponse(status, status=http_status)


urlpatterns = [
    path("", health_check, name="health_check"),
]
