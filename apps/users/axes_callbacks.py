"""
apps/users/axes_callbacks.py

Django Axes lockout callback.

Called by Axes when a user is locked out after exceeding
AXES_FAILURE_LIMIT failed login attempts.
"""

import logging
from django.http import JsonResponse

logger = logging.getLogger(__name__)


def lockout_response(request, credentials, *args, **kwargs):
    """
    Return a JSON 429 response on account lockout.

    Logs the lockout event to the audit trail with the offending IP.

    @param request      Django HttpRequest.
    @param credentials  Dict with attempted login fields.
    @return             JsonResponse with HTTP 429.
    """
    ip = _get_ip(request)
    username = credentials.get("username", credentials.get("email", "unknown"))

    logger.warning(
        "LOCKOUT: user=%s ip=%s — too many failed login attempts",
        username, ip)

    try:
        from apps.compliance.models import AuditLog
        AuditLog.log(
            action="auth.lockout",
            resource_type="user",
            resource_id=username,
            ip_address=ip,
            success=False,
            metadata={"reason": "too_many_failures"},
        )
    except Exception as exc:
        logger.error("AuditLog failed in lockout_response: %s", exc)

    return JsonResponse(
        {
            "error": "AccountLocked",
            "detail": (
                "Your account has been temporarily locked due to too many "
                "failed login attempts. Please try again later."
            ),
        },
        status=429,
    )


def _get_ip(request) -> str:
    """Extract the real client IP from X-Forwarded-For or REMOTE_ADDR."""
    x_fwd = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if x_fwd:
        return x_fwd.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")
