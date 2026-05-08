"""
apps/compliance/middleware.py

Django middleware that logs all authenticated API requests to the AuditLog.
Only logs mutating requests (POST/PUT/PATCH/DELETE) to keep log volume manageable.
GET requests to sensitive endpoints (key retrieval, fraud events) are also logged.
"""

import logging
from django.utils.deprecation import MiddlewareMixin

logger = logging.getLogger(__name__)

# Sensitive GET paths that should always be audit-logged
SENSITIVE_GET_PATHS = {
    "/api/v1/admin/",
    "/api/v1/users/gdpr/",
    "/api/v1/users/mfa/",
}

# Paths to skip entirely (health checks, static files)
SKIP_PATHS = {
    "/api/health/",
    "/static/",
    "/favicon.ico",
}


class AuditLogMiddleware(MiddlewareMixin):
    """
    Middleware that records API requests to the AuditLog.

    Skips: unauthenticated requests, health checks, static files.
    Logs:  all mutating requests + sensitive GET requests.
    """

    def process_response(self, request, response):
        """
        Log the request after response is generated.

        We log after response so we know if it succeeded (2xx).
        """
        path = request.path

        # Skip excluded paths
        if any(path.startswith(skip) for skip in SKIP_PATHS):
            return response

        # Only log authenticated requests
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return response

        method = request.method
        is_mutating = method in ("POST", "PUT", "PATCH", "DELETE")
        is_sensitive_get = (method == "GET" and
                             any(path.startswith(p) for p in SENSITIVE_GET_PATHS))

        if not (is_mutating or is_sensitive_get):
            return response

        try:
            from apps.compliance.models import AuditLog
            AuditLog.log(
                actor=user,
                action=f"http.{method.lower()}",
                resource_type="endpoint",
                resource_id=path,
                ip_address=self._get_ip(request),
                user_agent=request.META.get("HTTP_USER_AGENT", "")[:512],
                metadata={
                    "status_code": response.status_code,
                    "method": method,
                },
                success=200 <= response.status_code < 400,
            )
        except Exception as exc:
            logger.error("AuditLogMiddleware error: %s", exc)

        return response

    @staticmethod
    def _get_ip(request) -> str:
        x_fwd = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if x_fwd:
            return x_fwd.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "")
