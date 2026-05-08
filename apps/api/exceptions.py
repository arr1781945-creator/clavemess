"""
apps/api/exceptions.py

Custom DRF exception handler.

Normalises all error responses to:
  {
    "error": "<error_type>",
    "detail": "<human-readable message>",
    "field_errors": { "field": ["error"] }  // for validation errors
  }

Also logs 5xx errors with a structured traceback.
"""

import logging
import traceback

from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404
from rest_framework import status
from rest_framework.exceptions import (
    APIException, AuthenticationFailed, NotAuthenticated,
    PermissionDenied as DRFPermissionDenied, Throttled,
)
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler

logger = logging.getLogger(__name__)


def custom_exception_handler(exc, context) -> Response | None:
    """
    Custom exception handler that normalises all API error responses.

    Called by DRF when a view raises an exception.
    Returns a normalised JSON error response.

    @param exc      The exception raised.
    @param context  DRF context dict { view, request, args, kwargs }.
    @return         Normalised Response, or None to let DRF handle it.
    """
    # Call the default DRF handler first to get a base response
    response = drf_exception_handler(exc, context)

    if response is not None:
        error_type = type(exc).__name__
        detail     = _extract_detail(exc, response)
        field_errors = _extract_field_errors(response)

        response.data = {
            "error":       error_type,
            "detail":      detail,
        }
        if field_errors:
            response.data["field_errors"] = field_errors

        # Log 5xx errors as errors, 4xx as warnings
        if response.status_code >= 500:
            logger.error(
                "API 5xx: %s %s → %s: %s\n%s",
                context.get("request", {}).method if context else "?",
                getattr(context.get("request"), "path", "?"),
                error_type, detail,
                traceback.format_exc())
        elif response.status_code >= 400:
            logger.warning(
                "API 4xx: %s %s → %s: %s",
                context.get("request", {}).method if context else "?",
                getattr(context.get("request"), "path", "?"),
                error_type, detail)

        return response

    # Unhandled exception — return 500
    logger.exception("Unhandled exception in API: %s", exc)
    return Response(
        {
            "error":  "InternalServerError",
            "detail": "An unexpected error occurred. Please try again.",
        },
        status=status.HTTP_500_INTERNAL_SERVER_ERROR,
    )


def _extract_detail(exc, response) -> str:
    """Extract a human-readable error message from the exception."""
    if isinstance(exc, Throttled):
        wait = getattr(exc, "wait", None)
        if wait:
            return f"Request was throttled. Try again in {int(wait)} seconds."
        return "Request was throttled."
    if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
        return "Authentication credentials were not provided or are invalid."
    if isinstance(exc, (PermissionDenied, DRFPermissionDenied)):
        return str(exc.detail) if hasattr(exc, "detail") else "Permission denied."

    data = response.data
    if isinstance(data, dict):
        if "detail" in data:
            detail = data["detail"]
            return str(detail) if not isinstance(detail, list) else str(detail[0])
        if "non_field_errors" in data:
            return str(data["non_field_errors"][0])
    if isinstance(data, list):
        return str(data[0])
    return str(data)


def _extract_field_errors(response) -> dict:
    """Extract per-field validation errors from the response data."""
    data = response.data
    if not isinstance(data, dict):
        return {}

    field_errors = {}
    for key, value in data.items():
        if key in ("detail", "non_field_errors"):
            continue
        if isinstance(value, list):
            field_errors[key] = [str(v) for v in value]
        elif isinstance(value, str):
            field_errors[key] = [value]
    return field_errors
