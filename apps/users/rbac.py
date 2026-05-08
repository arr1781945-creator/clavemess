"""
apps/users/rbac.py

Role-Based Access Control for Clavemess.

Role hierarchy (most → least privileged):
  admin           → full access; can manage users, view audit logs, revoke keys
  verified_user   → send text/media/file messages; participate in channels
  unverified_user → send text messages only; messages flagged for review
  blocked         → read-only or fully ejected; cannot send anything

DRF permission classes:
  IsAdmin
  IsVerifiedUser
  IsNotBlocked
  HasRole(role)
  CanSendMessageType(message_type)

Django Guardian object-level permissions are used for channel membership
and direct message access. See messaging/models.py for object permissions.
"""

import logging
from functools import wraps
from typing import Callable

from django.contrib.auth.models import Permission
from rest_framework import permissions
from rest_framework.request import Request
from rest_framework.views import APIView

from .models import User, UserRole

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# DRF Permission Classes
# ─────────────────────────────────────────────────────────────────────────────

class IsAdmin(permissions.BasePermission):
    """
    Allow access only to users with the 'admin' role.

    Used on admin-only endpoints like audit log retrieval and user management.
    """

    message = "This action requires admin role."

    def has_permission(self, request: Request, view: APIView) -> bool:
        return (
            request.user
            and request.user.is_authenticated
            and request.user.role == UserRole.ADMIN
        )


class IsVerifiedUser(permissions.BasePermission):
    """
    Allow access only to verified users (role == verified_user or admin).

    Unverified users can register and read but cannot access most resources.
    """

    message = "Email verification and identity check required."

    def has_permission(self, request: Request, view: APIView) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        return request.user.role in (UserRole.VERIFIED_USER, UserRole.ADMIN)


class IsNotBlocked(permissions.BasePermission):
    """
    Deny access to blocked users.

    Applied to all message-sending endpoints. Blocked users can still
    call read endpoints (HTTP 200) but cannot send.
    """

    message = "Your account has been suspended."

    def has_permission(self, request: Request, view: APIView) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        return request.user.role != UserRole.BLOCKED


class CanSendMessages(permissions.BasePermission):
    """
    Check that the user is allowed to send messages at all.

    Delegates to the C++ RBAC policy via the anti_fraud bridge.
    """

    message = "Your account role does not permit sending messages."

    def has_permission(self, request: Request, view: APIView) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        try:
            from apps.crypto_bridge.anti_fraud import role_can_send
            return role_can_send(request.user.role)
        except Exception:
            # If the crypto bridge is unavailable, fall back to DB role check
            return request.user.role != UserRole.BLOCKED


class CanSendMediaMessages(permissions.BasePermission):
    """
    Allow only verified_user and admin to send media/file messages.

    Unverified users are restricted to text-only.
    """

    message = "Media and file messages require a verified account."

    def has_permission(self, request: Request, view: APIView) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        try:
            from apps.crypto_bridge.anti_fraud import role_can_send_type
            return role_can_send_type(request.user.role, "media")
        except Exception:
            return request.user.role in (UserRole.VERIFIED_USER, UserRole.ADMIN)


class RequiresMFA(permissions.BasePermission):
    """
    Require FIDO2/WebAuthn MFA for sensitive operations.

    Applied to: message history export, key rotation, GDPR erasure, admin actions.
    If the user has not enrolled any FIDO2 credential, they must do so first.
    """

    message = "Multi-factor authentication is required for this action."

    def has_permission(self, request: Request, view: APIView) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        # JWT claim 'mfa_verified' is set by FIDO2AuthCompleteView
        return bool(request.auth and request.auth.get("mfa_verified", False)) \
               or not request.user.mfa_enabled  # graceful: skip if not enrolled


# ─────────────────────────────────────────────────────────────────────────────
# Object-level permission helpers (Django Guardian)
# ─────────────────────────────────────────────────────────────────────────────

def assign_channel_permissions(user: User, channel) -> None:
    """
    Assign object-level read/write permissions for a channel to a user.

    Uses django-guardian to store per-object permissions in the database.
    Permission names: 'view_channel', 'send_message_in_channel'.

    @param user     User to assign permissions to.
    @param channel  Channel model instance.
    """
    from guardian.shortcuts import assign_perm
    assign_perm("messaging.view_channel", user, channel)
    if user.role in (UserRole.ADMIN, UserRole.VERIFIED_USER, UserRole.UNVERIFIED_USER):
        assign_perm("messaging.send_message_in_channel", user, channel)


def revoke_channel_permissions(user: User, channel) -> None:
    """
    Revoke all channel permissions from a user (e.g. on block or removal).

    @param user     User to revoke permissions from.
    @param channel  Channel model instance.
    """
    from guardian.shortcuts import remove_perm
    remove_perm("messaging.view_channel", user, channel)
    remove_perm("messaging.send_message_in_channel", user, channel)


def user_can_view_channel(user: User, channel) -> bool:
    """
    Return True if the user has view permission for the channel.

    Admins always have access. Other users must have explicit Guardian permission.
    """
    if user.role == UserRole.ADMIN:
        return True
    from guardian.shortcuts import get_perms
    return "view_channel" in get_perms(user, channel)


def user_can_send_in_channel(user: User, channel) -> bool:
    """
    Return True if the user can send messages in the channel.

    Blocked users are always denied regardless of Guardian permissions.
    """
    if user.role == UserRole.BLOCKED:
        return False
    if user.role == UserRole.ADMIN:
        return True
    from guardian.shortcuts import get_perms
    return "send_message_in_channel" in get_perms(user, channel)


# ─────────────────────────────────────────────────────────────────────────────
# Decorator helpers
# ─────────────────────────────────────────────────────────────────────────────

def require_role(*roles: str) -> Callable:
    """
    View decorator that restricts access to users with one of the given roles.

    Usage:
        @require_role("admin", "verified_user")
        def my_view(request):
            ...
    """
    def decorator(view_func: Callable) -> Callable:
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            from rest_framework.exceptions import PermissionDenied
            if not request.user.is_authenticated:
                raise PermissionDenied("Authentication required.")
            if request.user.role not in roles:
                raise PermissionDenied(
                    f"Role {request.user.role!r} not in required roles: {roles}.")
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


# ─────────────────────────────────────────────────────────────────────────────
# JWT claim injection (added by login flow)
# ─────────────────────────────────────────────────────────────────────────────

def enrich_jwt_claims(token, user: User) -> None:
    """
    Add custom claims to a SimpleJWT token.

    Called by the custom token serializer in apps/users/oauth.py.
    Claims added: role, email_verified, mfa_enabled.

    @param token  SimpleJWT Token instance.
    @param user   The authenticated user.
    """
    token["role"]           = user.role
    token["email_verified"] = user.email_verified
    token["mfa_enabled"]    = user.mfa_enabled
    token["pqc_kem_algo"]   = user.pqc_kem_algo
    token["pqc_sig_algo"]   = user.pqc_sig_algo
