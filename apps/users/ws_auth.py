"""
apps/users/ws_auth.py

JWT authentication middleware for Django Channels WebSocket connections.

On connect, the middleware:
  1. Extracts JWT from the query string (?token=...) or
     Sec-WebSocket-Protocol header
  2. Validates the token via SimpleJWT
  3. Attaches the User instance to scope["user"]
  4. Stores role and claims in scope["jwt_claims"]

Connections without valid JWT are rejected with HTTP 403.
"""

import logging
from urllib.parse import parse_qs

from channels.db import database_sync_to_async
from channels.middleware import BaseMiddleware
from django.contrib.auth.models import AnonymousUser
from rest_framework_simplejwt.tokens import AccessToken
from rest_framework_simplejwt.exceptions import TokenError, InvalidToken

logger = logging.getLogger(__name__)


@database_sync_to_async
def get_user_from_token(token_key: str):
    """
    Validate a JWT access token and return the corresponding User.

    @param token_key  Raw JWT string from the WebSocket handshake.
    @return           (User instance, claims dict) or (AnonymousUser, {}).
    """
    from apps.users.models import User
    try:
        token = AccessToken(token_key)
        user_id = token["user_id"]
        user = User.objects.get(id=user_id, is_active=True)
        claims = {
            "role":           token.get("role", user.role),
            "email_verified": token.get("email_verified", user.email_verified),
            "mfa_enabled":    token.get("mfa_enabled", user.mfa_enabled),
            "pqc_kem_algo":   token.get("pqc_kem_algo", user.pqc_kem_algo),
            "pqc_sig_algo":   token.get("pqc_sig_algo", user.pqc_sig_algo),
        }
        return user, claims
    except (TokenError, InvalidToken) as exc:
        logger.debug("WS JWT invalid: %s", exc)
        return AnonymousUser(), {}
    except Exception as exc:
        logger.warning("WS JWT lookup error: %s", exc)
        return AnonymousUser(), {}


class JWTAuthMiddleware(BaseMiddleware):
    """
    Django Channels middleware that authenticates WebSocket connections via JWT.

    Token sources (in order of preference):
      1. Query string: wss://host/ws/?token=<jwt>
      2. Sec-WebSocket-Protocol header: "jwt.<token>"
    """

    async def __call__(self, scope, receive, send):
        """
        Intercept the ASGI lifespan and populate scope["user"] + scope["jwt_claims"].
        Reject anonymous connections for WebSocket type.
        """
        if scope["type"] == "websocket":
            token = self._extract_token(scope)
            if token:
                user, claims = await get_user_from_token(token)
            else:
                user, claims = AnonymousUser(), {}

            scope["user"]       = user
            scope["jwt_claims"] = claims

            # Reject unauthenticated WebSocket connections
            if not user.is_authenticated:
                logger.warning(
                    "Unauthenticated WebSocket connection rejected: %s",
                    scope.get("path", "unknown"))
                await send({"type": "websocket.close", "code": 4001})
                return

            # Reject blocked users
            from apps.users.models import UserRole
            if user.role == UserRole.BLOCKED:
                logger.warning(
                    "Blocked user %s attempted WebSocket connection", user.id)
                await send({"type": "websocket.close", "code": 4003})
                return

        await super().__call__(scope, receive, send)

    @staticmethod
    def _extract_token(scope: dict) -> str | None:
        """
        Extract JWT from query string or Sec-WebSocket-Protocol header.

        @param scope  ASGI scope dict.
        @return       JWT string, or None if not found.
        """
        # 1. Query string: ?token=<jwt>
        query_string = scope.get("query_string", b"").decode()
        params = parse_qs(query_string)
        if "token" in params:
            return params["token"][0]

        # 2. Sec-WebSocket-Protocol: jwt.<token>
        headers = dict(scope.get("headers", []))
        protocol = headers.get(b"sec-websocket-protocol", b"").decode()
        if protocol.startswith("jwt."):
            return protocol[4:]

        return None


def JWTAuthMiddlewareStack(inner):
    """
    Convenience function wrapping the inner application with JWT middleware.

    Usage in asgi.py:
        JWTAuthMiddlewareStack(URLRouter(websocket_urlpatterns))
    """
    return JWTAuthMiddleware(inner)
