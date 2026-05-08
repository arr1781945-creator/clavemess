"""
ASGI config for Clavemess — Django Channels WebSocket + HTTP.

Routing:
  HTTP  → Django ASGI app (DRF + admin)
  WS    → channels router → messaging.consumers.ChatConsumer
"""

import os
import django
from django.core.asgi import get_asgi_application
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.security.websocket import AllowedHostsOriginValidator

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "clavemess.settings")

# Initialise Django before importing apps that use the ORM
django.setup()

from apps.messaging.routing import websocket_urlpatterns           # noqa: E402
from apps.users.ws_auth import JWTAuthMiddlewareStack              # noqa: E402

application = ProtocolTypeRouter(
    {
        # Standard HTTP → DRF / Django admin
        "http": get_asgi_application(),

        # WebSocket → JWT auth middleware → channel routing
        "websocket": AllowedHostsOriginValidator(
            JWTAuthMiddlewareStack(
                URLRouter(websocket_urlpatterns)
            )
        ),
    }
)
