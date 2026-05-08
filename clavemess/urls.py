"""
Clavemess URL Configuration.

All API endpoints live under /api/v1/.
WebSocket connections are handled via ASGI routing (messaging/routing.py).
"""

from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    # Django admin
    path("admin/", admin.site.urls),

    # Health check (unauthenticated)
    path("api/health/", include("apps.api.health_urls")),

    # Versioned REST API
    path("api/v1/", include("apps.api.urls")),

    # OAuth (django-allauth)
    path("accounts/", include("allauth.urls")),
]

# Serve media in development only
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
