"""
apps/anti_fraud/views.py

Admin-only REST API views for fraud event review and resolution.
"""

import logging
from django.utils import timezone
from rest_framework import generics, permissions, serializers, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import FraudEvent
from apps.users.rbac import IsAdmin
from apps.compliance.models import AuditLog

logger = logging.getLogger(__name__)


class FraudEventSerializer(serializers.ModelSerializer):
    """Serialise a FraudEvent for admin review."""

    class Meta:
        model  = FraudEvent
        fields = [
            "id", "message_id", "sender", "channel_id", "reason",
            "sender_role", "payload_size", "detected_at",
            "resolved", "resolved_by", "resolved_at", "notes",
        ]
        read_only_fields = [
            "id", "message_id", "sender", "channel_id",
            "reason", "sender_role", "payload_size", "detected_at",
        ]


class FraudEventListView(generics.ListAPIView):
    """
    GET /api/v1/admin/fraud/events/

    List all fraud events. Admin only.
    Supports ?resolved=true/false filtering.
    """

    serializer_class   = FraudEventSerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]

    def get_queryset(self):
        qs = FraudEvent.objects.select_related("sender", "resolved_by")
        resolved = self.request.query_params.get("resolved")
        if resolved is not None:
            qs = qs.filter(resolved=resolved.lower() == "true")
        return qs.order_by("-detected_at")


class FraudEventDetailView(APIView):
    """
    GET    /api/v1/admin/fraud/events/<id>/  — Detail view.
    PATCH  /api/v1/admin/fraud/events/<id>/resolve/  — Mark as resolved.
    """

    permission_classes = [permissions.IsAuthenticated, IsAdmin]

    def get(self, request: Request, event_id: str) -> Response:
        try:
            event = FraudEvent.objects.get(id=event_id)
        except FraudEvent.DoesNotExist:
            return Response({"detail": "Not found."}, status=404)
        return Response(FraudEventSerializer(event).data)


class FraudEventResolveView(APIView):
    """
    POST /api/v1/admin/fraud/events/<id>/resolve/

    Mark a fraud event as resolved. Admin only.
    Body: { "notes": "optional resolution notes" }
    """

    permission_classes = [permissions.IsAuthenticated, IsAdmin]

    def post(self, request: Request, event_id: str) -> Response:
        try:
            event = FraudEvent.objects.get(id=event_id, resolved=False)
        except FraudEvent.DoesNotExist:
            return Response(
                {"detail": "Event not found or already resolved."},
                status=status.HTTP_404_NOT_FOUND)

        event.resolved    = True
        event.resolved_by = request.user
        event.resolved_at = timezone.now()
        event.notes       = request.data.get("notes", "")
        event.save(update_fields=["resolved", "resolved_by", "resolved_at", "notes"])

        AuditLog.log(
            actor=request.user, action="fraud.event_resolved",
            resource_type="fraud_event", resource_id=str(event.id),
            metadata={"notes": event.notes})

        logger.info(
            "Fraud event %s resolved by admin %s", event.id, request.user.id)
        return Response(FraudEventSerializer(event).data)


class BlockUserView(APIView):
    """
    POST /api/v1/admin/users/<user_id>/block/

    Block a user — sets role to 'blocked', deactivates account.
    Admin only. Logs to immutable audit trail.
    """

    permission_classes = [permissions.IsAuthenticated, IsAdmin]

    def post(self, request: Request, user_id: str) -> Response:
        from apps.users.models import User
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return Response({"detail": "User not found."}, status=404)

        if user == request.user:
            return Response(
                {"detail": "Cannot block yourself."},
                status=status.HTTP_400_BAD_REQUEST)

        user.block()

        AuditLog.log(
            actor=request.user, action="admin.user_blocked",
            resource_type="user", resource_id=str(user.id),
            metadata={"reason": request.data.get("reason", "")})

        logger.warning(
            "User %s blocked by admin %s", user.id, request.user.id)
        return Response({"detail": f"User {user.id} has been blocked."})
