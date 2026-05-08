"""
apps/messaging/views.py

REST API views for channel and message management.

All endpoints require JWT authentication.
Channel access is enforced via Django Guardian object-level permissions.
"""

import logging
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import generics, permissions, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Channel, ChannelMembership, Message
from .serializers import (
    ChannelSerializer, CreateChannelSerializer,
    CreateDMSerializer, MessageSerializer,
)
from .e2ee import get_channel_for_users, soft_delete_message
from apps.users.rbac import IsNotBlocked, user_can_view_channel, assign_channel_permissions
from apps.compliance.models import AuditLog

logger = logging.getLogger(__name__)


class ChannelListCreateView(generics.ListCreateAPIView):
    """
    GET  /api/v1/channels/        — List channels the user belongs to.
    POST /api/v1/channels/        — Create a new group channel.
    """

    serializer_class   = ChannelSerializer
    permission_classes = [permissions.IsAuthenticated, IsNotBlocked]

    def get_queryset(self):
        return Channel.objects.filter(
            memberships__user=self.request.user,
            is_active=True,
        ).order_by("-updated_at")

    def create(self, request: Request, *args, **kwargs) -> Response:
        s = CreateChannelSerializer(data=request.data)
        s.is_valid(raise_exception=True)

        from apps.users.models import User
        members = User.objects.filter(
            id__in=s.validated_data["member_ids"], is_active=True)

        channel = Channel.objects.create(
            name=s.validated_data["name"],
            is_direct=False,
            created_by=request.user,
        )

        # Add creator + requested members
        for user in [request.user, *members]:
            ChannelMembership.objects.get_or_create(channel=channel, user=user)
            assign_channel_permissions(user, channel)

        AuditLog.log(
            actor=request.user, action="channel.create",
            resource_type="channel", resource_id=str(channel.id))

        return Response(ChannelSerializer(channel).data,
                        status=status.HTTP_201_CREATED)


class DirectMessageView(APIView):
    """
    POST /api/v1/channels/dm/

    Get or create a direct-message channel with another user.
    """

    permission_classes = [permissions.IsAuthenticated, IsNotBlocked]

    def post(self, request: Request) -> Response:
        s = CreateDMSerializer(data=request.data)
        s.is_valid(raise_exception=True)

        recipient_id = str(s.validated_data["recipient_id"])
        sender_id    = str(request.user.id)

        if recipient_id == sender_id:
            return Response(
                {"detail": "Cannot create DM with yourself."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        import asyncio
        channel, created = asyncio.run(
            get_channel_for_users(sender_id, recipient_id))

        return Response(
            ChannelSerializer(channel).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


class MessageHistoryView(generics.ListAPIView):
    """
    GET /api/v1/channels/<channel_id>/messages/

    Retrieve paginated message history (ciphertext only).
    Requires channel membership and view permission.
    """

    serializer_class   = MessageSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        channel_id = self.kwargs["channel_id"]
        channel = get_object_or_404(Channel, id=channel_id, is_active=True)

        if not user_can_view_channel(self.request.user, channel):
            from rest_framework.exceptions import PermissionDenied
            raise PermissionDenied("You are not a member of this channel.")

        before_ms = self.request.query_params.get("before_ms")
        qs = Message.objects.filter(
            channel_id=channel_id,
            fraud_detected=False,
        ).order_by("-timestamp_ms")

        if before_ms:
            try:
                qs = qs.filter(timestamp_ms__lt=int(before_ms))
            except ValueError:
                pass

        return qs[:50]


class MessageDeleteView(APIView):
    """
    DELETE /api/v1/messages/<message_id>/

    Soft-delete a message. Permitted for message sender or admin.
    """

    permission_classes = [permissions.IsAuthenticated]

    def delete(self, request: Request, message_id: str) -> Response:
        import asyncio
        deleted = asyncio.run(soft_delete_message(message_id, request.user))

        if not deleted:
            return Response(
                {"detail": "Message not found or permission denied."},
                status=status.HTTP_403_FORBIDDEN,
            )

        AuditLog.log(
            actor=request.user, action="message.delete",
            resource_type="message", resource_id=message_id)

        return Response(status=status.HTTP_204_NO_CONTENT)


class ChannelMembersView(generics.ListAPIView):
    """
    GET /api/v1/channels/<channel_id>/members/

    List channel members (for key exchange: returns their public keys).
    """

    permission_classes = [permissions.IsAuthenticated]

    def list(self, request: Request, *args, **kwargs) -> Response:
        import base64
        channel_id = self.kwargs["channel_id"]
        channel = get_object_or_404(Channel, id=channel_id, is_active=True)

        if not user_can_view_channel(request.user, channel):
            from rest_framework.exceptions import PermissionDenied
            raise PermissionDenied("Not a channel member.")

        members = []
        for m in ChannelMembership.objects.filter(channel=channel).select_related("user"):
            u = m.user
            members.append({
                "user_id":      str(u.id),
                "display_name": u.display_name,
                "role":         u.role,
                "sig_public_key": (
                    base64.urlsafe_b64encode(bytes(u.sig_public_key)).decode()
                    if u.sig_public_key else None),
                "kem_public_key": (
                    base64.urlsafe_b64encode(bytes(u.kem_public_key)).decode()
                    if u.kem_public_key else None),
                "pqc_sig_algo": u.pqc_sig_algo,
                "pqc_kem_algo": u.pqc_kem_algo,
                "joined_at":    m.joined_at.isoformat(),
            })

        return Response(members)
