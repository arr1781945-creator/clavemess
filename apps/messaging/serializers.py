"""
apps/messaging/serializers.py

DRF serializers for channels, messages, and message history.
"""

import base64
from rest_framework import serializers
from .models import Channel, ChannelMembership, Message, MediaAttachment


class ChannelSerializer(serializers.ModelSerializer):
    """Serialise a Channel for list/detail views."""

    member_count = serializers.SerializerMethodField()

    class Meta:
        model  = Channel
        fields = [
            "id", "name", "is_direct", "created_by",
            "created_at", "updated_at", "is_active", "member_count",
        ]
        read_only_fields = ["id", "created_by", "created_at", "updated_at", "member_count"]

    def get_member_count(self, obj: Channel) -> int:
        return obj.memberships.count()


class CreateChannelSerializer(serializers.Serializer):
    """Request body for creating a group channel."""

    name        = serializers.CharField(max_length=256)
    member_ids  = serializers.ListField(
        child=serializers.UUIDField(), min_length=1, max_length=200)


class CreateDMSerializer(serializers.Serializer):
    """Request body for creating or opening a direct message channel."""
    recipient_id = serializers.UUIDField()


class MessageSerializer(serializers.ModelSerializer):
    """
    Serialise a stored message for the REST history endpoint.

    payload_b64 and signature_b64 are base64-encoded.
    Soft-deleted messages have payload_b64=null.
    """

    payload_b64   = serializers.SerializerMethodField()
    signature_b64 = serializers.SerializerMethodField()

    class Meta:
        model  = Message
        fields = [
            "id", "channel", "sender", "sender_role",
            "message_type", "payload_b64", "signature_b64",
            "timestamp_ms", "is_flagged", "fraud_detected",
            "is_deleted", "created_at", "ipfs_cid",
        ]
        read_only_fields = fields

    def get_payload_b64(self, obj: Message) -> str | None:
        if obj.is_deleted:
            return None
        return base64.b64encode(bytes(obj.payload)).decode() if obj.payload else None

    def get_signature_b64(self, obj: Message) -> str | None:
        if obj.is_deleted:
            return None
        return base64.b64encode(bytes(obj.signature)).decode() if obj.signature else None
