"""
apps/compliance/views.py

Compliance REST API views: audit log access, data retention policies.
Admin access only.
"""

import logging
from rest_framework import generics, permissions, serializers
from rest_framework.request import Request
from rest_framework.response import Response

from .models import AuditLog, DataRetentionPolicy
from apps.users.rbac import IsAdmin

logger = logging.getLogger(__name__)


class AuditLogEntrySerializer(serializers.ModelSerializer):
    """Serialise an AuditLog entry for admin viewing."""
    class Meta:
        model  = AuditLog
        fields = [
            "id", "timestamp", "actor", "actor_email",
            "action", "resource_type", "resource_id",
            "ip_address", "metadata", "success",
        ]
        read_only_fields = fields


class AuditLogListView(generics.ListAPIView):
    """
    GET /api/v1/admin/audit-log/

    Paginated audit log. Admin only.
    Supports filtering: ?action=user.login, ?actor=<uuid>
    """

    serializer_class   = AuditLogEntrySerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]

    def get_queryset(self):
        qs     = AuditLog.objects.all().order_by("-timestamp")
        action = self.request.query_params.get("action")
        actor  = self.request.query_params.get("actor")
        if action:
            qs = qs.filter(action__icontains=action)
        if actor:
            qs = qs.filter(actor_id=actor)
        return qs


class RetentionPolicySerializer(serializers.ModelSerializer):
    """Serialise a DataRetentionPolicy."""
    class Meta:
        model  = DataRetentionPolicy
        fields = [
            "id", "resource_type", "retention_days",
            "auto_purge", "updated_at", "updated_by",
        ]
        read_only_fields = ["id", "updated_at"]


class RetentionPolicyListView(generics.ListCreateAPIView):
    """
    GET  /api/v1/admin/retention-policies/   — List all policies.
    POST /api/v1/admin/retention-policies/   — Create a policy.
    """
    serializer_class   = RetentionPolicySerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]
    queryset           = DataRetentionPolicy.objects.all()

    def perform_create(self, serializer):
        serializer.save(updated_by=self.request.user)
