"""
apps/api/urls.py

Unified REST API URL configuration for Clavemess.
All routes are mounted under /api/v1/ in clavemess/urls.py.

Authentication:
  POST /api/v1/auth/token/           — Obtain JWT pair (email+password)
  POST /api/v1/auth/token/refresh/   — Refresh access token
  POST /api/v1/auth/token/verify/    — Verify token validity

Users:
  POST   /api/v1/users/register/             — Create account
  GET    /api/v1/users/me/                   — Get profile
  PATCH  /api/v1/users/me/                   — Update profile
  POST   /api/v1/users/change-password/      — Change password
  GET    /api/v1/users/<id>/public-key/      — Get user's PQC public keys
  GET    /api/v1/users/mfa/credentials/      — List FIDO2 credentials
  DELETE /api/v1/users/mfa/credentials/<id>/ — Remove credential
  GET    /api/v1/users/mfa/register/begin/   — FIDO2 registration begin
  POST   /api/v1/users/mfa/register/complete/— FIDO2 registration complete
  POST   /api/v1/users/mfa/authenticate/begin/ — FIDO2 auth begin
  POST   /api/v1/users/mfa/authenticate/complete/ — FIDO2 auth complete
  POST   /api/v1/users/gdpr/export/          — GDPR data export
  POST   /api/v1/users/gdpr/erasure/         — GDPR right to erasure

Messaging:
  GET    /api/v1/channels/                   — List channels
  POST   /api/v1/channels/                   — Create group channel
  POST   /api/v1/channels/dm/                — Open/create DM channel
  GET    /api/v1/channels/<id>/messages/     — Message history
  GET    /api/v1/channels/<id>/members/      — Channel members + public keys
  DELETE /api/v1/messages/<id>/              — Soft-delete message

Media:
  POST   /api/v1/media/upload/               — Upload encrypted media to IPFS
  GET    /api/v1/media/<cid>/                — Download encrypted media blob

Admin:
  GET    /api/v1/admin/fraud/events/         — List fraud events
  GET    /api/v1/admin/fraud/events/<id>/    — Fraud event detail
  POST   /api/v1/admin/fraud/events/<id>/resolve/ — Resolve fraud event
  POST   /api/v1/admin/users/<id>/block/     — Block a user
  GET    /api/v1/admin/audit-log/            — Audit log
  GET/POST /api/v1/admin/retention-policies/ — Data retention policies
"""

from django.urls import path, include
from rest_framework_simplejwt.views import TokenRefreshView, TokenVerifyView

from apps.users.oauth import ClavemessTokenObtainPairView
from apps.users.views import (
    RegisterView, ProfileView, ChangePasswordView,
    PublicKeyView, FIDO2CredentialListView, FIDO2CredentialDeleteView,
    GDPRDataExportView, GDPRErasureView,
)
from apps.users.fido2_auth import (
    FIDO2RegisterBeginView, FIDO2RegisterCompleteView,
    FIDO2AuthBeginView, FIDO2AuthCompleteView,
)
from apps.messaging.views import (
    ChannelListCreateView, DirectMessageView,
    MessageHistoryView, MessageDeleteView, ChannelMembersView,
)
from apps.anti_fraud.views import (
    FraudEventListView, FraudEventDetailView,
    FraudEventResolveView, BlockUserView,
)
from apps.compliance.views import AuditLogListView, RetentionPolicyListView
from apps.api.media_views import MediaUploadView, MediaDownloadView

# ── Authentication ────────────────────────────────────────────────────────────
auth_patterns = [
    path("token/",         ClavemessTokenObtainPairView.as_view(), name="token_obtain"),
    path("token/refresh/", TokenRefreshView.as_view(),             name="token_refresh"),
    path("token/verify/",  TokenVerifyView.as_view(),              name="token_verify"),
]

# ── Users ─────────────────────────────────────────────────────────────────────
user_patterns = [
    path("register/",              RegisterView.as_view(),            name="user_register"),
    path("me/",                    ProfileView.as_view(),             name="user_profile"),
    path("change-password/",       ChangePasswordView.as_view(),      name="change_password"),
    path("<uuid:user_id>/public-key/", PublicKeyView.as_view(),       name="user_public_key"),
    # FIDO2
    path("mfa/credentials/",
         FIDO2CredentialListView.as_view(),    name="mfa_credential_list"),
    path("mfa/credentials/<uuid:pk>/",
         FIDO2CredentialDeleteView.as_view(),  name="mfa_credential_delete"),
    path("mfa/register/begin/",
         FIDO2RegisterBeginView.as_view(),     name="fido2_register_begin"),
    path("mfa/register/complete/",
         FIDO2RegisterCompleteView.as_view(),  name="fido2_register_complete"),
    path("mfa/authenticate/begin/",
         FIDO2AuthBeginView.as_view(),         name="fido2_auth_begin"),
    path("mfa/authenticate/complete/",
         FIDO2AuthCompleteView.as_view(),      name="fido2_auth_complete"),
    # GDPR
    path("gdpr/export/",  GDPRDataExportView.as_view(), name="gdpr_export"),
    path("gdpr/erasure/", GDPRErasureView.as_view(),    name="gdpr_erasure"),
]

# ── Messaging ─────────────────────────────────────────────────────────────────
channel_patterns = [
    path("",                          ChannelListCreateView.as_view(), name="channel_list"),
    path("dm/",                       DirectMessageView.as_view(),     name="channel_dm"),
    path("<uuid:channel_id>/messages/", MessageHistoryView.as_view(),  name="message_history"),
    path("<uuid:channel_id>/members/",  ChannelMembersView.as_view(),  name="channel_members"),
]

message_patterns = [
    path("<uuid:message_id>/", MessageDeleteView.as_view(), name="message_delete"),
]

# ── Media ─────────────────────────────────────────────────────────────────────
media_patterns = [
    path("upload/",    MediaUploadView.as_view(),   name="media_upload"),
    path("<str:cid>/", MediaDownloadView.as_view(), name="media_download"),
]

# ── Admin ─────────────────────────────────────────────────────────────────────
admin_patterns = [
    path("fraud/events/",
         FraudEventListView.as_view(),    name="fraud_event_list"),
    path("fraud/events/<uuid:event_id>/",
         FraudEventDetailView.as_view(),  name="fraud_event_detail"),
    path("fraud/events/<uuid:event_id>/resolve/",
         FraudEventResolveView.as_view(), name="fraud_event_resolve"),
    path("users/<uuid:user_id>/block/",
         BlockUserView.as_view(),         name="user_block"),
    path("audit-log/",
         AuditLogListView.as_view(),      name="audit_log"),
    path("retention-policies/",
         RetentionPolicyListView.as_view(), name="retention_policies"),
]

# ── Master URL conf ───────────────────────────────────────────────────────────
urlpatterns = [
    path("auth/",     include(auth_patterns)),
    path("users/",    include(user_patterns)),
    path("channels/", include(channel_patterns)),
    path("messages/", include(message_patterns)),
    path("media/",    include(media_patterns)),
    path("admin/",    include(admin_patterns)),
]
