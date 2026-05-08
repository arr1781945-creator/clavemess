"""
apps/api/media_views.py

REST API views for encrypted media upload and download via IPFS.

Upload flow:
  1. Client POSTs raw (unencrypted) file bytes + metadata.
  2. Server watermarks (if image) + encrypts with AES-256-GCM.
  3. Server uploads encrypted blob to IPFS, returns CID.
  4. Client includes CID + file_key (encrypted to recipient) in message payload.

Download flow:
  1. Client GETs /api/v1/media/<cid>/
  2. Server fetches encrypted blob from IPFS.
  3. Server returns the blob with anti-cache headers.
  4. Client decrypts using file_key from the message payload.

The server NEVER stores the file decryption key.
"""

import logging
import time
from django.http import HttpResponse
from rest_framework import permissions, status
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.ipfs_storage.ipfs_client import IPFSClient, IPFSError
from apps.messaging.anti_screenshot import apply_anti_cache_headers
from apps.messaging.models import MediaAttachment
from apps.users.rbac import IsNotBlocked, CanSendMediaMessages
from apps.compliance.models import AuditLog

logger = logging.getLogger(__name__)

# Maximum upload size: 50 MB
MAX_UPLOAD_BYTES = 50 * 1024 * 1024

ALLOWED_MIME_TYPES = {
    "image/jpeg", "image/png", "image/gif", "image/webp",
    "video/mp4", "video/webm",
    "audio/mpeg", "audio/ogg", "audio/wav",
    "application/pdf",
    "application/zip",
    "application/octet-stream",
}


class MediaUploadView(APIView):
    """
    POST /api/v1/media/upload/

    Upload an encrypted media file to IPFS.

    Multipart form fields:
      file         — Raw file bytes (will be encrypted server-side)
      recipient_id — Recipient UUID (used for watermark binding)
      channel_id   — Channel UUID (for audit log)

    Returns:
      {
        "cid": "<ipfs_cid>",
        "watermark_id": "<uuid>",
        "mime_type": "<mime>",
        "file_size": <bytes>,
        "note": "File encrypted. Decryption key is NOT stored by the server."
      }

    NOTE: The file_key (AES-256 encryption key) is returned in the response
    ONLY during the upload request. It must be immediately encrypted to the
    recipient's KEM public key and included in the message payload.
    The server discards the key after responding — it is NEVER stored.
    """

    permission_classes = [
        permissions.IsAuthenticated, IsNotBlocked, CanSendMediaMessages]
    parser_classes     = [MultiPartParser, FormParser]

    def post(self, request: Request) -> Response:
        if "file" not in request.FILES:
            return Response(
                {"detail": "No file provided."},
                status=status.HTTP_400_BAD_REQUEST)

        file_obj    = request.FILES["file"]
        recipient_id = request.data.get("recipient_id", "")
        channel_id   = request.data.get("channel_id", "")

        # Validate size
        if file_obj.size > MAX_UPLOAD_BYTES:
            return Response(
                {"detail": f"File too large (max {MAX_UPLOAD_BYTES // 1024 // 1024} MB)."},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)

        # Validate MIME type
        mime_type = file_obj.content_type or "application/octet-stream"
        if mime_type not in ALLOWED_MIME_TYPES:
            return Response(
                {"detail": f"MIME type not allowed: {mime_type}"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)

        file_bytes   = file_obj.read()
        timestamp_ms = int(time.time() * 1000)

        try:
            result = IPFSClient.upload_encrypted(
                file_bytes=file_bytes,
                mime_type=mime_type,
                sender_id=str(request.user.id),
                recipient_id=recipient_id or str(request.user.id),
                timestamp_ms=timestamp_ms,
                apply_watermark=mime_type.startswith("image/"),
            )
        except IPFSError as exc:
            logger.error("IPFS upload failed for user %s: %s", request.user.id, exc)
            return Response(
                {"detail": "File upload failed. Please try again."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE)

        # Store attachment metadata (NOT the file key)
        attachment = MediaAttachment.objects.create(
            uploader=request.user,
            ipfs_cid=result.cid,
            filename=file_obj.name or "",
            mime_type=mime_type,
            file_size=result.file_size,
        )

        AuditLog.log(
            actor=request.user, action="media.upload",
            resource_type="media_attachment", resource_id=str(attachment.id),
            metadata={"cid": result.cid, "mime_type": mime_type,
                      "size": result.file_size})

        return Response({
            "cid":           result.cid,
            "attachment_id": str(attachment.id),
            "watermark_id":  str(attachment.watermark_id),
            "mime_type":     mime_type,
            "file_size":     result.file_size,
            # The file_key is returned ONCE — client must encrypt to recipient immediately
            "file_key_b64":  __import__("base64").urlsafe_b64encode(
                result.file_key).decode(),
            "nonce_b64":     __import__("base64").urlsafe_b64encode(
                result.nonce).decode(),
            "note": (
                "The file_key is NOT stored by the server. "
                "Encrypt it immediately to the recipient's KEM public key "
                "and include it in the message payload."
            ),
        }, status=status.HTTP_201_CREATED)


class MediaDownloadView(APIView):
    """
    GET /api/v1/media/<cid>/

    Download an encrypted media blob from IPFS by CID.

    The returned bytes are AES-256-GCM encrypted. The client must have
    the file_key (from the message payload) to decrypt.

    Anti-screenshot headers are applied:
      Cache-Control: no-store, no-cache, must-revalidate, private
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY

    NOTE: These headers prevent browser caching but do NOT prevent
    OS-level screenshots. Forensic watermarks enable post-hoc leak tracing.
    """

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request: Request, cid: str) -> Response:
        # Verify CID exists in our DB (prevent arbitrary IPFS access)
        if not MediaAttachment.objects.filter(ipfs_cid=cid).exists():
            return Response({"detail": "Media not found."}, status=404)

        try:
            attachment = MediaAttachment.objects.get(ipfs_cid=cid)
            result = IPFSClient.download(cid, attachment.mime_type)
        except IPFSError as exc:
            logger.error("IPFS download failed (cid=%s): %s", cid, exc)
            return Response(
                {"detail": "Media unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except MediaAttachment.DoesNotExist:
            return Response({"detail": "Media not found."}, status=404)

        response = HttpResponse(
            content=result.encrypted,
            content_type="application/octet-stream",
        )
        response["Content-Disposition"] = f'attachment; filename="{cid}.enc"'
        response = apply_anti_cache_headers(response)

        AuditLog.log(
            actor=request.user, action="media.download",
            resource_type="media_attachment", resource_id=cid)

        return response
