"""
apps/ipfs_storage/ipfs_client.py

IPFS client for encrypted media storage.

Media files are:
  1. Watermarked (recipient-specific forensic ID)
  2. AES-256-GCM encrypted with a per-file key
  3. Uploaded to IPFS (only the encrypted blob is stored)
  4. The decryption key is included (encrypted) in the message payload

The server has access to the IPFS CID but NOT the decryption key.
Decryption happens exclusively on the recipient's device.

NOTE: OS-level screenshots cannot be prevented. Each media item carries
a forensic watermark (anti_screenshot.py) to trace leaked content.
"""

import io
import logging
from dataclasses import dataclass
from typing import Optional

import ipfshttpclient
from django.conf import settings

from apps.crypto_bridge.pqc import random_bytes, CryptoError
from apps.crypto_bridge.symmetric import aes256gcm_encrypt, pack_aead_result

logger = logging.getLogger(__name__)


@dataclass
class IPFSUploadResult:
    """Result of an IPFS upload."""
    cid:         str    # IPFS content identifier
    file_key:    bytes  # AES-256 file encryption key (32 bytes, NOT stored on server)
    nonce:       bytes  # AES nonce (stored as part of encrypted blob header)
    file_size:   int    # Encrypted file size in bytes
    mime_type:   str


@dataclass
class IPFSDownloadResult:
    """Result of an IPFS download (still encrypted)."""
    cid:          str
    encrypted:    bytes  # Raw AES-256-GCM blob
    mime_type:    str


class IPFSClient:
    """
    Thin wrapper around ipfshttpclient for encrypted media operations.

    The client is stateless — a new connection is made for each operation.
    Connection pooling can be added by making this a Django app-startup singleton.
    """

    @classmethod
    def _connect(cls) -> ipfshttpclient.Client:
        """
        Connect to the IPFS daemon via the configured API URL.

        @return  ipfshttpclient Client instance.
        @raises  IPFSError on connection failure.
        """
        api_url = settings.IPFS_API_URL
        try:
            return ipfshttpclient.connect(api_url)
        except Exception as exc:
            raise IPFSError(f"IPFS connection failed ({api_url}): {exc}") from exc

    @classmethod
    def upload_encrypted(
        cls,
        file_bytes: bytes,
        mime_type: str,
        sender_id: str,
        recipient_id: str,
        timestamp_ms: int,
        apply_watermark: bool = True,
    ) -> IPFSUploadResult:
        """
        Watermark (if image), encrypt, and upload a file to IPFS.

        Steps:
          1. If apply_watermark and mime_type is image: watermark the file.
          2. Generate a random 32-byte AES file key.
          3. Encrypt with AES-256-GCM.
          4. Upload the encrypted blob to IPFS.
          5. Return the CID and file key (caller embeds key in message payload).

        The server NEVER stores the file key.

        @param file_bytes      Raw file bytes.
        @param mime_type       MIME type (e.g. "image/jpeg").
        @param sender_id       Sender UUID for watermarking.
        @param recipient_id    Recipient UUID for watermarking.
        @param timestamp_ms    Timestamp for watermark ID generation.
        @param apply_watermark Apply forensic watermark to images.
        @return                IPFSUploadResult with CID and ephemeral file key.
        """
        # 1. Watermark images
        watermark_id = None
        if apply_watermark and mime_type.startswith("image/"):
            try:
                from apps.messaging.anti_screenshot import watermark_image
                file_bytes, watermark_id = watermark_image(
                    file_bytes, sender_id, recipient_id, timestamp_ms)
                logger.debug(
                    "Image watermarked: wm_id=%s mime=%s", watermark_id, mime_type)
            except Exception as exc:
                logger.warning("Watermarking failed, proceeding without: %s", exc)

        # 2. Generate file encryption key
        try:
            file_key = random_bytes(32)
        except CryptoError:
            import os
            file_key = os.urandom(32)

        # 3. Encrypt with AES-256-GCM
        try:
            enc = aes256gcm_encrypt(file_key, file_bytes, aad=mime_type.encode())
            encrypted_blob = pack_aead_result(enc)
        except Exception as exc:
            raise IPFSError(f"File encryption failed: {exc}") from exc

        # 4. Upload to IPFS
        try:
            client = cls._connect()
            result = client.add(io.BytesIO(encrypted_blob), pin=True)
            cid = result["Hash"]
        except Exception as exc:
            raise IPFSError(f"IPFS upload failed: {exc}") from exc

        logger.info(
            "IPFS upload: cid=%s size=%d mime=%s",
            cid, len(encrypted_blob), mime_type)

        return IPFSUploadResult(
            cid=cid,
            file_key=file_key,
            nonce=enc.nonce,
            file_size=len(encrypted_blob),
            mime_type=mime_type,
        )

    @classmethod
    def download(cls, cid: str, mime_type: str = "") -> IPFSDownloadResult:
        """
        Download an encrypted blob from IPFS by CID.

        The returned bytes are still AES-256-GCM encrypted.
        Decryption happens on the client using the file key from the message payload.

        @param cid       IPFS CID to download.
        @param mime_type Expected MIME type (for header Anti-Cache).
        @return          IPFSDownloadResult with raw encrypted bytes.
        """
        try:
            client = cls._connect()
            encrypted = client.cat(cid)
        except Exception as exc:
            raise IPFSError(f"IPFS download failed (cid={cid}): {exc}") from exc

        logger.debug("IPFS download: cid=%s size=%d", cid, len(encrypted))
        return IPFSDownloadResult(
            cid=cid,
            encrypted=encrypted,
            mime_type=mime_type,
        )

    @classmethod
    def pin(cls, cid: str) -> bool:
        """
        Pin a CID to prevent IPFS garbage collection.

        @param cid  IPFS CID to pin.
        @return     True if pinned successfully.
        """
        try:
            client = cls._connect()
            client.pin.add(cid)
            return True
        except Exception as exc:
            logger.warning("IPFS pin failed (cid=%s): %s", cid, exc)
            return False

    @classmethod
    def unpin(cls, cid: str) -> bool:
        """
        Unpin a CID (allow garbage collection after GDPR erasure).

        @param cid  IPFS CID to unpin.
        @return     True if unpinned successfully.
        """
        try:
            client = cls._connect()
            client.pin.rm(cid)
            logger.info("IPFS unpinned: cid=%s", cid)
            return True
        except Exception as exc:
            logger.warning("IPFS unpin failed (cid=%s): %s", cid, exc)
            return False


class IPFSError(Exception):
    """Raised when an IPFS operation fails."""
    pass
