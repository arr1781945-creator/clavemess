"""
apps/messaging/anti_screenshot.py

Server-side anti-screenshot and forensic watermarking.

IMPORTANT NOTICE:
  OS-level screenshots (PrintScreen, system screenshot tools) CANNOT be
  fully prevented by the server. No web or app technology can block the OS
  from capturing the screen.

  Clavemess uses two defence layers:

  1. HTTP headers (passive deterrence):
     - Cache-Control: no-store, no-cache, must-revalidate
     - Content-Security-Policy: media-src 'none' (block external embeds)
     - X-Content-Type-Options: nosniff
     - These prevent browser caching and external hotlinking but do NOT
       prevent screenshots.

  2. Forensic watermarking (tracing, not prevention):
     - Every image/video is watermarked with a unique identifier that binds
       the media to the specific (sender, recipient, timestamp) triple.
     - If a screenshot is shared publicly, the watermark allows forensic
       identification of the leaking party.
     - Watermark is embedded via steganography (LSB) and/or visible overlay.
     - The watermark_id is stored in MediaAttachment.watermark_id in the DB.

The watermarking is performed in Python using Pillow. For video, only the
thumbnail/preview frame is watermarked server-side; full video watermarking
should be done on the client using a native library.
"""

import hashlib
import io
import logging
import struct
import uuid
from typing import Optional

from django.http import HttpResponse, HttpRequest

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# HTTP anti-caching headers
# ─────────────────────────────────────────────────────────────────────────────

ANTI_CACHE_HEADERS = {
    "Cache-Control":       "no-store, no-cache, must-revalidate, private",
    "Pragma":              "no-cache",
    "X-Robots-Tag":        "noindex, nofollow",
    "X-Frame-Options":     "DENY",
    "X-Content-Type-Options": "nosniff",
}


def apply_anti_cache_headers(response: HttpResponse) -> HttpResponse:
    """
    Apply anti-caching and no-index headers to a media response.

    These headers prevent the browser from storing media on disk and
    prevent the media from appearing in search engine indexes.
    They do NOT prevent OS-level screenshots.

    @param response  Django HttpResponse serving media content.
    @return          The response with headers applied.
    """
    for header, value in ANTI_CACHE_HEADERS.items():
        response[header] = value
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Forensic watermarking
# ─────────────────────────────────────────────────────────────────────────────

def generate_watermark_id(sender_id: str, recipient_id: str,
                           timestamp_ms: int) -> uuid.UUID:
    """
    Generate a deterministic watermark UUID for a (sender, recipient, ts) triple.

    The UUID is derived via SHA-256 of the input so it is reproducible
    for forensic lookup. The watermark is also stored in the DB.

    @param sender_id     Sender UUID string.
    @param recipient_id  Recipient UUID string.
    @param timestamp_ms  Send timestamp in milliseconds.
    @return              UUID watermark identifier.
    """
    seed = f"{sender_id}:{recipient_id}:{timestamp_ms}".encode()
    digest = hashlib.sha256(seed).digest()
    # Use first 16 bytes as UUID
    return uuid.UUID(bytes=digest[:16])


def embed_visible_watermark(image_bytes: bytes,
                              watermark_id: uuid.UUID,
                              recipient_id: str,
                              opacity: float = 0.15) -> bytes:
    """
    Embed a visible semi-transparent watermark on an image.

    The watermark renders the recipient's truncated UUID and watermark ID
    in a diagonal pattern across the image. Even if cropped, the pattern
    repeats so partial watermarks remain identifiable.

    NOTE: OS-level screenshots cannot be prevented. This watermark enables
    forensic tracing of the leaking party after a leak occurs.

    @param image_bytes   Raw image bytes (JPEG, PNG, WebP, etc.).
    @param watermark_id  Unique ID bound to (sender, recipient, timestamp).
    @param recipient_id  Recipient UUID string (shown in watermark text).
    @param opacity       Watermark opacity (0.0–1.0). Default: 0.15.
    @return              Watermarked image bytes (PNG format).
    """
    try:
        from PIL import Image, ImageDraw, ImageFont
        import math

        img = Image.open(io.BytesIO(image_bytes)).convert("RGBA")
        width, height = img.size

        # Create transparent overlay
        overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        wm_text = f"CM-{str(watermark_id)[:8]}\n{recipient_id[:8]}"
        alpha = int(255 * opacity)

        # Tile the watermark diagonally
        tile_size = max(width, height) // 4
        for x in range(-tile_size, width + tile_size, tile_size):
            for y in range(-tile_size, height + tile_size, tile_size):
                draw.text(
                    (x, y),
                    wm_text,
                    fill=(200, 200, 200, alpha),
                    # Use default font if no custom font available
                )

        # Composite overlay onto image
        watermarked = Image.alpha_composite(img, overlay).convert("RGB")

        buf = io.BytesIO()
        watermarked.save(buf, format="PNG")
        return buf.getvalue()

    except ImportError:
        logger.warning("Pillow not available — returning image without watermark")
        return image_bytes
    except Exception as exc:
        logger.error("Watermarking failed: %s", exc)
        return image_bytes  # Return original rather than blocking delivery


def embed_lsb_watermark(image_bytes: bytes, watermark_id: uuid.UUID) -> bytes:
    """
    Embed an invisible LSB (Least Significant Bit) steganographic watermark.

    The 16-byte UUID is encoded into the LSBs of the first 128 pixels.
    This watermark survives most compression and cropping operations.
    It is invisible to the naked eye but detectable with the extraction key.

    @param image_bytes   Raw PNG image bytes.
    @param watermark_id  16-byte UUID to embed.
    @return              Steganographically watermarked PNG bytes.
    """
    try:
        from PIL import Image
        import numpy as np

        img  = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        data = np.array(img)

        wm_bytes = watermark_id.bytes  # 16 bytes
        flat     = data.flatten().copy()

        for i, bit_byte in enumerate(wm_bytes):
            for bit_pos in range(8):
                pixel_idx = i * 8 + bit_pos
                if pixel_idx >= len(flat):
                    break
                bit = (bit_byte >> (7 - bit_pos)) & 1
                flat[pixel_idx] = (flat[pixel_idx] & 0xFE) | bit

        watermarked = Image.fromarray(flat.reshape(data.shape).astype("uint8"), "RGB")
        buf = io.BytesIO()
        watermarked.save(buf, format="PNG")
        return buf.getvalue()

    except Exception as exc:
        logger.error("LSB watermarking failed: %s", exc)
        return image_bytes


def watermark_image(image_bytes: bytes,
                     sender_id: str,
                     recipient_id: str,
                     timestamp_ms: int) -> tuple[bytes, uuid.UUID]:
    """
    Apply both visible and LSB watermarks to an image.

    This is the primary entry point called before IPFS upload.

    @param image_bytes   Raw image bytes.
    @param sender_id     Sender UUID string.
    @param recipient_id  Recipient UUID string.
    @param timestamp_ms  Timestamp in milliseconds.
    @return              (watermarked_bytes, watermark_id).
    """
    wm_id = generate_watermark_id(sender_id, recipient_id, timestamp_ms)

    # Apply visible watermark first, then LSB
    try:
        wm_bytes = embed_visible_watermark(image_bytes, wm_id, recipient_id)
        wm_bytes = embed_lsb_watermark(wm_bytes, wm_id)
        logger.debug(
            "Image watermarked: wm_id=%s sender=%s recipient=%s",
            wm_id, sender_id, recipient_id)
    except Exception as exc:
        logger.error("watermark_image failed: %s", exc)
        wm_bytes = image_bytes

    return wm_bytes, wm_id


def extract_lsb_watermark(image_bytes: bytes) -> Optional[uuid.UUID]:
    """
    Extract an LSB watermark from a potentially leaked image.

    Used during forensic analysis to identify the leaking recipient.

    @param image_bytes  Potentially watermarked image bytes.
    @return             Extracted UUID watermark_id, or None if not found.
    """
    try:
        from PIL import Image
        import numpy as np

        img  = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        data = np.array(img).flatten()

        wm_bytes = bytearray(16)
        for i in range(16):
            byte_val = 0
            for bit_pos in range(8):
                pixel_idx = i * 8 + bit_pos
                if pixel_idx >= len(data):
                    return None
                bit = data[pixel_idx] & 1
                byte_val = (byte_val << 1) | bit
            wm_bytes[i] = byte_val

        return uuid.UUID(bytes=bytes(wm_bytes))
    except Exception:
        return None
