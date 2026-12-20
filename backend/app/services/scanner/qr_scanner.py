from __future__ import annotations

from pathlib import Path

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif"}


def extract_qr_urls_from_bytes(filename: str, data: bytes) -> list[str]:
    """Decode QR code payloads from image bytes if OpenCV is available (graceful no-op otherwise)."""
    if Path(filename.lower()).suffix not in IMAGE_EXTENSIONS:
        return []
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore

        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            return []
        detector = cv2.QRCodeDetector()
        text, _, _ = detector.detectAndDecode(img)
        if text and ("http://" in text.lower() or "https://" in text.lower() or "." in text):
            return [text.strip()]
    except Exception:
        pass
    return []
