from __future__ import annotations

from pathlib import Path

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif", ".tif", ".tiff"}


def is_image_filename(filename: str) -> bool:
    return Path(filename).suffix.lower() in IMAGE_EXTENSIONS


def extract_text_from_image(filename: str, data: bytes) -> dict[str, object]:
    """Extract visible text with optional Tesseract OCR; failures remain a harmless no-op."""
    result: dict[str, object] = {
        "available": False,
        "engine": "unavailable",
        "text": "",
        "char_count": 0,
    }
    if not is_image_filename(filename):
        return result

    try:
        import pytesseract
        from PIL import Image
        import io

        image = Image.open(io.BytesIO(data))
        image.load()
        text = ""
        engine = "tesseract"
        try:
            text = pytesseract.image_to_string(image, lang="chi_tra+eng", config="--psm 6")
            engine = "tesseract-zh-en"
        except Exception:
            text = pytesseract.image_to_string(image, lang="eng", config="--psm 6")
            engine = "tesseract-en"

        cleaned = " ".join(text.replace("\r", "\n").split())
        result = {
            "available": bool(cleaned),
            "engine": engine if cleaned else "tesseract-no-text",
            "text": cleaned[:12_000],
            "char_count": len(cleaned),
        }
    except Exception as exc:
        result["engine"] = type(exc).__name__
    return result
