from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

MAX_DOCUMENT_BYTES = 25 * 1024 * 1024
MAX_EXTRACTED_CHARS = 100_000
MAX_OFFICE_XML_BYTES = 4 * 1024 * 1024

TEXT_EXTENSIONS = {
    ".bat", ".c", ".cc", ".cfg", ".cmd", ".conf", ".cpp", ".cs", ".css",
    ".csv", ".go", ".h", ".htm", ".html", ".ini", ".java", ".js", ".json",
    ".jsx", ".kt", ".log", ".md", ".php", ".ps1", ".py", ".rb", ".rst",
    ".rs", ".scala", ".sh", ".sql", ".swift", ".text", ".ts", ".tsx",
    ".txt", ".vbe", ".vbs", ".xml", ".yaml", ".yml",
}
OFFICE_EXTENSIONS = {".docm", ".docx", ".pptm", ".pptx", ".xlsm", ".xlsx"}
PDF_EXTENSIONS = {".pdf"}


def supports_document_text(filename: str) -> bool:
    ext = Path(filename).suffix.lower()
    return ext in TEXT_EXTENSIONS | OFFICE_EXTENSIONS | PDF_EXTENSIONS


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            text = data.decode(encoding)
            if text and sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) > 0.85:
                return text
        except (UnicodeDecodeError, LookupError):
            continue
    return ""


def _office_xml_members(names: list[str], ext: str) -> list[str]:
    if ext in {".docx", ".docm"}:
        return [name for name in names if name == "word/document.xml"]
    if ext in {".pptx", ".pptm"}:
        return [
            name for name in names
            if re.fullmatch(r"ppt/(?:slides/slide\d+|notesSlides/notesSlide\d+)\.xml", name)
        ]
    return [
        name for name in names
        if name == "xl/sharedStrings.xml" or re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name)
    ]


def _extract_office_text(data: bytes, ext: str) -> str:
    parts: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > 200:
                return ""
            total_declared = 0
            selected = set(_office_xml_members([item.filename for item in infos], ext))
            for info in infos:
                if info.filename not in selected:
                    continue
                total_declared += info.file_size
                if info.file_size > MAX_OFFICE_XML_BYTES or total_declared > MAX_OFFICE_XML_BYTES:
                    break
                with archive.open(info) as member:
                    xml_bytes = member.read(MAX_OFFICE_XML_BYTES + 1)
                if len(xml_bytes) > MAX_OFFICE_XML_BYTES:
                    break
                root = ElementTree.fromstring(xml_bytes)
                text = " ".join(part.strip() for part in root.itertext() if part.strip())
                if text:
                    parts.append(text)
                if sum(map(len, parts)) >= MAX_EXTRACTED_CHARS:
                    break
    except (OSError, ValueError, zipfile.BadZipFile, ElementTree.ParseError, RuntimeError):
        return ""
    return "\n".join(parts)[:MAX_EXTRACTED_CHARS]


def extract_document_text(filename: str, data: bytes) -> tuple[str, str]:
    """Extract bounded local text from common source, Office Open XML, and PDF files."""
    ext = Path(filename).suffix.lower()
    if len(data) > MAX_DOCUMENT_BYTES:
        return "", "too-large"
    if ext in TEXT_EXTENSIONS:
        text = _decode_text(data[:MAX_EXTRACTED_CHARS * 4])
        return text[:MAX_EXTRACTED_CHARS], "text" if text else "unreadable"
    if ext in OFFICE_EXTENSIONS:
        text = _extract_office_text(data, ext)
        return text, "office-ooxml" if text else "unreadable"
    if ext in PDF_EXTENSIONS:
        try:
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data), strict=False)
            parts: list[str] = []
            for page in reader.pages[:20]:
                text = page.extract_text() or ""
                if text.strip():
                    parts.append(text[:5000])
                if sum(map(len, parts)) >= MAX_EXTRACTED_CHARS:
                    break
            text = "\n".join(parts)[:MAX_EXTRACTED_CHARS]
            return text, "pdf" if text else "pdf-no-text"
        except Exception as exc:
            return "", f"pdf-unavailable:{type(exc).__name__}"
    return "", "unsupported"


def select_representative_context(text: str, max_chars: int = 8000) -> str:
    """Keep document-wide context and passages around suspicious terms within a strict budget."""
    normalized = "\n".join(line.strip() for line in text.replace("\r", "\n").splitlines() if line.strip())
    if len(normalized) <= max_chars:
        return normalized
    separator = "\n[…文件內容節錄…]\n"
    window_count = 9
    window_size = max(300, (max_chars - (window_count - 1) * len(separator)) // window_count)
    last_start = max(0, len(normalized) - window_size)
    starts = [
        round(last_start * index / (window_count - 1))
        for index in range(window_count)
    ]
    chunks = [normalized[start:start + window_size] for start in starts]
    return separator.join(chunks)[:max_chars]
