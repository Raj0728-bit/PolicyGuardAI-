import io
import re
import csv
import json
import pymupdf
from docx import Document
from openpyxl import load_workbook
from pptx import Presentation
from bs4 import BeautifulSoup
from PIL import Image
import pytesseract

from app.security import validate_file_signature

SUPPORTED_EXTENSIONS = {
    "pdf", "docx", "txt", "md", "csv", "xlsx",
    "pptx", "html", "htm", "json", "xml", "yaml",
    "yml", "log", "rtf", "png", "jpg", "jpeg", "webp",
}


def _run_ocr(img: Image.Image) -> str:
    try:
        return pytesseract.image_to_string(img)
    except pytesseract.TesseractNotFoundError as exc:
        raise ValueError(
            "OCR requires the Tesseract binary on your system PATH. "
            "Upload a text-based document or install Tesseract OCR."
        ) from exc


def _strip_rtf(raw_rtf: str) -> str:
    cleaned = re.sub(r"\\'[0-9a-fA-F]{2}", " ", raw_rtf)
    cleaned = re.sub(r"\\[a-zA-Z]+-?\d* ?", " ", cleaned)
    cleaned = re.sub(r"[{}]", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_document_data(filename: str, content: bytes) -> dict:
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file format: .{ext or 'unknown'}")

    validate_file_signature(ext, content)
    page_count = 1
    text = ""

    if ext == "pdf":
        with pymupdf.open(stream=content, filetype="pdf") as doc:
            page_count = max(1, len(doc))
            pages = [page.get_text("text") for page in doc]
            text = "\n".join(pages).strip()
            if not text:
                ocr_pages = []
                for page in doc:
                    pix = page.get_pixmap(dpi=200)
                    img = Image.open(io.BytesIO(pix.tobytes("png")))
                    ocr_pages.append(_run_ocr(img))
                text = "\n".join(ocr_pages).strip()

    elif ext == "docx":
        doc = Document(io.BytesIO(content))
        parts = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                cells = [c.text.strip() for c in row.cells if c.text.strip()]
                if cells:
                    parts.append(" | ".join(cells))
        text = "\n".join(parts)
        page_count = max(1, len(parts) // 35)

    elif ext in {"txt", "md", "yaml", "yml", "log"}:
        text = content.decode("utf-8", errors="ignore")
        page_count = max(1, len(text.splitlines()) // 45)

    elif ext == "rtf":
        text = _strip_rtf(content.decode("utf-8", errors="ignore"))

    elif ext == "csv":
        decoded = content.decode("utf-8", errors="ignore")
        reader = csv.reader(io.StringIO(decoded))
        lines = [" | ".join(row) for row in reader if any(cell.strip() for cell in row)]
        text = "\n".join(lines)

    elif ext == "xlsx":
        wb = load_workbook(io.BytesIO(content), data_only=True)
        lines = []
        page_count = max(1, len(wb.sheetnames))
        for sheet in wb.sheetnames:
            ws = wb[sheet]
            lines.append(f"--- Sheet: {sheet} ---")
            for row in ws.iter_rows(values_only=True):
                vals = [str(v) for v in row if v is not None]
                if vals:
                    lines.append(" | ".join(vals))
        text = "\n".join(lines)

    elif ext == "pptx":
        prs = Presentation(io.BytesIO(content))
        slides_text = []
        page_count = max(1, len(prs.slides))
        for idx, slide in enumerate(prs.slides, start=1):
            items = [
                shape.text.strip()
                for shape in slide.shapes
                if hasattr(shape, "text") and shape.text.strip()
            ]
            if items:
                slides_text.append(f"[Slide {idx}]\n" + "\n".join(items))
        text = "\n\n".join(slides_text)

    elif ext in {"html", "htm", "xml"}:
        soup = BeautifulSoup(content, "html.parser")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        text = soup.get_text(separator="\n", strip=True)

    elif ext == "json":
        try:
            parsed = json.loads(content.decode("utf-8", errors="ignore"))
            text = json.dumps(parsed, indent=2)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON document: {exc}") from exc

    elif ext in {"png", "jpg", "jpeg", "webp"}:
        img = Image.open(io.BytesIO(content))
        text = _run_ocr(img).strip()

    else:
        raise ValueError(f"Could not parse file: {filename}")

    word_count = len(re.findall(r"\S+", text))
    return {
        "text": text,
        "ext": ext,
        "page_count": page_count,
        "word_count": word_count,
    }


def extract_text_from_bytes(filename: str, content: bytes) -> tuple[str, str]:
    data = extract_document_data(filename, content)
    return data["text"], data["ext"]
