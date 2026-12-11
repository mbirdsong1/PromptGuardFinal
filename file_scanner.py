"""Extract bounded text from supported document and image uploads."""
import io
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass

import pymupdf as fitz
import pytesseract
from docx import Document
from docx.opc.exceptions import PackageNotFoundError
from docx.oxml.exceptions import InvalidXmlError
from PIL import Image, UnidentifiedImageError

import config

TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".html", ".xml"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}
MAX_PDF_PAGES = 20
MAX_IMAGE_PIXELS = 20_000_000
MAX_DOCX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_DOCX_ARCHIVE_FILES = 2_000
MAX_DOCX_IMAGES = 20
MAX_PDF_OBJECTS = 20_000
MAX_IMAGE_TEXT_BYTES = 16_000
MAX_LSB_SAMPLES = 10_000


class FileScanError(ValueError):
    """The uploaded file is invalid, unsupported, or has no readable text."""


class OCRUnavailable(RuntimeError):
    """The required local OCR engine is not installed or could not run."""


@dataclass(frozen=True)
class FileFinding:
    category: str
    score: int
    detail: str


@dataclass(frozen=True)
class FileScanResult:
    text: str
    findings: tuple[FileFinding, ...]


class _TextCollector:
    def __init__(self):
        self.parts = []
        self.length = 0

    def add(self, text):
        text = text.strip()
        if not text:
            return
        extra_length = len(text) + (2 if self.parts else 0)
        if self.length + extra_length > config.MAX_DOCUMENT_CHARS:
            raise FileScanError(
                f"Extracted text exceeds the {config.MAX_DOCUMENT_CHARS}-character scan limit."
            )
        self.parts.append(text)
        self.length += extra_length

    def result(self):
        return "\n\n".join(self.parts)


def _entropy(values):
    counts = Counter(values)
    total = len(values)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _image_trailing_data_start(data, image_format):
    if image_format == "PNG" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        offset = 8
        while offset + 12 <= len(data):
            chunk_length = int.from_bytes(data[offset:offset + 4], "big")
            chunk_end = offset + 12 + chunk_length
            if chunk_end > len(data):
                return None
            if data[offset + 4:offset + 8] == b"IEND":
                return chunk_end
            offset = chunk_end
    elif image_format == "JPEG":
        end_marker = data.rfind(b"\xff\xd9")
        if end_marker >= 0:
            return end_marker + 2
    elif image_format == "WEBP" and data.startswith(b"RIFF") and len(data) >= 12:
        return int.from_bytes(data[4:8], "little") + 8
    elif image_format == "BMP" and len(data) >= 6:
        declared_size = int.from_bytes(data[2:6], "little")
        if declared_size:
            return declared_size
    return None


def _readable_payload(data):
    sample = data[:MAX_IMAGE_TEXT_BYTES]
    try:
        text = sample.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        return ""
    if len(text) < 8:
        return ""
    readable = sum(char.isprintable() or char.isspace() for char in text)
    return text if readable / len(text) >= 0.85 else ""


def _inspect_image(image, data, findings):
    trailing_start = _image_trailing_data_start(data, image.format)
    recovered_text = ""
    if trailing_start is not None and 0 <= trailing_start < len(data):
        trailing_data = data[trailing_start:]
        findings.append(FileFinding(
            "image_trailing_data", 45,
            f"Image contains {len(trailing_data)} bytes after its declared end.",
        ))
        recovered_text = _readable_payload(trailing_data)

    if image.width * image.height < 4_096:
        return recovered_text
    pixels = image.convert("RGB").getdata()
    step = max(1, (image.width * image.height) // MAX_LSB_SAMPLES)
    lsb_values = []
    upper_values = []
    for index in range(0, image.width * image.height, step):
        for channel in pixels[index]:
            lsb_values.append(channel & 1)
            upper_values.append(channel >> 1)
    if (_entropy(lsb_values) >= 0.999 and _entropy(upper_values) <= 1.5):
        findings.append(FileFinding(
            "possible_steganography", 0,
            "Image least-significant bits look unusually random for its low-variation pixels; "
            "this is a low-confidence signal, not proof of hidden content.",
        ))
    return recovered_text


def _ocr_image(data, findings=None):
    try:
        with Image.open(io.BytesIO(data)) as image:
            image.load()
            if image.width * image.height > MAX_IMAGE_PIXELS:
                raise FileScanError("Image dimensions exceed the supported limit.")
            recovered_text = _inspect_image(image, data, findings) if findings is not None else ""
            visible_text = pytesseract.image_to_string(image.convert("RGB"), timeout=15).strip()
            if recovered_text:
                return "\n\n".join(filter(None, (
                    visible_text, "[Text recovered after image data]", recovered_text,
                )))
            return visible_text
    except pytesseract.TesseractNotFoundError as exc:
        raise OCRUnavailable(
            "Image OCR requires Tesseract. Install Tesseract OCR and make it available on PATH."
        ) from exc
    except pytesseract.TesseractError as exc:
        raise OCRUnavailable("Tesseract OCR could not process this image.") from exc
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, RuntimeError) as exc:
        raise FileScanError(f"Could not read the image: {exc}") from exc


def _inspect_image_data(data, findings):
    try:
        with Image.open(io.BytesIO(data)) as image:
            image.load()
            if image.width * image.height > MAX_IMAGE_PIXELS:
                findings.append(FileFinding(
                    "pdf_image_uninspected", 0,
                    "An embedded PDF image exceeds the limit for image anomaly checks.",
                ))
                return ""
            return _inspect_image(image, data, findings)
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, RuntimeError):
        findings.append(FileFinding(
            "pdf_image_uninspected", 0,
            "An embedded PDF image could not be checked for hidden image data.",
        ))
        return ""


def _inspect_pdf(document, findings):
    if document.xref_length() > MAX_PDF_OBJECTS:
        raise FileScanError(f"PDFs are limited to {MAX_PDF_OBJECTS} internal objects.")
    has_active_content = False
    for xref in range(1, document.xref_length()):
        try:
            obj = document.xref_object(xref, compressed=False)
        except (RuntimeError, ValueError) as exc:
            raise FileScanError("A PDF object could not be inspected.") from exc
        if re.search(r"/(?:JavaScript|JS|Launch|OpenAction|AA|RichMedia)\b", obj, re.I):
            has_active_content = True
            break
    if has_active_content:
        findings.append(FileFinding(
            "pdf_active_content", 60,
            "PDF contains a JavaScript, launch, automatic-action, or rich-media entry.",
        ))
    try:
        embedded_count = document.embfile_count()
    except (RuntimeError, ValueError) as exc:
        raise FileScanError("PDF attachments could not be inspected.") from exc
    if embedded_count:
        findings.append(FileFinding(
            "pdf_embedded_files", 45,
            f"PDF contains {embedded_count} embedded file(s) that are not scanned as document text.",
        ))


def _extract_pdf(data, findings):
    collector = _TextCollector()
    try:
        document = fitz.open(stream=data, filetype="pdf")
    except (fitz.FileDataError, RuntimeError) as exc:
        raise FileScanError("The PDF is invalid or could not be opened.") from exc

    with document:
        if document.needs_pass:
            raise FileScanError("Password-protected PDFs are not supported.")
        if document.page_count > MAX_PDF_PAGES:
            raise FileScanError(f"PDFs are limited to {MAX_PDF_PAGES} pages.")
        _inspect_pdf(document, findings)
        for page in document:
            text = page.get_text("text").strip()
            has_native_text = bool(text)
            images = page.get_images(full=True)
            if not text:
                image = page.get_pixmap(matrix=fitz.Matrix(2, 2), alpha=False).tobytes("png")
                text = _ocr_image(image)
            collector.add(text)
            if images:
                for image_info in images:
                    try:
                        image = document.extract_image(image_info[0])["image"]
                    except (KeyError, RuntimeError) as exc:
                        raise FileScanError("An embedded PDF image could not be read.") from exc
                    if has_native_text:
                        collector.add(_ocr_image(image, findings))
                    else:
                        recovered_text = _inspect_image_data(image, findings)
                        if recovered_text:
                            collector.add(recovered_text)
    return collector.result()


def _table_text(table):
    parts = []
    for row in table.rows:
        for cell in row.cells:
            parts.extend(paragraph.text for paragraph in cell.paragraphs)
            parts.extend(_table_text(nested) for nested in cell.tables)
    return "\n".join(parts)


def _check_docx_archive(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > MAX_DOCX_ARCHIVE_FILES:
                raise FileScanError("The DOCX contains too many internal files.")
            if sum(member.file_size for member in members) > MAX_DOCX_ARCHIVE_BYTES:
                raise FileScanError("The DOCX expands beyond the supported size limit.")
            if "word/document.xml" not in archive.namelist():
                raise FileScanError("The uploaded file is not a valid DOCX document.")
            return [member.filename for member in members]
    except zipfile.BadZipFile as exc:
        raise FileScanError("The uploaded file is not a valid DOCX document.") from exc


def _table_paragraphs(table):
    for row in table.rows:
        for cell in row.cells:
            yield from cell.paragraphs
            for nested in cell.tables:
                yield from _table_paragraphs(nested)


def _document_paragraphs(document):
    yield from document.paragraphs
    for table in document.tables:
        yield from _table_paragraphs(table)
    for section in document.sections:
        for part in (section.header, section.footer):
            yield from part.paragraphs
            for table in part.tables:
                yield from _table_paragraphs(table)


def _extract_docx(data, findings):
    archive_members = _check_docx_archive(data)
    try:
        document = Document(io.BytesIO(data))
    except (PackageNotFoundError, InvalidXmlError, ValueError, OSError) as exc:
        raise FileScanError("The DOCX document could not be read.") from exc

    collector = _TextCollector()
    for paragraph in document.paragraphs:
        collector.add(paragraph.text)
    for table in document.tables:
        collector.add(_table_text(table))
    for section in document.sections:
        for part in (section.header, section.footer):
            for paragraph in part.paragraphs:
                collector.add(paragraph.text)
            for table in part.tables:
                collector.add(_table_text(table))

    if any(run.font.hidden is True
           for paragraph in _document_paragraphs(document)
           for run in paragraph.runs):
        findings.append(FileFinding(
            "docx_hidden_text", 25,
            "DOCX contains text marked hidden; hidden run text is included in the scan.",
        ))
    member_names = {name.lower() for name in archive_members}
    if any(name.startswith("word/embeddings/") for name in member_names):
        findings.append(FileFinding(
            "docx_embedded_objects", 50,
            "DOCX contains embedded objects that are not decoded as document text.",
        ))
    if any(name.endswith("vbaproject.bin") or name.startswith("word/activex/")
           for name in member_names):
        findings.append(FileFinding(
            "docx_active_content", 60,
            "DOCX contains a macro project or ActiveX component.",
        ))

    image_parts = {}
    source_parts = [document.part]
    source_parts.extend(part for section in document.sections
                        for part in (section.header.part, section.footer.part))
    for source_part in source_parts:
        for relation in source_part.rels.values():
            image_part = relation.target_part
            if image_part.content_type.startswith("image/"):
                image_parts[str(image_part.partname)] = image_part
    if len(image_parts) > MAX_DOCX_IMAGES:
        raise FileScanError(f"DOCX files are limited to {MAX_DOCX_IMAGES} embedded images.")
    for image_part in image_parts.values():
        collector.add(_ocr_image(image_part.blob, findings))
    return collector.result()


def scan_uploaded_file(filename, stream):
    """Extract text and bounded structural findings without writing the upload to disk."""
    safe_name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    extension = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    data = stream.read(config.MAX_UPLOAD_BYTES + 1)
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise FileScanError(
            f"Files are limited to {config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
        )
    if not data:
        raise FileScanError("The uploaded file is empty.")

    findings = []
    if extension in TEXT_EXTENSIONS:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise FileScanError("Text files must use UTF-8 encoding.") from exc
    elif extension == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise FileScanError("The uploaded file is not a valid PDF.")
        text = _extract_pdf(data, findings)
    elif extension == ".docx":
        text = _extract_docx(data, findings)
    elif extension in IMAGE_EXTENSIONS:
        text = _ocr_image(data, findings)
    else:
        supported = ", ".join(sorted(TEXT_EXTENSIONS | IMAGE_EXTENSIONS | {".docx", ".pdf"}))
        raise FileScanError(f"Unsupported file type. Supported extensions: {supported}.")

    text = text.strip()
    if not text and not findings:
        raise FileScanError("No readable text was found in the uploaded file.")
    if len(text) > config.MAX_DOCUMENT_CHARS:
        raise FileScanError(
            f"Extracted text exceeds the {config.MAX_DOCUMENT_CHARS}-character scan limit."
        )
    return FileScanResult(text=text, findings=tuple(findings))


def extract_uploaded_file(filename, stream):
    """Return readable text for callers that do not need structural findings."""
    return scan_uploaded_file(filename, stream).text
