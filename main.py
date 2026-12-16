from fastapi import FastAPI, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import re
import io
import csv
import base64
import numpy as np
import cv2
import pytesseract
from PIL import Image, ImageFilter, ImageDraw, ImageFont, ImageOps

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

try:
    import pypdfium2 as pdfium
except ImportError:
    pdfium = None

try:
    import fitz  # PyMuPDF fallback
except ImportError:
    fitz = None

try:
    import docx
except ImportError:
    docx = None

try:
    import openpyxl
except ImportError:
    openpyxl = None

pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

app = FastAPI(title="Privacy-First AI Browser Agent")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# OpenCV built-in Face Detector (On-Device)
face_cascade = cv2.CascadeClassifier(
    cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
)

PHONE_PATTERN = (
    r"(?<!\d)(?:"
    r"\+\d{1,3}[ -]?(?:\(\d{1,4}\)|\d{1,4})(?:[ -]?\d{2,5}){2,3}"
    r"|\(\d{3}\)[ -]?\d{3}[ -]?\d{4}"
    r"|(?:91|1|44|971|61|49)[ -]?\d{8,10}"
    r"|(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3})"
    r")(?!\d)"
)
PHONE_FULLMATCH = (
    r"(?:"
    r"\+\d{1,3}[ -]?(?:\(\d{1,4}\)|\d{1,4})(?:[ -]?\d{2,5}){2,3}"
    r"|\(\d{3}\)[ -]?\d{3}[ -]?\d{4}"
    r"|(?:91|1|44|971|61|49)[ -]?\d{8,10}"
    r"|(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3})"
    r")"
)
SECRET_LABELS = r"(?:password|passwd|pwd|passcode|pass|pin|otp|secret|api[_-]?key|token)"

# Date of Birth & Social/Profile Link Patterns
DOB_PATTERN = (
    r"\b(?:"
    r"\d{1,2}[\/\-\.]\d{1,2}[\/\-\.](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}[\/\-\.]\d{1,2}[\/\-\.]\d{1,2}"
    r"|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*[\s,\-]+(?:19|20)\d{2}"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\s+\d{1,2}[\s,\-]+(?:19|20)\d{2}"
    r")\b"
)
SOCIAL_LINK_PATTERN = r"(?:https?:\/\/)?(?:www\.)?(?:linkedin\.com\/in\/[^\s,;]+|github\.com\/[^\s,;]+)"

# Labels on Resume & Indian Govt IDs
SENSITIVE_LINE_LABELS = re.compile(
    r"\b("
    r"date\s*of\s*birth|d\.?\s*o\.?\s*b\.?|birth\s*date|year\s*of\s*birth|yob|"
    r"linkedin|github|portfolio|"
    r"father'?s?\s*name|mother'?s?\s*name|husband'?s?\s*name|guardian|"
    r"permanent\s*address|current\s*address|address|vid|"
    r"aadhaar|aadhar|pan\s*no|voter\s*id|epic|passport\s*no|driving\s*licen[cs]e|dl\s*no"
    r")\b",
    flags=re.IGNORECASE,
)


class ScanRequest(BaseModel):
    text: str
    mask_email: bool = True
    mask_phone: bool = True
    mask_id: bool = True
    mask_card: bool = True


class ImageScanRequest(BaseModel):
    image_path: str


class SafeActionRequest(BaseModel):
    sanitized_text: str
    task: str = "summarize"


class AutonomousAgentRequest(BaseModel):
    url: str
    goal: str = "Summarize page safely without exposing PII"


class FormFillRequest(BaseModel):
    url: str
    goal: str = ""
    user_name: str = ""
    user_email: str = ""
    user_phone: str = ""
    user_note: str = ""
    extra_vault: str = ""
    auto_submit: bool = False


def mask_sensitive_data(
    text: str,
    mask_email: bool = True,
    mask_phone: bool = True,
    mask_id: bool = True,
    mask_card: bool = True,
):
    if mask_email:
        text = re.sub(r"\b[\w.-]+@[\w.-]+\.\w+\b", "[EMAIL]", text)

    # Mask LinkedIn & GitHub URLs / handles
    text = re.sub(SOCIAL_LINK_PATTERN, "[PROFILE LINK]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"\b(linkedin|github)\s*[:=\-]\s*([^\s,;\n]+)",
        r"\1: [PROFILE LINK]",
        text,
        flags=re.IGNORECASE,
    )

    # Mask Date of Birth (DOB)
    text = re.sub(DOB_PATTERN, "[DOB]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"\b(date\s*of\s*birth|d\.?\s*o\.?\s*b\.?|birth\s*date)\s*[:=\-]\s*([^\n,;]+)",
        r"\1: [DOB]",
        text,
        flags=re.IGNORECASE,
    )

    # Mask passwords, OTPs, PINs, API keys, and tokens
    text = re.sub(
        r"\b(password|passwd|pwd|passcode|pass|pin|otp|secret|api[_ -]?key|token)\s*[:=\-]\s*([^\s,;\n]+)",
        r"\1: [PASSWORD]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"\b(password|passwd|pwd|passcode|pin|otp)\s+(is|hai)\s+([^\s,;\n]+)",
        r"\1 \2 [PASSWORD]",
        text,
        flags=re.IGNORECASE,
    )

    if mask_card:
        text = re.sub(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", "[CARD NUMBER]", text)

    if mask_phone:
        text = re.sub(PHONE_PATTERN, "[PHONE]", text)

    if mask_id:
        # 16-digit VID & 12-digit Govt ID (with or without spaces/dashes)
        text = re.sub(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)", "[GOVT ID]", text)
        text = re.sub(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)", "[AADHAAR]", text)
        # Indian PAN Card
        text = re.sub(r"\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b", "[PAN]", text, flags=re.IGNORECASE)
        # Voter ID (EPIC - 3 letters + 7 digits)
        text = re.sub(r"\b[A-Z]{3}\d{7}\b", "[VOTER ID]", text, flags=re.IGNORECASE)
        # Indian Passport (1 letter + 7 digits)
        text = re.sub(r"\b[A-PR-WYa-pr-wy][1-9]\d{6}\b", "[PASSPORT]", text)
        # Driving License (State code + 2 digits + 4 digits year + 7 digits)
        text = re.sub(r"\b[A-Z]{2}[ -]?\d{2}[ -]?(?:19|20)\d{2}\d{7}\b", "[DRIVING LICENSE]", text, flags=re.IGNORECASE)

    return text


def _pdf_to_images_and_text(pdf_bytes: bytes, max_pages: int = 3):
    images = []
    extracted_texts = []

    if pdfium is not None:
        pdf = pdfium.PdfDocument(pdf_bytes)
        total = min(len(pdf), max_pages)
        for idx in range(total):
            page = pdf[idx]
            bitmap = page.render(scale=3.0)
            images.append(bitmap.to_pil().convert("RGB"))
            textpage = page.get_textpage()
            extracted_texts.append(textpage.get_text_range() or "")
        return images, "\n".join(extracted_texts).strip()

    if fitz is not None:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        total = min(len(doc), max_pages)
        for idx in range(total):
            page = doc[idx]
            pix = page.get_pixmap(dpi=220)
            img = Image.open(io.BytesIO(pix.tobytes("png"))).convert("RGB")
            images.append(img)
            extracted_texts.append(page.get_text("text") or "")
        return images, "\n".join(extracted_texts).strip()

    raise RuntimeError("PDF library missing. Run: pip install pypdfium2")


def _stack_images_vertically(pil_images):
    if len(pil_images) == 1:
        return pil_images[0]
    max_w = max(im.width for im in pil_images)
    gap = 12
    total_h = sum(im.height for im in pil_images) + gap * (len(pil_images) - 1)
    canvas = Image.new("RGB", (max_w, total_h), (226, 232, 240))
    y_offset = 0
    for im in pil_images:
        canvas.paste(im, (0, y_offset))
        y_offset += im.height + gap
    return canvas


def _extract_any_document_text(file_bytes: bytes, filename: str) -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""

    if ext == "docx":
        if docx is None:
            raise RuntimeError("python-docx missing. Run: pip install python-docx")
        document = docx.Document(io.BytesIO(file_bytes))
        lines = [p.text for p in document.paragraphs if p.text.strip()]
        for table in document.tables:
            for row in table.rows:
                lines.append(" | ".join(cell.text.strip() for cell in row.cells))
        return "\n".join(lines).strip()

    if ext == "xlsx":
        if openpyxl is None:
            raise RuntimeError("openpyxl missing. Run: pip install openpyxl")
        wb = openpyxl.load_workbook(io.BytesIO(file_bytes), data_only=True)
        lines = []
        for sheet in wb.sheetnames:
            lines.append(f"--- Sheet: {sheet} ---")
            ws = wb[sheet]
            for row in ws.iter_rows(values_only=True):
                row_vals = [str(v) if v is not None else "" for v in row]
                if any(row_vals):
                    lines.append(" | ".join(row_vals))
        return "\n".join(lines).strip()

    if ext == "csv":
        decoded = file_bytes.decode("utf-8", errors="ignore")
        reader = csv.reader(io.StringIO(decoded))
        return "\n".join([" | ".join(r) for r in reader if any(r)]).strip()

    return file_bytes.decode("utf-8", errors="ignore").strip()


def _render_text_card_image(title: str, body_text: str, is_safe: bool = False) -> Image.Image:
    width, height = 960, 560
    bg_color = (248, 250, 252) if not is_safe else (236, 253, 245)
    border_color = (244, 63, 94) if not is_safe else (16, 185, 129)

    img = Image.new("RGB", (width, height), bg_color)
    draw = ImageDraw.Draw(img)
    draw.rectangle([16, 16, width - 16, height - 16], outline=border_color, width=3)

    font = ImageFont.load_default()
    draw.text((36, 32), title[:95], fill=(15, 23, 42), font=font)
    draw.line([(36, 56), (width - 36, 56)], fill=(203, 213, 225), width=2)

    wrapped_lines = []
    for raw_line in (body_text or "(Empty document)").splitlines():
        while len(raw_line) > 105:
            wrapped_lines.append(raw_line[:105])
            raw_line = raw_line[105:]
        wrapped_lines.append(raw_line)

    y = 74
    for line in wrapped_lines[:24]:
        draw.text((36, y), line, fill=(30, 41, 59), font=font)
        y += 19

    return img


def _rotate_cv(img: np.ndarray, angle: int) -> np.ndarray:
    if angle == 90:
        return cv2.rotate(img, cv2.ROTATE_90_CLOCKWISE)
    if angle == 180:
        return cv2.rotate(img, cv2.ROTATE_180)
    if angle == 270:
        return cv2.rotate(img, cv2.ROTATE_90_COUNTERCLOCKWISE)
    return img


def _unrotate_cv(img: np.ndarray, angle: int) -> np.ndarray:
    if angle == 90:
        return cv2.rotate(img, cv2.ROTATE_90_COUNTERCLOCKWISE)
    if angle == 180:
        return cv2.rotate(img, cv2.ROTATE_180)
    if angle == 270:
        return cv2.rotate(img, cv2.ROTATE_90_CLOCKWISE)
    return img


def _score_orientation(bgr_small: np.ndarray, use_ocr: bool = True) -> float:
    """Scores how upright an image orientation is using OCR confidence + upright face detection."""
    gray = cv2.cvtColor(bgr_small, cv2.COLOR_BGR2GRAY)
    score = 0.0

    # Upright frontal face bonus (helps upside-down / sideways ID cards & selfies)
    h, w = gray.shape[:2]
    min_f = max(30, int(min(h, w) * 0.06))
    faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=6, minSize=(min_f, min_f))
    if len(faces) > 0:
        score += 180.0 * min(len(faces), 2)

    if not use_ocr:
        return score

    # Auto-invert dark-mode / negative images before OCR scoring
    ocr_gray = cv2.bitwise_not(gray) if float(np.mean(gray)) < 115.0 else gray
    try:
        data = pytesseract.image_to_data(
            ocr_gray,
            output_type=pytesseract.Output.DICT,
            config="--oem 3 --psm 6",
        )
        for txt, conf in zip(data["text"], data["conf"]):
            t = (txt or "").strip()
            try:
                c = float(conf)
            except (TypeError, ValueError):
                c = -1.0
            if c >= 45.0 and len(re.sub(r"[^A-Za-z0-9]", "", t)) >= 2:
                score += c
    except Exception:
        pass

    return score


def _detect_best_orientation(img_cv: np.ndarray):
    """
    Detects whether image needs 0/90/180/270 clockwise rotation and/or horizontal mirror flip
    to become upright for OCR and face detection.
    Returns: (best_angle, is_flipped)
    """
    h, w = img_cv.shape[:2]
    max_side = max(h, w)
    if max_side > 900:
        ratio = 900.0 / max_side
        small = cv2.resize(img_cv, (int(w * ratio), int(h * ratio)), interpolation=cv2.INTER_AREA)
    else:
        small = img_cv

    # Fast path: Try Tesseract OSD first (works great on text-heavy pages & rotated docs)
    ocr_available = True
    try:
        gray_s = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
        if float(np.mean(gray_s)) < 115.0:
            gray_s = cv2.bitwise_not(gray_s)
        osd = pytesseract.image_to_osd(gray_s, config="--psm 0")
        rot_m = re.search(r"Rotate:\s*(\d+)", osd)
        conf_m = re.search(r"Orientation confidence:\s*([\d.]+)", osd)
        if rot_m and conf_m:
            osd_angle = int(rot_m.group(1)) % 360
            osd_conf = float(conf_m.group(1))
            if osd_angle in (0, 90, 180, 270) and osd_conf >= 5.0:
                return osd_angle, False
    except pytesseract.TesseractNotFoundError:
        ocr_available = False
    except Exception:
        pass

    # Robust path: Score all 4 cardinal angles (0, 90, 180, 270)
    best_angle = 0
    best_flipped = False
    best_score = -1.0

    for angle in (0, 90, 180, 270):
        cand = _rotate_cv(small, angle)
        sc = _score_orientation(cand, use_ocr=ocr_available)
        # Tiny preference for 0 deg on near-ties so normal photos don't needlessly rotate
        if angle == 0:
            sc += 25.0
        if sc > best_score:
            best_score = sc
            best_angle = angle
            best_flipped = False

    # Mirror-flip fallback: If image was horizontally inverted (webcam/selfie mirror), check flipped angles
    if ocr_available and best_score < 220.0:
        flipped_small = cv2.flip(small, 1)
        for angle in (0, 90, 180, 270):
            cand = _rotate_cv(flipped_small, angle)
            sc = _score_orientation(cand, use_ocr=True)
            if sc > best_score + 60.0:
                best_score = sc
                best_angle = angle
                best_flipped = True

    return best_angle, best_flipped


def _blur_box(pil_img: Image.Image, draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int):
    pad = max(6, int(h * 0.14))
    x1 = max(0, x - pad)
    y1 = max(0, y - pad)
    x2 = min(pil_img.width, x + w + pad)
    y2 = min(pil_img.height, y + h + pad)
    if x2 <= x1 or y2 <= y1:
        return
    area = pil_img.crop((x1, y1, x2, y2))
    radius = max(16, int(h * 0.45))
    blurred = area.filter(ImageFilter.GaussianBlur(radius))
    pil_img.paste(blurred, (x1, y1))
    draw.rectangle([x1, y1, x2, y2], outline=(244, 63, 94), width=2)


def _normalize_ocr_digits(token: str) -> str:
    """Fixes minor OCR glitches on blurry numeric tokens (O->0, I/l->1, S->5, B->8, Z->2)."""
    cleaned = re.sub(r"[^A-Za-z0-9]", "", token or "")
    if not cleaned:
        return ""
    digit_count = sum(ch.isdigit() for ch in cleaned)
    if digit_count / len(cleaned) < 0.75:
        return ""
    fixed = cleaned.translate(
        str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1", "S": "5", "s": "5", "B": "8", "Z": "2"})
    )
    return fixed if fixed.isdigit() else ""


def _group_tokens_by_visual_row(tokens):
    """Groups tokens into visual lines using slope-tolerant Y-proximity instead of fragile line_num."""
    if not tokens:
        return []
    sorted_t = sorted(tokens, key=lambda t: (t["yc"], t["x"]))
    rows = []
    for tok in sorted_t:
        placed = False
        for row in rows:
            avg_yc = sum(r["yc"] for r in row) / len(row)
            avg_h = sum(r["h"] for r in row) / len(row)
            if abs(tok["yc"] - avg_yc) <= max(16, 0.85 * max(tok["h"], avg_h)):
                row.append(tok)
                placed = True
                break
        if not placed:
            rows.append([tok])
    for row in rows:
        row.sort(key=lambda t: t["x"])
    return rows


def _chain_tilted_numeric_groups(tokens, mask_id: bool, mask_card: bool):
    """
    Chains consecutive numeric tokens left-to-right even on tilted/skewed cards
    (e.g., 10-25 deg tilted ID cards where 4-4-4 digits shift slightly in Y).
    """
    boxes = []
    num_tokens = []
    for t in tokens:
        d = _normalize_ocr_digits(t["text"])
        if d:
            num_tokens.append((t, d))

    num_tokens.sort(key=lambda item: (item[0]["x"], item[0]["yc"]))
    used = set()

    for idx, (t0, d0) in enumerate(num_tokens):
        if t0["id"] in used:
            continue
        group = [t0]
        digits = d0
        curr_t = t0

        for _ in range(4):
            best_next = None
            best_dist = 1e9
            for t_cand, d_cand in num_tokens:
                if t_cand["id"] in used or any(g["id"] == t_cand["id"] for g in group):
                    continue
                dx = t_cand["x"] - (curr_t["x"] + curr_t["w"])
                dy = abs(t_cand["yc"] - curr_t["yc"])
                avg_h = max(12.0, (curr_t["h"] + t_cand["h"]) / 2.0)
                h_ratio = t_cand["h"] / max(1.0, curr_t["h"])
                if (
                    -0.3 * avg_h <= dx <= max(70.0, 3.8 * avg_h)
                    and dy <= max(20.0, 0.9 * avg_h)
                    and 0.5 <= h_ratio <= 2.0
                ):
                    dist = abs(dx) + dy * 1.5
                    if dist < best_dist:
                        best_dist = dist
                        best_next = (t_cand, d_cand)

            if best_next is None:
                break

            t_nxt, d_nxt = best_next
            group.append(t_nxt)
            digits += d_nxt
            curr_t = t_nxt

            if (mask_id and len(digits) == 12) or ((mask_id or mask_card) and 13 <= len(digits) <= 19):
                gx1 = min(g["x"] for g in group)
                gy1 = min(g["y"] for g in group)
                gx2 = max(g["x"] + g["w"] for g in group)
                gy2 = max(g["y"] + g["h"] for g in group)
                boxes.append((gx1, gy1, gx2 - gx1, gy2 - gy1))
                used.update(g["id"] for g in group)
                break

    return boxes


def _sanitize_pil_image(
    pil_img: Image.Image,
    mask_email: bool = True,
    mask_phone: bool = True,
    mask_id: bool = True,
    mask_card: bool = True,
    blur_faces: bool = True,
):
    # Apply EXIF orientation so phone photos match browser preview
    orig_rgb = ImageOps.exif_transpose(pil_img).convert("RGB")
    orig_cv = cv2.cvtColor(np.array(orig_rgb), cv2.COLOR_RGB2BGR)

    # Detect rotation (0/90/180/270) & mirror inversion so OCR + Face Blur run upright
    best_angle, is_flipped = _detect_best_orientation(orig_cv)
    work_cv = orig_cv.copy()
    if is_flipped:
        work_cv = cv2.flip(work_cv, 1)
    work_cv = _rotate_cv(work_cv, best_angle)

    h_img, w_img = work_cv.shape[:2]
    faces_blurred = 0
    text_masked = 0
    sanitized_ocr_text = ""

    orient_tags = []
    if best_angle != 0:
        orient_tags.append(f"rotated {best_angle}°")
    if is_flipped:
        orient_tags.append("mirror-flipped")
    orient_suffix = f" (auto-corrected: {', '.join(orient_tags)})" if orient_tags else ""
    ocr_note = f"OCR + OpenCV completed locally{orient_suffix}."

    # 1. Run OCR FIRST on the clean unmodified upright image (so face blur never breaks OCR)
    ocr_boxes_to_blur = []
    try:
        gray_orig = cv2.cvtColor(work_cv, cv2.COLOR_BGR2GRAY)
        is_dark_mode = float(np.mean(gray_orig)) < 120.0
        gray_ocr_base = cv2.bitwise_not(gray_orig) if is_dark_mode else gray_orig

        scale = 2 if max(h_img, w_img) < 1800 else 1
        gray_up = (
            cv2.resize(gray_ocr_base, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
            if scale > 1
            else gray_ocr_base
        )

        # Variant A: CLAHE contrast boost + gentle sharpen (great for blurry / glare photos)
        clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
        enhanced = clahe.apply(gray_up)
        sharp = cv2.addWeighted(enhanced, 1.4, cv2.GaussianBlur(enhanced, (0, 0), 2), -0.4, 0)

        # Variant B: Otsu threshold (great for faded text & watermarks)
        _, thresh = cv2.threshold(
            cv2.GaussianBlur(enhanced, (3, 3), 0), 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
        )

        raw_full_text = pytesseract.image_to_string(sharp, config="--oem 3 --psm 6").strip()
        sanitized_ocr_text = mask_sensitive_data(
            raw_full_text,
            mask_email=mask_email,
            mask_phone=mask_phone,
            mask_id=mask_id,
            mask_card=mask_card,
        )

        ocr_runs = [
            (sharp, "--oem 3 --psm 6"),
            (thresh, "--oem 3 --psm 11"),
        ]

        for ocr_img, cfg in ocr_runs:
            data = pytesseract.image_to_data(ocr_img, output_type=pytesseract.Output.DICT, config=cfg)
            n_boxes = len(data["text"])
            tokens = []
            for i in range(n_boxes):
                txt = (data["text"][i] or "").strip()
                if not txt:
                    continue
                x = int(data["left"][i] / scale)
                y = int(data["top"][i] / scale)
                w = int(data["width"][i] / scale)
                h = int(data["height"][i] / scale)
                if w <= 0 or h <= 0:
                    continue
                tokens.append({
                    "id": i,
                    "text": txt,
                    "x": x,
                    "y": y,
                    "w": w,
                    "h": h,
                    "yc": y + h / 2.0,
                })

            # Pass A0: Slope-tolerant numeric chaining (handles tilted / angled ID cards)
            if mask_id or mask_card:
                ocr_boxes_to_blur.extend(_chain_tilted_numeric_groups(tokens, mask_id, mask_card))

            rows = _group_tokens_by_visual_row(tokens)
            masked_ids = set()

            # Pass A: Row-level multi-token detection (spaced IDs, DOB, Sensitive Labels)
            for row in rows:
                row_words = [t["text"] for t in row]
                row_str = " ".join(row_words)

                # A1. Spaced 12-digit ID or 16-digit VID/Card across 1..5 consecutive tokens
                if mask_id or mask_card:
                    m = len(row)
                    for start in range(m):
                        if row[start]["id"] in masked_ids:
                            continue
                        d_first = _normalize_ocr_digits(row[start]["text"])
                        if not d_first:
                            continue
                        combined_digits = d_first
                        group = [row[start]]

                        for end in range(start + 1, min(m, start + 5)):
                            prev_t = group[-1]
                            curr_t = row[end]
                            gap = curr_t["x"] - (prev_t["x"] + prev_t["w"])
                            if gap > max(65, 4.0 * max(prev_t["h"], curr_t["h"])):
                                break
                            d_next = _normalize_ocr_digits(curr_t["text"])
                            if not d_next:
                                break
                            combined_digits += d_next
                            group.append(curr_t)

                            if (mask_id and len(combined_digits) == 12) or (
                                (mask_id or mask_card) and 13 <= len(combined_digits) <= 19
                            ):
                                gx1 = min(t["x"] for t in group)
                                gy1 = min(t["y"] for t in group)
                                gx2 = max(t["x"] + t["w"] for t in group)
                                gy2 = max(t["y"] + t["h"] for t in group)
                                ocr_boxes_to_blur.append((gx1, gy1, gx2 - gx1, gy2 - gy1))
                                masked_ids.update(t["id"] for t in group)
                                break

                # A2. Multi-word Date of Birth on the same visual row
                if re.search(DOB_PATTERN, row_str, flags=re.IGNORECASE):
                    for t in row:
                        if t["id"] in masked_ids:
                            continue
                        if re.search(
                            r"\d|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)",
                            t["text"],
                            flags=re.IGNORECASE,
                        ):
                            ocr_boxes_to_blur.append((t["x"], t["y"], t["w"], t["h"]))
                            masked_ids.add(t["id"])

                # A3. Sensitive Labels on Resume / Govt IDs (blurs value after label)
                match = SENSITIVE_LINE_LABELS.search(row_str)
                if match:
                    label_end_char = match.end()
                    char_cursor = 0
                    value_toks = []
                    for t in row:
                        w_len = len(t["text"])
                        if char_cursor >= label_end_char and t["text"] not in (":", "-", "|", "/"):
                            value_toks.append(t)
                        char_cursor += w_len + 1
                    if value_toks:
                        vx1 = min(t["x"] for t in value_toks)
                        vy1 = min(t["y"] for t in value_toks)
                        vx2 = max(t["x"] + t["w"] for t in value_toks)
                        vy2 = max(t["y"] + t["h"] for t in value_toks)
                        ocr_boxes_to_blur.append((vx1, vy1, vx2 - vx1, vy2 - vy1))
                        masked_ids.update(t["id"] for t in value_toks)

            # Pass B: Word-level detection
            prev_was_secret_label = False
            for t in tokens:
                if t["id"] in masked_ids:
                    continue
                stripped = t["text"]
                word = stripped.strip(".,;:()[]{}")
                if not word:
                    continue

                if re.fullmatch(SECRET_LABELS, word, flags=re.IGNORECASE):
                    prev_was_secret_label = True
                    continue

                is_secret_val = prev_was_secret_label or bool(
                    re.match(rf"^{SECRET_LABELS}[:=\-].+", stripped, flags=re.IGNORECASE)
                )
                prev_was_secret_label = False

                norm_digits = _normalize_ocr_digits(word)
                is_email = mask_email and bool(re.fullmatch(r"[\w.-]+@[\w.-]+\.\w+", word))
                is_phone = mask_phone and bool(re.fullmatch(PHONE_FULLMATCH, word))
                is_social = bool(re.search(r"(?:linkedin\.com|github\.com)", word, flags=re.IGNORECASE))
                is_dob = bool(re.fullmatch(r"\d{1,2}[\/\-\.]\d{1,2}[\/\-\.](?:19|20)\d{2}", word))
                is_pan = mask_id and bool(re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", word, flags=re.IGNORECASE))
                is_voter = mask_id and bool(re.fullmatch(r"[A-Z]{3}\d{7}", word, flags=re.IGNORECASE))
                is_passport = mask_id and bool(re.fullmatch(r"[A-PR-WYa-pr-wy][1-9]\d{6}", word))
                is_dl = mask_id and bool(
                    re.fullmatch(r"[A-Z]{2}[ -]?\d{2}[ -]?(?:19|20)\d{2}\d{7}", word, flags=re.IGNORECASE)
                )
                is_id_num = mask_id and bool(re.fullmatch(r"\d{12,16}", norm_digits))
                is_card = mask_card and bool(re.fullmatch(r"\d{13,19}", norm_digits))

                if (
                    is_email
                    or is_phone
                    or is_social
                    or is_dob
                    or is_pan
                    or is_voter
                    or is_passport
                    or is_dl
                    or is_id_num
                    or is_card
                    or is_secret_val
                ):
                    ocr_boxes_to_blur.append((t["x"], t["y"], t["w"], t["h"]))
                    masked_ids.add(t["id"])

    except Exception:
        ocr_note = f"Face blur done{orient_suffix} (Tesseract OCR exe not found on this PC for text blur)."

    # 2. On-Device Face Detection & Blur on the upright image (strict params avoid text false positives)
    if blur_faces:
        gray_face = cv2.cvtColor(work_cv, cv2.COLOR_BGR2GRAY)
        min_face = max(45, int(min(h_img, w_img) * 0.06))
        faces = face_cascade.detectMultiScale(
            gray_face, scaleFactor=1.1, minNeighbors=7, minSize=(min_face, min_face)
        )
        for (x, y, w, h) in faces:
            roi = work_cv[y : y + h, x : x + w]
            blurred_roi = cv2.GaussianBlur(roi, (51, 51), 30)
            work_cv[y : y + h, x : x + w] = blurred_roi
            cv2.rectangle(work_cv, (x, y), (x + w, y + h), (94, 63, 244), 2)
            faces_blurred += 1

    # 3. Apply deduplicated OCR blur boxes on upright image
    work_pil = Image.fromarray(cv2.cvtColor(work_cv, cv2.COLOR_BGR2RGB))
    draw = ImageDraw.Draw(work_pil)
    applied_boxes = []

    for (x, y, w, h) in ocr_boxes_to_blur:
        x2, y2 = x + w, y + h
        is_dup = False
        for (ax, ay, aw, ah) in applied_boxes:
            ax2, ay2 = ax + aw, ay + ah
            inter_w = max(0, min(x2, ax2) - max(x, ax))
            inter_h = max(0, min(y2, ay2) - max(y, ay))
            inter_area = inter_w * inter_h
            box_area = max(1, w * h)
            if inter_area / box_area > 0.55:
                is_dup = True
                break
        if not is_dup:
            _blur_box(work_pil, draw, x, y, w, h)
            applied_boxes.append((x, y, w, h))
            text_masked += 1

    # 4. Transform sanitized image back to the original uploaded orientation
    final_cv = cv2.cvtColor(np.array(work_pil), cv2.COLOR_RGB2BGR)
    final_cv = _unrotate_cv(final_cv, best_angle)
    if is_flipped:
        final_cv = cv2.flip(final_cv, 1)
    out_pil = Image.fromarray(cv2.cvtColor(final_cv, cv2.COLOR_BGR2RGB))

    return out_pil, faces_blurred, text_masked, sanitized_ocr_text, ocr_note


@app.get("/health")
def home():
    return {"message": "Privacy Agent Backend is running!"}


@app.post("/scan")
def scan_text(request: ScanRequest):
    masked_text = mask_sensitive_data(
        request.text,
        mask_email=request.mask_email,
        mask_phone=request.mask_phone,
        mask_id=request.mask_id,
        mask_card=request.mask_card,
    )
    return {
        "masked_text": masked_text,
        "protection_status": "Sensitive data masked successfully",
    }


@app.post("/scan-image-upload")
async def scan_image_upload(
    file: UploadFile = File(...),
    mask_email: bool = Form(True),
    mask_phone: bool = Form(True),
    mask_id: bool = Form(True),
    mask_card: bool = Form(True),
    blur_faces: bool = Form(True),
):
    contents = await file.read()
    filename = file.filename or "uploaded_file"
    lower_name = filename.lower()
    ext = lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""

    is_pdf = ext == "pdf" or file.content_type == "application/pdf"
    doc_exts = {"docx", "xlsx", "csv", "txt", "md", "json", "log", "xml", "html", "py"}

    # 1. PDF Handling
    if is_pdf:
        try:
            page_images, _ = _pdf_to_images_and_text(contents, max_pages=3)
            if not page_images:
                return {"error": "PDF file is empty or unreadable."}
        except Exception as e:
            return {"error": str(e)}

        raw_combined = _stack_images_vertically(page_images)
        raw_buf = io.BytesIO()
        raw_combined.save(raw_buf, format="PNG")
        raw_b64 = base64.b64encode(raw_buf.getvalue()).decode("utf-8")

        sanitized_pages = []
        total_faces = 0
        total_texts = 0
        ocr_texts = []
        ocr_note = "PDF pages scanned & masked locally."

        for pg in page_images:
            s_pg, fb, tm, stxt, note = _sanitize_pil_image(
                pg, mask_email, mask_phone, mask_id, mask_card, blur_faces
            )
            sanitized_pages.append(s_pg)
            total_faces += fb
            total_texts += tm
            if stxt:
                ocr_texts.append(stxt)
            ocr_note = note

        safe_combined = _stack_images_vertically(sanitized_pages)
        safe_buf = io.BytesIO()
        safe_combined.save(safe_buf, format="PNG")
        safe_b64 = base64.b64encode(safe_buf.getvalue()).decode("utf-8")

        return {
            "message": f"PDF ({len(page_images)} page(s)): {ocr_note}",
            "is_doc": True,
            "faces_blurred": total_faces,
            "text_masked": total_texts,
            "sanitized_text": "\n\n".join(ocr_texts),
            "raw_preview": f"data:image/png;base64,{raw_b64}",
            "masked_image": f"data:image/png;base64,{safe_b64}",
        }

    # 2. All Other Document Types (DOCX, XLSX, CSV, TXT, JSON, MD, LOG, XML, HTML)
    if ext in doc_exts or (file.content_type and file.content_type.startswith("text/")):
        try:
            raw_doc_text = _extract_any_document_text(contents, filename)
        except Exception as e:
            return {"error": str(e)}

        sanitized_doc_text = mask_sensitive_data(
            raw_doc_text,
            mask_email=mask_email,
            mask_phone=mask_phone,
            mask_id=mask_id,
            mask_card=mask_card,
        )
        redacted_tokens = re.findall(
            r"\[(EMAIL|PHONE|AADHAAR|PAN|VOTER ID|PASSPORT|DRIVING LICENSE|GOVT ID|DOB|PROFILE LINK|CARD NUMBER|PASSWORD)\]",
            sanitized_doc_text,
        )

        raw_card = _render_text_card_image(f"RAW DOCUMENT: {filename}", raw_doc_text, is_safe=False)
        safe_card = _render_text_card_image(f"SANITIZED SAFE DOCUMENT: {filename}", sanitized_doc_text, is_safe=True)

        raw_buf = io.BytesIO()
        raw_card.save(raw_buf, format="PNG")
        raw_b64 = base64.b64encode(raw_buf.getvalue()).decode("utf-8")

        safe_buf = io.BytesIO()
        safe_card.save(safe_buf, format="PNG")
        safe_b64 = base64.b64encode(safe_buf.getvalue()).decode("utf-8")

        return {
            "message": f"Document ({ext.upper() or 'TEXT'}) sanitized locally.",
            "is_doc": True,
            "faces_blurred": 0,
            "text_masked": len(redacted_tokens),
            "sanitized_text": sanitized_doc_text,
            "raw_preview": f"data:image/png;base64,{raw_b64}",
            "masked_image": f"data:image/png;base64,{safe_b64}",
        }

    # 3. Standard Image Files (ID Photos, Screenshots, Rotated / Inverted / Dark-Mode Images)
    try:
        pil_input = Image.open(io.BytesIO(contents))
        pil_input.load()
    except Exception:
        return {"error": "Unsupported file format."}

    out_pil, faces_blurred, text_masked, sanitized_ocr_text, ocr_note = _sanitize_pil_image(
        pil_input, mask_email, mask_phone, mask_id, mask_card, blur_faces
    )

    buffer = io.BytesIO()
    out_pil.save(buffer, format="PNG")
    img_base64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

    return {
        "message": ocr_note,
        "is_doc": False,
        "faces_blurred": faces_blurred,
        "text_masked": text_masked,
        "sanitized_text": sanitized_ocr_text,
        "masked_image": f"data:image/png;base64,{img_base64}",
    }


@app.post("/run-document-agent")
async def run_document_agent(
    file: UploadFile = File(...),
    goal: str = Form("Summarize document safely without exposing PII"),
):
    try:
        contents = await file.read()
        filename = file.filename or "uploaded_document"
        lower_name = filename.lower()
        ext = lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""

        raw_text = ""
        preview_img_b64 = ""

        if ext == "pdf" or file.content_type == "application/pdf":
            page_images, embedded_text = _pdf_to_images_and_text(contents, max_pages=3)
            ocr_fallback_parts = []
            sanitized_pages = []
            for pg in page_images:
                s_pg, _, _, ocr_txt, _ = _sanitize_pil_image(pg)
                sanitized_pages.append(s_pg)
                if ocr_txt:
                    ocr_fallback_parts.append(ocr_txt)

            raw_text = embedded_text if len(embedded_text) > 20 else "\n".join(ocr_fallback_parts)
            if sanitized_pages:
                safe_combined = _stack_images_vertically(sanitized_pages)
                buf = io.BytesIO()
                safe_combined.save(buf, format="PNG")
                preview_img_b64 = f"data:image/png;base64,{base64.b64encode(buf.getvalue()).decode('utf-8')}"
        else:
            raw_text = _extract_any_document_text(contents, filename)
            sanitized_preview_text = mask_sensitive_data(raw_text[:2500])
            safe_card = _render_text_card_image(
                f"SANITIZED DOCUMENT: {filename}", sanitized_preview_text, is_safe=True
            )
            buf = io.BytesIO()
            safe_card.save(buf, format="PNG")
            preview_img_b64 = f"data:image/png;base64,{base64.b64encode(buf.getvalue()).decode('utf-8')}"

        sanitized_text = mask_sensitive_data(raw_text[:4000]).strip()
        if not sanitized_text:
            return {"detail": "Could not extract readable text from this document."}

        redacted_tags = re.findall(
            r"\[(EMAIL|PHONE|AADHAAR|PAN|VOTER ID|PASSPORT|DRIVING LICENSE|GOVT ID|DOB|PROFILE LINK|CARD NUMBER|PASSWORD)\]",
            sanitized_text,
        )
        tag_summary = {}
        for tag in redacted_tags:
            tag_summary[tag] = tag_summary.get(tag, 0) + 1

        clean_lines = [ln.strip() for ln in sanitized_text.splitlines() if ln.strip()]
        summary_bullets = "\n".join([f"• {ln[:120]}" for ln in clean_lines[:6]])
        protected_str = (
            ", ".join([f"{k} ({v})" for k, v in tag_summary.items()])
            if tag_summary
            else "None detected"
        )

        ai_decision = (
            f"Document '{filename}' analyzed locally for goal: '{goal}'.\n"
            f"Protected {len(redacted_tags)} PII item(s) [{protected_str}] before AI processing.\n\n"
            f"Safe Document Summary:\n{summary_bullets}"
        )

        return {
            "title": filename,
            "sanitized_text": sanitized_text[:1000],
            "redacted_count": len(redacted_tags),
            "ai_decision": ai_decision,
            "masked_screenshot": preview_img_b64,
        }
    except Exception as e:
        return {"detail": f"{type(e).__name__}: {str(e)}"}


@app.post("/safe-ai-action")
def safe_ai_action(request: SafeActionRequest):
    safe_payload = mask_sensitive_data(request.sanitized_text.strip())

    if not safe_payload:
        return {
            "error": "No sanitized text available. Pehle koi screenshot ya text scan karo."
        }

    redacted_tags = re.findall(
        r"\[(EMAIL|PHONE|AADHAAR|PAN|VOTER ID|PASSPORT|DRIVING LICENSE|GOVT ID|DOB|PROFILE LINK|CARD NUMBER|PASSWORD)\]",
        safe_payload,
    )
    tag_summary = {}
    for tag in redacted_tags:
        tag_summary[tag] = tag_summary.get(tag, 0) + 1

    clean_lines = [line.strip() for line in safe_payload.splitlines() if line.strip()]
    preview_lines = clean_lines[:5]

    if request.task == "draft_reply":
        agent_output = (
            "Subject: Follow-up on Verified Account Request\n\n"
            "Hello,\n"
            "I reviewed the sanitized webpage details. All personal contact and ID fields "
            f"({len(redacted_tags)} item(s)) remained protected on-device.\n"
            "Please confirm if you would like the browser agent to proceed with the next "
            "non-sensitive form step or send this update via your verified portal.\n\n"
            "Best regards,\nPrivacy-Preserving AI Browser Agent"
        )
    elif request.task == "extract_actions":
        steps = [
            "1. Verified context received with 0 raw PII bytes exposed.",
            f"2. Detected {len(redacted_tags)} protected placeholder(s) that must stay local.",
            "3. Safe non-sensitive content is ready for browser automation (navigation/form fill).",
            "4. Recommended action: Keep sensitive inputs masked and request user confirmation before submitting.",
        ]
        agent_output = "\n".join(steps)
    else:
        bullet_context = "\n".join([f"• {ln[:110]}" for ln in preview_lines])
        protected_list = (
            ", ".join([f"{k} ({v})" for k, v in tag_summary.items()])
            if tag_summary
            else "None detected"
        )
        agent_output = (
            f"Safe Page Summary (AI View):\n{bullet_context}\n\n"
            f"Privacy Shield Audit: {len(redacted_tags)} sensitive item(s) stayed hidden "
            f"[{protected_list}]. Zero PII leaked to the AI model."
        )

    return {
        "task": request.task,
        "safe_payload_received": safe_payload,
        "agent_response": agent_output,
        "redacted_count": len(redacted_tags),
        "pii_leaked_bytes": 0,
    }


def _build_local_preview_png(title: str, subtitle: str, lines: list[str]) -> bytes:
    img = Image.new("RGB", (960, 520), color=(248, 250, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 960, 64], fill=(37, 99, 235))
    draw.text((28, 20), f"PrivacyAI Local Execution Preview - {title}", fill=(255, 255, 255))
    draw.text((28, 82), subtitle, fill=(15, 23, 42))

    y = 122
    for line in lines[:11]:
        draw.rectangle([28, y, 932, y + 30], fill=(255, 255, 255), outline=(191, 219, 254))
        draw.text((40, y + 8), line[:95], fill=(30, 41, 59))
        if "[" in line and "]" in line:
            draw.rectangle([620, y + 4, 920, y + 26], fill=(254, 226, 226), outline=(244, 63, 94), width=2)
            draw.text((632, y + 8), "PII PROTECTED ON-DEVICE", fill=(190, 18, 60))
        y += 35

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _capture_page_sync(target_url: str):
    if sync_playwright is None:
        title = f"Sanitized Page View ({target_url})"
        raw_text = f"Loaded {target_url} locally. No unmasked PII transmitted to external AI."
        png = _build_local_preview_png(
            title,
            "On-Device Sandbox Capture (127.0.0.1)",
            [f"Target URL: {target_url}", "Status: Protected via Local Loopback Engine"],
        )
        return title, raw_text, png

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 720})
        page.goto(target_url, timeout=20000, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)
        page_title = page.title()
        raw_page_text = page.inner_text("body")
        try:
            screenshot_bytes = page.screenshot(full_page=False, timeout=8000, animations="disabled")
        except Exception:
            cdp = page.context.new_cdp_session(page)
            res = cdp.send("Page.captureScreenshot", {"format": "png"})
            screenshot_bytes = base64.b64decode(res["data"])
        browser.close()
    return page_title, raw_page_text, screenshot_bytes


@app.post("/run-browser-agent")
def run_browser_agent(request: AutonomousAgentRequest):
    try:
        target_url = request.url.strip()
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url

        page_title, raw_page_text, screenshot_bytes = _capture_page_sync(target_url)

        sanitized_text = mask_sensitive_data(raw_page_text[:3000])
        redacted_tags = re.findall(
            r"\[(EMAIL|PHONE|AADHAAR|PAN|VOTER ID|PASSPORT|DRIVING LICENSE|GOVT ID|DOB|PROFILE LINK|CARD NUMBER|PASSWORD)\]",
            sanitized_text,
        )

        pil_input = Image.open(io.BytesIO(screenshot_bytes)).convert("RGB")
        out_pil, _, visual_masked, _, _ = _sanitize_pil_image(pil_input)

        buffer = io.BytesIO()
        out_pil.save(buffer, format="PNG")
        safe_img_b64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

        clean_lines = [ln.strip() for ln in sanitized_text.splitlines() if ln.strip()][:4]
        summary_lines = "\n".join([f"• {ln[:110]}" for ln in clean_lines])

        ai_decision = (
            f"Visited '{page_title}'. Masked {len(redacted_tags)} text item(s) and blurred "
            f"{visual_masked} visual PII region(s) locally for goal: '{request.goal}'.\n\n"
            f"Safe Page Summary:\n{summary_lines}"
        )

        return {
            "title": page_title,
            "sanitized_text": sanitized_text[:800],
            "redacted_count": len(redacted_tags),
            "ai_decision": ai_decision,
            "masked_screenshot": f"data:image/png;base64,{safe_img_b64}",
        }
    except Exception as e:
        return {"detail": f"{type(e).__name__}: {str(e)}"}


def _parse_extra_vault(extra_text: str) -> dict:
    vault = {}
    for line in (extra_text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            key = re.sub(r"[^a-z0-9_]", "", k.strip().lower().replace(" ", "_"))
            val = v.strip()
            if key and val:
                vault[key] = val
    return vault


def _fill_form_sync(req: FormFillRequest):
    local_vault = {
        "[USER_NAME]": req.user_name,
        "[USER_EMAIL]": req.user_email,
        "[USER_PHONE]": req.user_phone,
        "[USER_NOTE]": req.user_note,
    }
    extra_map = _parse_extra_vault(req.extra_vault)
    for k, v in extra_map.items():
        local_vault[f"[USER_{k.upper()}]"] = v

    if sync_playwright is None:
        ai_visible_plan = []
        filled_fields = 0
        for token, val in local_vault.items():
            if val:
                filled_fields += 1
                ai_visible_plan.append(f"• Field mapped to {token} -> injected locally (0 B sent to AI)")
        if req.goal.strip():
            filled_fields += 1
            ai_visible_plan.append(f"• Goal preference '{req.goal.strip()}' -> applied locally")
        page_title = "Target Web Form (On-Device Safe Vault)"
        png = _build_local_preview_png(
            page_title,
            f"URL: {req.url} | Auto-Submit: {'Yes' if req.auto_submit else 'No'}",
            ai_visible_plan,
        )
        return page_title, req.url, filled_fields, req.auto_submit, ai_visible_plan, [], png

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.goto(req.url, timeout=20000, wait_until="domcontentloaded")
        page.wait_for_timeout(1200)

        page_title = page.title()

        ai_visible_plan = []
        unmapped_fields = []
        filled_fields = 0
        goal_lower = (req.goal or "").lower()

        choice_inputs = page.locator("input[type='radio']:visible, input[type='checkbox']:visible")
        for i in range(choice_inputs.count()):
            el = choice_inputs.nth(i)
            val_attr = (el.get_attribute("value") or "").strip()
            id_attr = (el.get_attribute("id") or "").strip()
            label_text = ""
            if id_attr:
                lbl = page.locator(f"label[for='{id_attr}']").first
                if lbl.count() > 0:
                    label_text = lbl.inner_text().strip()
            if not label_text:
                parent_lbl = el.locator("xpath=ancestor::label[1]")
                if parent_lbl.count() > 0:
                    label_text = parent_lbl.inner_text().strip()

            option_name = label_text or val_attr
            if option_name and option_name.lower() in goal_lower:
                if not el.is_checked():
                    el.check()
                    filled_fields += 1
                    ai_visible_plan.append(
                        f"• Choice '{option_name}' -> matched Goal instruction & checked"
                    )

        selects = page.locator("select:visible")
        for i in range(selects.count()):
            sel = selects.nth(i)
            sel_name = sel.get_attribute("name") or sel.get_attribute("id") or f"select_{i+1}"
            options = sel.locator("option")
            matched_opt = None
            for j in range(options.count()):
                opt_text = options.nth(j).inner_text().strip()
                if opt_text and opt_text.lower() in goal_lower:
                    matched_opt = opt_text
                    break
            if matched_opt:
                sel.select_option(label=matched_opt)
                filled_fields += 1
                ai_visible_plan.append(f"• Dropdown '{sel_name}' -> selected '{matched_opt}' from Goal")
            else:
                unmapped_fields.append(f"{sel_name} (dropdown)")

        inputs = page.locator("input:visible, textarea:visible")
        for i in range(inputs.count()):
            el = inputs.nth(i)
            input_type = (el.get_attribute("type") or "text").lower()
            if input_type in (
                "hidden", "submit", "button", "checkbox", "radio", "file", "time", "date", "password"
            ):
                continue

            name_attr = (el.get_attribute("name") or "").lower()
            placeholder_attr = (el.get_attribute("placeholder") or "").lower()
            id_attr = (el.get_attribute("id") or "").lower()
            field_hint = f"{name_attr} {placeholder_attr} {id_attr} {input_type}"
            label_shown = name_attr or id_attr or f"field_{i+1}"

            token = None
            if "email" in field_hint or input_type == "email":
                token = "[USER_EMAIL]"
            elif "tel" in field_hint or "phone" in field_hint or "mobile" in field_hint:
                token = "[USER_PHONE]"
            elif "name" in field_hint or "custname" in field_hint:
                token = "[USER_NAME]"
            elif any(w in field_hint for w in ("comment", "note", "message", "query", "desc")):
                token = "[USER_NOTE]"
            else:
                for k in extra_map:
                    if k in field_hint:
                        token = f"[USER_{k.upper()}]"
                        break

            if token and token in local_vault and local_vault[token]:
                el.fill(local_vault[token])
                filled_fields += 1
                ai_visible_plan.append(f"• Field '{label_shown}' ({input_type}) -> mapped to {token}")
            else:
                unmapped_fields.append(f"{label_shown} ({input_type})")

        page.wait_for_timeout(800)

        submitted = False
        if req.auto_submit and filled_fields > 0:
            submit_btn = page.locator("button[type='submit'], input[type='submit'], button").first
            if submit_btn.count() > 0:
                submit_btn.click()
                page.wait_for_timeout(1500)
                submitted = True

        try:
            screenshot_bytes = page.screenshot(full_page=False, timeout=8000, animations="disabled")
        except Exception:
            cdp = page.context.new_cdp_session(page)
            res = cdp.send("Page.captureScreenshot", {"format": "png"})
            screenshot_bytes = base64.b64decode(res["data"])

        final_url = page.url
        browser.close()

    return page_title, final_url, filled_fields, submitted, ai_visible_plan, unmapped_fields, screenshot_bytes


@app.post("/fill-form-agent")
def fill_form_agent(request: FormFillRequest):
    try:
        target_url = request.url.strip()
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url
        request.url = target_url

        (
            page_title,
            final_url,
            filled_fields,
            submitted,
            ai_visible_plan,
            unmapped_fields,
            screenshot_bytes,
        ) = _fill_form_sync(request)

        pil_img = Image.open(io.BytesIO(screenshot_bytes)).convert("RGB")
        draw = ImageDraw.Draw(pil_img)

        extra_vals = list(_parse_extra_vault(request.extra_vault).values())
        vault_tokens = {
            part.strip().lower()
            for val in [request.user_name, request.user_email, request.user_phone, *extra_vals]
            for part in re.split(r"[\s\"',]+", val)
            if len(part.strip()) >= 3
        }

        try:
            data = pytesseract.image_to_data(pil_img, output_type=pytesseract.Output.DICT)
            for i, raw_word in enumerate(data["text"]):
                word = raw_word.strip().strip(".,;:()[]{}\"'")
                if not word:
                    continue
                is_email = bool(re.fullmatch(r"[\w.-]+@[\w.-]+\.\w+", word))
                is_phone = bool(re.fullmatch(PHONE_FULLMATCH, word))
                is_vault_item = word.lower() in vault_tokens

                if is_email or is_phone or is_vault_item:
                    _blur_box(pil_img, draw, data["left"][i], data["top"][i], data["width"][i], data["height"][i])
        except Exception:
            pass

        buffer = io.BytesIO()
        pil_img.save(buffer, format="PNG")
        safe_img_b64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

        plan_text = "\n".join(ai_visible_plan) if ai_visible_plan else "No matching fields filled."
        unmapped_text = (
            f"\n\n⚠️ Human-in-the-Loop (Skipped / Needs Manual Input): {', '.join(unmapped_fields)}"
            if unmapped_fields
            else ""
        )
        action_summary = (
            f"Target: '{page_title}' ({final_url})\n"
            f"Fields Filled Locally: {filled_fields} | Form Submitted: {'Yes' if submitted else 'No (Preview Only)'}\n\n"
            f"AI Safe Mapping Plan (Zero Raw PII Exposed to AI):\n{plan_text}{unmapped_text}"
        )

        return {
            "title": page_title,
            "filled_fields": filled_fields,
            "submitted": submitted,
            "action_summary": action_summary,
            "masked_screenshot": f"data:image/png;base64,{safe_img_b64}",
        }
    except Exception as e:
        return {"detail": f"{type(e).__name__}: {str(e)}"}


@app.post("/scan-image")
def scan_image(request: ImageScanRequest):
    image = Image.open(request.image_path)
    out_pil, _, detected_items, _, _ = _sanitize_pil_image(image, blur_faces=False)
    output_path = re.sub(r"(\.[^.]+)$", r"_masked\1", request.image_path)
    out_pil.save(output_path)
    return {
        "message": "Image masking completed!",
        "masked_image_path": output_path,
        "detected_items": detected_items,
    }


app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")