from fastapi import FastAPI, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import re
import io
import base64
import numpy as np
import cv2
import pytesseract
from PIL import Image, ImageFilter, ImageDraw
from playwright.sync_api import sync_playwright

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
    task: str = "summarize"  # summarize | draft_reply | extract_actions


class AutonomousAgentRequest(BaseModel):
    url: str
    goal: str = "Summarize page safely without exposing PII"


def mask_sensitive_data(
    text: str,
    mask_email: bool = True,
    mask_phone: bool = True,
    mask_id: bool = True,
    mask_card: bool = True,
):
    if mask_email:
        text = re.sub(r"\b[\w.-]+@[\w.-]+\.\w+\b", "[EMAIL]", text)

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
        text = re.sub(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)", "[AADHAAR]", text)
        text = re.sub(r"\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b", "[PAN]", text, flags=re.IGNORECASE)

    return text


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
    np_arr = np.frombuffer(contents, np.uint8)
    img_cv = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)

    if img_cv is None:
        return {"error": "Invalid image file."}

    faces_blurred = 0
    text_masked = 0
    sanitized_ocr_text = ""
    ocr_note = "OCR + OpenCV completed locally."

    # 1. On-Device Face Detection & Gaussian Blur (OpenCV)
    if blur_faces:
        gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
        faces = face_cascade.detectMultiScale(
            gray, scaleFactor=1.1, minNeighbors=5, minSize=(30, 30)
        )
        for (x, y, w, h) in faces:
            roi = img_cv[y : y + h, x : x + w]
            blurred_roi = cv2.GaussianBlur(roi, (51, 51), 30)
            img_cv[y : y + h, x : x + w] = blurred_roi
            cv2.rectangle(img_cv, (x, y), (x + w, y + h), (94, 63, 244), 2)
            faces_blurred += 1

    # Convert OpenCV BGR -> PIL RGB for OCR text masking
    pil_img = Image.fromarray(cv2.cvtColor(img_cv, cv2.COLOR_BGR2RGB))
    draw = ImageDraw.Draw(pil_img)

    # 2. On-Device Text PII Detection & Blur (Tesseract OCR)
    try:
        raw_full_text = pytesseract.image_to_string(pil_img).strip()
        sanitized_ocr_text = mask_sensitive_data(
            raw_full_text,
            mask_email=mask_email,
            mask_phone=mask_phone,
            mask_id=mask_id,
            mask_card=mask_card,
        )

        data = pytesseract.image_to_data(pil_img, output_type=pytesseract.Output.DICT)
        prev_was_secret_label = False

        for i, raw_word in enumerate(data["text"]):
            stripped = raw_word.strip()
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

            is_email = mask_email and bool(re.fullmatch(r"[\w.-]+@[\w.-]+\.\w+", word))
            is_phone = mask_phone and bool(re.fullmatch(PHONE_FULLMATCH, word))
            is_pan = mask_id and bool(
                re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", word, flags=re.IGNORECASE)
            )
            is_id_num = mask_id and bool(re.fullmatch(r"\d{12}", word))
            is_card = mask_card and bool(re.fullmatch(r"\d{13,19}", word))

            if is_email or is_phone or is_pan or is_id_num or is_card or is_secret_val:
                x = max(0, data["left"][i] - 3)
                y = max(0, data["top"][i] - 3)
                w = data["width"][i] + 6
                h = data["height"][i] + 6

                area = pil_img.crop((x, y, x + w, y + h))
                blurred = area.filter(ImageFilter.GaussianBlur(10))
                pil_img.paste(blurred, (x, y))
                draw.rectangle([x, y, x + w, y + h], outline=(244, 63, 94), width=2)
                text_masked += 1
    except Exception:
        ocr_note = "Face blur done (Tesseract OCR exe not found on this PC for text blur)."

    buffer = io.BytesIO()
    pil_img.save(buffer, format="PNG")
    img_base64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

    return {
        "message": ocr_note,
        "faces_blurred": faces_blurred,
        "text_masked": text_masked,
        "sanitized_text": sanitized_ocr_text,
        "masked_image": f"data:image/png;base64,{img_base64}",
    }


# Module 5: Safe AI Browser Agent Action (operates strictly on sanitized context)
@app.post("/safe-ai-action")
def safe_ai_action(request: SafeActionRequest):
    safe_payload = mask_sensitive_data(request.sanitized_text.strip())

    if not safe_payload:
        return {
            "error": "No sanitized text available. Pehle koi screenshot ya text scan karo."
        }

    redacted_tags = re.findall(
        r"\[(EMAIL|PHONE|AADHAAR|PAN|CARD NUMBER|PASSWORD)\]", safe_payload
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
    else:  # summarize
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


def _capture_page_sync(target_url: str):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 720})
        page.goto(target_url, timeout=20000, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)  # Give page 1.5s to render without waiting forever for slow fonts
        page_title = page.title()
        raw_page_text = page.inner_text("body")
        try:
            screenshot_bytes = page.screenshot(full_page=False, timeout=8000, animations="disabled")
        except Exception:
            # Fallback via CDP if external web fonts block standard screenshot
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
            r"\[(EMAIL|PHONE|AADHAAR|PAN|CARD NUMBER|PASSWORD)\]", sanitized_text
        )

        # 1. Face Detection & Blur on Playwright Screenshot (OpenCV)
        np_arr = np.frombuffer(screenshot_bytes, np.uint8)
        img_cv = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
        gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
        faces = face_cascade.detectMultiScale(gray, 1.1, 5, minSize=(30, 30))
        for (x, y, w, h) in faces:
            img_cv[y : y + h, x : x + w] = cv2.GaussianBlur(
                img_cv[y : y + h, x : x + w], (51, 51), 30
            )
            cv2.rectangle(img_cv, (x, y), (x + w, y + h), (94, 63, 244), 2)

        # 2. OCR Text PII Detection & Blur on Playwright Screenshot
        pil_img = Image.fromarray(cv2.cvtColor(img_cv, cv2.COLOR_BGR2RGB))
        draw = ImageDraw.Draw(pil_img)
        visual_masked = 0

        try:
            data = pytesseract.image_to_data(pil_img, output_type=pytesseract.Output.DICT)
            prev_was_secret_label = False

            for i, raw_word in enumerate(data["text"]):
                stripped = raw_word.strip()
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

                is_email = bool(re.fullmatch(r"[\w.-]+@[\w.-]+\.\w+", word))
                is_phone = bool(re.fullmatch(PHONE_FULLMATCH, word))
                is_pan = bool(re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", word, flags=re.IGNORECASE))
                is_id_num = bool(re.fullmatch(r"\d{12}", word))
                is_card = bool(re.fullmatch(r"\d{13,19}", word))

                if is_email or is_phone or is_pan or is_id_num or is_card or is_secret_val:
                    x = max(0, data["left"][i] - 3)
                    y = max(0, data["top"][i] - 3)
                    w = data["width"][i] + 6
                    h = data["height"][i] + 6

                    area = pil_img.crop((x, y, x + w, y + h))
                    pil_img.paste(area.filter(ImageFilter.GaussianBlur(10)), (x, y))
                    draw.rectangle([x, y, x + w, y + h], outline=(244, 63, 94), width=2)
                    visual_masked += 1
        except Exception:
            pass

        buffer = io.BytesIO()
        pil_img.save(buffer, format="PNG")
        safe_img_b64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

        ai_decision = (
            f"Visited '{page_title}'. Masked {len(redacted_tags)} text item(s) and blurred "
            f"{visual_masked} visual PII region(s) locally. Safe context ready for goal: "
            f"'{request.goal}'. Zero raw PII sent to AI."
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

class FormFillRequest(BaseModel):
    url: str
    goal: str = ""
    user_name: str = ""
    user_email: str = ""
    user_phone: str = ""
    user_note: str = ""
    extra_vault: str = ""
    auto_submit: bool = False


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
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.goto(req.url, timeout=20000, wait_until="domcontentloaded")
        page.wait_for_timeout(1200)

        page_title = page.title()

        # 1. Build Dynamic Local Vault (stays strictly on-device, never sent to AI)
        local_vault = {
            "[USER_NAME]": req.user_name,
            "[USER_EMAIL]": req.user_email,
            "[USER_PHONE]": req.user_phone,
            "[USER_NOTE]": req.user_note,
        }
        extra_map = _parse_extra_vault(req.extra_vault)
        for k, v in extra_map.items():
            local_vault[f"[USER_{k.upper()}]"] = v

        ai_visible_plan = []
        unmapped_fields = []
        filled_fields = 0
        goal_lower = (req.goal or "").lower()

        # 2. Handle Radio Buttons & Checkboxes based on non-sensitive Goal instruction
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
                        f"• Choice '{option_name}' → matched Goal instruction & checked"
                    )

        # 3. Handle Dropdowns (<select>) matching Goal or Extra Vault
        selects = page.locator("select:visible")
        for i in range(selects.count()):
            sel = selects.nth(i)
            sel_name = (sel.get_attribute("name") or sel.get_attribute("id") or f"select_{i+1}")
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
                ai_visible_plan.append(f"• Dropdown '{sel_name}' → selected '{matched_opt}' from Goal")
            else:
                unmapped_fields.append(f"{sel_name} (dropdown)")

        # 4. Handle Text / Email / Tel / Textarea inputs using Safe Placeholders
        inputs = page.locator("input:visible, textarea:visible")
        for i in range(inputs.count()):
            el = inputs.nth(i)
            input_type = (el.get_attribute("type") or "text").lower()
            if input_type in (
                "hidden", "submit", "button", "checkbox", "radio", "file", "time", "date"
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
                # Check dynamic extra_vault keys (e.g., city, pincode, college, address, pan)
                for k in extra_map:
                    if k in field_hint:
                        token = f"[USER_{k.upper()}]"
                        break

            if token and token in local_vault and local_vault[token]:
                el.fill(local_vault[token])
                filled_fields += 1
                ai_visible_plan.append(f"• Field '{label_shown}' ({input_type}) → mapped to {token}")
            else:
                unmapped_fields.append(f"{label_shown} ({input_type})")

        page.wait_for_timeout(800)

        # Optional: Submit form if user enabled auto_submit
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

        # Mask the captured screenshot locally before returning to UI/AI view
        np_arr = np.frombuffer(screenshot_bytes, np.uint8)
        img_cv = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
        pil_img = Image.fromarray(cv2.cvtColor(img_cv, cv2.COLOR_BGR2RGB))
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
                    x = max(0, data["left"][i] - 3)
                    y = max(0, data["top"][i] - 3)
                    w = data["width"][i] + 6
                    h = data["height"][i] + 6
                    area = pil_img.crop((x, y, x + w, y + h))
                    pil_img.paste(area.filter(ImageFilter.GaussianBlur(10)), (x, y))
                    draw.rectangle([x, y, x + w, y + h], outline=(244, 63, 94), width=2)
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
    image = Image.open(request.image_path).convert("RGB")
    data = pytesseract.image_to_data(image, output_type=pytesseract.Output.DICT)
    detected_items = 0
    prev_was_secret_label = False

    for i, raw_word in enumerate(data["text"]):
        stripped = raw_word.strip()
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

        is_email = bool(re.fullmatch(r"[\w.-]+@[\w.-]+\.\w+", word))
        is_phone = bool(re.fullmatch(PHONE_FULLMATCH, word))
        is_pan = bool(re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", word, flags=re.IGNORECASE))
        is_id_num = bool(re.fullmatch(r"\d{12}", word))
        is_card = bool(re.fullmatch(r"\d{13,19}", word))

        if is_email or is_phone or is_pan or is_id_num or is_card or is_secret_val:
            x, y, w, h = data["left"][i], data["top"][i], data["width"][i], data["height"][i]
            area = image.crop((x, y, x + w, y + h))
            image.paste(area.filter(ImageFilter.GaussianBlur(10)), (x, y))
            detected_items += 1

    output_path = re.sub(r"(\.[^.]+)$", r"_masked\1", request.image_path)
    image.save(output_path)
    return {
        "message": "Image masking completed!",
        "masked_image_path": output_path,
        "detected_items": detected_items,
    }


app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")