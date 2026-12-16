# Privacy-Preserving AI Browser Agent

An on-device computer vision, multi-document redaction, and browser automation layer that masks sensitive visual and textual PII locally before sharing context with external AI tools.

## 5-Module Architecture Pipeline
1. **Capture Webpage / Document** – Accepts live URLs, web forms, screenshots, photos, PDFs, DOCX, XLSX, CSV, and text files locally.
2. **On-Device Computer Vision & Document Parsing** – Uses OpenCV Haar Cascade for local face detection, Tesseract OCR (with automatic orientation/tilt correction) for visual text extraction, and local parsers for multi-page documents.
3. **Deterministic PII Detection** – Identifies Emails, International/Indian Phone Numbers, Aadhaar, PAN, Voter ID, Passport, Driving License, DOB, Profile Links, Passwords/Tokens, and Card Numbers via rule-based regex and context-aware label matching.
4. **Local Masking & Blurring** – Applies Gaussian blur to faces and sensitive bounding boxes on-device and substitutes text with safe tokens (`[EMAIL]`, `[PHONE]`, `[PAN]`, etc.) with **0 bytes of raw PII leaked**.
5. **Safe AI & Browser Automation** – Executes webpage summarization and local vault-based form filling strictly using sanitized payloads and non-sensitive placeholders (`[USER_NAME]`, `[USER_EMAIL]`, etc.).

## Security & Privacy Controls
- **Backend API Authentication (`X-API-Key`)** – Enforces header-based token verification across scanning and automation endpoints to prevent unauthorized access.
- **SSRF & Network Safeguards** – Validates target URLs in Playwright automation and blocks `localhost`, `127.0.0.1`, private network IPs (`192.168.x.x`), and `file://` schemes.
- **Human-in-the-Loop Approval** – Requires explicit user confirmation (`Yes/No`) before live webpage DOM masking in the browser extension or automated form submission.

## Rule-Based Automation vs. LLM Scope
- **Current Implementation**: Deterministic rule-based PII redaction, OpenCV/Tesseract visual masking, and rule-based Playwright field mapping using local vault placeholders.
- **Pluggable AI Layer**: External LLMs only ever receive sanitized text containing non-sensitive placeholders—ensuring zero raw PII exposure.

## Tech Stack
- **Backend**: Python, FastAPI, Uvicorn, Playwright
- **Computer Vision & Document Processing**: OpenCV (`cv2`), Tesseract OCR (`pytesseract`), Pillow (`PIL`), `pypdfium2`, `python-docx`, `openpyxl`
- **Frontend & Browser Extension**: HTML5, CSS3 (Clean Blue SaaS Dashboard), Vanilla JavaScript, Manifest V3 Extension
- **Testing**: `pytest`, FastAPI `TestClient`

## Key Features
- **Side-by-Side Comparison**: Live Original vs. Protected Safe preview with one-click download for redacted images and documents.
- **Multi-Format Protection**: Supports images, rotated/dark-mode ID cards, PDFs, Word (`.docx`), Excel (`.xlsx`), CSV, and plain text.
- **Private Auto-Fill Form Agent**: Maps local user details into web forms without exposing raw PII to external AI models.
- **PrivacyAI Shield Extension**: Scans active browser tabs and masks sensitive PII directly on the live webpage after user approval.
- **Real-Time Privacy Settings & Audit Log**: Toggle individual redaction rules and track session protection counts.

## How to Run Locally
1. **Install Tesseract OCR (Windows)**: Install from UB-Mannheim Tesseract at `C:\Program Files\Tesseract-OCR\tesseract.exe` (automatically detected on Linux/Docker).
2. **Install Python Dependencies**:
   ```bash
   pip install -r requirements.txt
   playwright install chromium