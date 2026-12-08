# Privacy-Preserving AI Browser Agent

An on-device computer vision and PII redaction layer that masks sensitive visual and textual data locally before sharing context with an AI browser agent.

## 5-Module Architecture Pipeline
1. **Capture Webpage / Screenshot** – Accepts screenshots, photos, or webpage text locally.
2. **On-Device Computer Vision** – Uses OpenCV Haar Cascade for local face detection and Tesseract OCR for text extraction.
3. **PII Detection** – Identifies emails, Indian phone numbers (+91), PAN/Aadhaar IDs, and card numbers via regex rules.
4. **Local Masking & Blurring** – Applies Gaussian blur to faces and sensitive text bounding boxes on-device (`0 Bytes` cloud PII leak).
5. **Safe AI Action** – Passes only sanitized context to the AI agent to summarize, draft replies, or extract safe actions.

## Tech Stack
- **Backend:** Python, FastAPI, Uvicorn
- **Computer Vision & OCR:** OpenCV (`cv2`), Tesseract OCR (`pytesseract`), Pillow (PIL)
- **Frontend Dashboard:** HTML5, CSS3 (Obsidian Pine & Cyber Teal theme), Vanilla JavaScript

## Key Features
- Side-by-side **Raw View vs. Sanitized View** live preview with downloadable redacted images.
- Live **Privacy Rule Toggles** (Email, Phone, PAN/ID, Card Numbers, Faces) synced with both text and visual scanners.
- **Module 5 Safe AI Agent** executing tasks strictly on redacted payloads.
- Real-time **Privacy Audit Log** and scan counters.

## How to Run Locally
1. **Install Tesseract OCR (Windows):** Install from [UB-Mannheim Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) at `C:\Program Files\Tesseract-OCR\tesseract.exe`.
2. **Install Python Dependencies:** `pip install -r requirements.txt`
3. **Start the FastAPI Server:** `python -m uvicorn main:app --reload`
4. **Open the Dashboard:** Visit `[http://127.0.0.1:8000](http://127.0.0.1:8000)` in your browser.