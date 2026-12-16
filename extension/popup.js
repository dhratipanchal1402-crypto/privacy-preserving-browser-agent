const API_BASE = "http://127.0.0.1:8000";
const API_KEY = "privacy-shield-local-2026";

const shieldToggle = document.getElementById("shieldToggle");
const shieldState = document.getElementById("shieldState");
const scanBtn = document.getElementById("scanBtn");
const statusDiv = document.getElementById("status");
const resultDiv = document.getElementById("result");
const permissionDiv = document.getElementById("permission");
const yesBtn = document.getElementById("yesBtn");
const noBtn = document.getElementById("noBtn");

// 1. Live External AI Shield Toggle Sync
chrome.storage.local.get(["shieldEnabled"], (res) => {
    const enabled = res.shieldEnabled !== false;
    shieldToggle.checked = enabled;
    updateShieldLabel(enabled);
});

shieldToggle.addEventListener("change", () => {
    const enabled = shieldToggle.checked;
    chrome.storage.local.set({ shieldEnabled: enabled });
    updateShieldLabel(enabled);
});

function updateShieldLabel(enabled) {
    shieldState.innerText = enabled
        ? "Active — Blocking Text + Face Uploads"
        : "Paused — Shield Temporarily Off";
    shieldState.style.color = enabled ? "#0f766e" : "#dc2626";
}

// 2. Scan Current Webpage Button
scanBtn.addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || tab.url?.startsWith("chrome://") || tab.url?.startsWith("edge://")) {
        statusDiv.style.color = "#dc2626";
        statusDiv.innerText = "❌ Cannot scan browser system pages.";
        return;
    }

    scanBtn.disabled = true;
    scanBtn.innerText = "⏳ Scanning Page...";
    resultDiv.style.display = "none";
    permissionDiv.style.display = "none";
    statusDiv.style.color = "#1d4ed8";
    statusDiv.innerText = "⏳ Scanning current webpage locally...";

    try {
        const [{ result: pageText }] = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: () => document.body.innerText || ""
        });

        const res = await fetch(`${API_BASE}/scan`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-API-Key": API_KEY
            },
            body: JSON.stringify({
                text: pageText.slice(0, 8000),
                mask_email: true,
                mask_phone: true,
                mask_id: true,
                mask_card: true
            })
        });

        if (!res.ok) throw new Error("FastAPI error");
        const data = await res.json();
        const maskedText = data.masked_text || "";

        const sensitiveRegex = /\[(EMAIL|PHONE|AADHAAR|PAN|CARD NUMBER|PASSWORD|DOB|PROFILE LINK|VOTER ID|PASSPORT|DRIVING LICENSE|GOVT ID)\]/;

        resultDiv.style.display = "block";
        resultDiv.innerText = maskedText;

        if (sensitiveRegex.test(maskedText)) {
            statusDiv.style.color = "#b45309";
            statusDiv.innerText = "⚠️ Sensitive information detected!";
            permissionDiv.style.display = "block";
        } else {
            statusDiv.style.color = "#0f766e";
            statusDiv.innerText = "✅ No sensitive PII detected on this page.";
        }
    } catch (err) {
        statusDiv.style.color = "#dc2626";
        statusDiv.innerText = "❌ Scan failed. Check FastAPI server (uvicorn).";
    } finally {
        scanBtn.disabled = false;
        scanBtn.innerText = "🔍 Scan Current Page";
    }
});

// 3. "Yes, Mask" -> Replaces PII directly on the live webpage DOM!
yesBtn.addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) return;

    try {
        const [{ result: maskedCount }] = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: () => {
                const rules = [
                    { regex: /\b[\w.-]+@[\w.-]+\.\w+\b/g, token: "[EMAIL]" },
                    { regex: /(?:https?:\/\/)?(?:www\.)?(?:linkedin\.com\/in\/[^\s,;]+|github\.com\/[^\s,;]+)/gi, token: "[PROFILE LINK]" },
                    { regex: /\b(?:\d{1,2}[\/\-\.]\d{1,2}[\/\-\.](?:19|20)\d{2}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*[\s,\-]+(?:19|20)\d{2})\b/gi, token: "[DOB]" },
                    { regex: /(?<!\d)(?:\+\d{1,3}[ -]?(?:\(\d{1,4}\)|\d{1,4})(?:[ -]?\d{2,5}){2,3}|\(\d{3}\)[ -]?\d{3}[ -]?\d{4}|(?:91|1|44|971|61|49)[ -]?\d{8,10}|(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3}))(?!\d)/g, token: "[PHONE]" },
                    { regex: /(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)/g, token: "[AADHAAR]" },
                    { regex: /\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b/gi, token: "[PAN]" },
                    { regex: /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, token: "[CARD NUMBER]" }
                ];

                let count = 0;
                const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
                let node;

                while ((node = walker.nextNode())) {
                    const tag = node.parentElement?.tagName;
                    if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT") continue;

                    let text = node.nodeValue;
                    let changed = false;

                    for (const { regex, token } of rules) {
                        const matches = text.match(regex);
                        if (matches) {
                            count += matches.length;
                            text = text.replace(regex, token);
                            changed = true;
                        }
                    }

                    if (changed) {
                        node.nodeValue = text;
                    }
                }

                document.querySelectorAll("input, textarea").forEach((el) => {
                    if (el.type === "hidden" || el.type === "submit" || el.type === "button") return;
                    let val = el.value || "";
                    let changed = false;
                    for (const { regex, token } of rules) {
                        if (regex.test(val)) {
                            val = val.replace(regex, token);
                            changed = true;
                        }
                    }
                    if (changed) el.value = val;
                });

                return count;
            }
        });

        permissionDiv.style.display = "none";
        statusDiv.style.color = "#0f766e";
        statusDiv.innerText = `✅ Masked ${maskedCount} item(s) directly on the webpage!`;
    } catch (err) {
        statusDiv.style.color = "#dc2626";
        statusDiv.innerText = "❌ Could not mask this webpage.";
    }
});

// 4. "No, Skip" -> Leaves webpage untouched
noBtn.addEventListener("click", () => {
    permissionDiv.style.display = "none";
    statusDiv.style.color = "#475569";
    statusDiv.innerText = "⏭️ Skipped masking — webpage left unchanged.";
});