// PrivacyAI — On-Device External AI Text & Image Shield with Live Yes/No Consent

let shieldEnabled = true;
let isModalOpen = false;
let allowedUnmaskedText = null;

function syncShieldToPage() {
    window.postMessage(
        { source: "PRIVACYAI_EXT", type: "SHIELD_STATE", enabled: shieldEnabled },
        "*"
    );
}

function updateBadgeState() {
    const badge = document.getElementById("privacyai-badge");
    if (!badge) return;
    if (shieldEnabled) {
        badge.textContent = "🛡️ PrivacyAI Shield Active (Text + Image)";
        badge.style.background = "linear-gradient(135deg, #071614, #0f766e)";
        badge.style.borderColor = "#10b981";
        badge.style.color = "#ecfdf5";
    } else {
        badge.textContent = "⏸️ PrivacyAI Shield Paused";
        badge.style.background = "#1e293b";
        badge.style.borderColor = "#94a3b8";
        badge.style.color = "#cbd5e1";
    }
}

chrome.storage.local.get({ shieldEnabled: true }, (res) => {
    shieldEnabled = res.shieldEnabled;
    updateBadgeState();
    syncShieldToPage();
});

chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.shieldEnabled) {
        shieldEnabled = changes.shieldEnabled.newValue;
        updateBadgeState();
        syncShieldToPage();
        showToast(
            shieldEnabled
                ? "🛡️ PrivacyAI Shield resumed!"
                : "⏸️ PrivacyAI Shield paused by user."
        );
    }
});

function askUserConsent({ title, message, preview = "", yesLabel = "Yes, Mask", noLabel = "No, Keep Original" }) {
    return new Promise((resolve) => {
        const old = document.getElementById("privacyai-modal-overlay");
        if (old) old.remove();

        isModalOpen = true;

        const overlay = document.createElement("div");
        overlay.id = "privacyai-modal-overlay";
        Object.assign(overlay.style, {
            position: "fixed",
            inset: "0",
            background: "rgba(3, 12, 11, 0.72)",
            backdropFilter: "blur(4px)",
            zIndex: "2147483647",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontFamily: "Segoe UI, system-ui, sans-serif"
        });

        const box = document.createElement("div");
        Object.assign(box.style, {
            width: "min(420px, 92vw)",
            background: "#071614",
            border: "1px solid #10b981",
            borderRadius: "16px",
            padding: "20px",
            color: "#ecf7f5",
            boxShadow: "0 18px 45px rgba(0,0,0,0.65)"
        });

        const heading = document.createElement("div");
        heading.textContent = title;
        Object.assign(heading.style, {
            fontSize: "16px",
            fontWeight: "700",
            color: "#34d399",
            marginBottom: "8px"
        });

        const desc = document.createElement("div");
        desc.textContent = message;
        Object.assign(desc.style, {
            fontSize: "13.5px",
            lineHeight: "1.5",
            color: "#d1ece6",
            marginBottom: preview ? "12px" : "18px"
        });

        box.appendChild(heading);
        box.appendChild(desc);

        if (preview) {
            const pre = document.createElement("div");
            pre.textContent = preview.length > 260 ? preview.slice(0, 260) + "..." : preview;
            Object.assign(pre.style, {
                background: "#0d2420",
                border: "1px solid rgba(16, 185, 129, 0.25)",
                borderRadius: "10px",
                padding: "10px 12px",
                fontSize: "12.5px",
                lineHeight: "1.45",
                color: "#a7f3d0",
                maxHeight: "120px",
                overflowY: "auto",
                whiteSpace: "pre-wrap",
                marginBottom: "16px"
            });
            box.appendChild(pre);
        }

        const btnRow = document.createElement("div");
        Object.assign(btnRow.style, {
            display: "flex",
            gap: "10px",
            flexWrap: "wrap"
        });

        const makeBtn = (text, bg, color, border = "none") => {
            const b = document.createElement("button");
            b.type = "button";
            b.textContent = text;
            Object.assign(b.style, {
                flex: "1",
                padding: "10px 12px",
                borderRadius: "10px",
                border,
                background: bg,
                color,
                fontSize: "13px",
                fontWeight: "600",
                cursor: "pointer"
            });
            return b;
        };

        const yesBtn = makeBtn(yesLabel, "linear-gradient(135deg, #0f766e, #10b981)", "#ffffff");
        const noBtn = makeBtn(noLabel, "#162e2a", "#fde68a", "1px solid #3c5f59");
        const cancelBtn = makeBtn("Cancel", "transparent", "#94a3b8", "1px solid #334155");
        cancelBtn.style.flex = "0 0 auto";

        const finish = (choice) => {
            isModalOpen = false;
            document.removeEventListener("keydown", onEsc, true);
            overlay.remove();
            resolve(choice);
        };

        const onEsc = (ev) => {
            if (ev.key === "Escape") {
                ev.preventDefault();
                ev.stopImmediatePropagation();
                finish("cancel");
            }
        };

        yesBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            finish("yes");
        });
        noBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            finish("no");
        });
        cancelBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            finish("cancel");
        });

        document.addEventListener("keydown", onEsc, true);
        btnRow.appendChild(yesBtn);
        btnRow.appendChild(noBtn);
        btnRow.appendChild(cancelBtn);
        box.appendChild(btnRow);
        overlay.appendChild(box);
        document.body.appendChild(overlay);
    });
}

function maskPII(text) {
    let masked = text;
    masked = masked.replace(/\b[\w.-]+@[\w.-]+\.\w+\b/g, "[EMAIL]");
    masked = masked.replace(
        /\b(password|passwd|pwd|passcode|pass|pin|otp|secret|api[_ -]?key|token)\s*[:=\-]\s*([^\s,;\n]+)/gi,
        "$1: [PASSWORD]"
    );
    masked = masked.replace(
        /\b(password|passwd|pwd|passcode|pin|otp)\s+(is|hai)\s+([^\s,;\n]+)/gi,
        "$1 $2 [PASSWORD]"
    );
    masked = masked.replace(/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, "[CARD NUMBER]");
    masked = masked.replace(/(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)/g, "[AADHAAR]");
    masked = masked.replace(
        /(?<!\d)(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3})(?!\d)/g,
        "[PHONE]"
    );
    masked = masked.replace(/\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b/gi, "[PAN]");
    return masked;
}

function findChatInput() {
    const active = document.activeElement;
    if (active && (active.tagName === "TEXTAREA" || active.isContentEditable)) {
        return active;
    }
    return (
        document.querySelector("#prompt-textarea") ||
        document.querySelector(".ProseMirror[contenteditable='true']") ||
        document.querySelector(".ql-editor[contenteditable='true']") ||
        document.querySelector("div[contenteditable='true'][role='textbox']") ||
        document.querySelector("textarea")
    );
}

function getInputText(el) {
    if (!el) return "";
    return el.tagName === "TEXTAREA" || el.tagName === "INPUT"
        ? el.value
        : el.innerText;
}

function replaceInputText(el, newText) {
    if (!el) return;
    el.focus();
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
        const setter = Object.getOwnPropertyDescriptor(
            window.HTMLTextAreaElement.prototype,
            "value"
        )?.set;
        if (setter && el.tagName === "TEXTAREA") setter.call(el, newText);
        else el.value = newText;
        el.dispatchEvent(new Event("input", { bubbles: true }));
    } else if (el.isContentEditable) {
        const sel = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(el);
        sel.removeAllRanges();
        sel.addRange(range);
        document.execCommand("insertText", false, newText);
    }
}

function fileToDataUrl(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

function dataUrlToFile(dataUrl, originalName) {
    const [header, b64] = dataUrl.split(",");
    const mime = (header.match(/:(.*?);/) || [])[1] || "image/png";
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const cleanName = originalName.replace(/\.[^.]+$/, "") + "_safe.png";
    return new File([bytes], cleanName, { type: mime });
}

function scanDataUrlViaBackground(dataUrl, fileName) {
    return new Promise((resolve) => {
        chrome.runtime.sendMessage(
            { type: "SCAN_IMAGE", dataUrl, fileName },
            (res) => {
                if (chrome.runtime.lastError || !res || !res.ok || !res.data?.masked_image) {
                    resolve({ ok: false });
                    return;
                }
                resolve({
                    ok: true,
                    maskedImage: res.data.masked_image,
                    faces: res.data.faces_blurred || 0,
                    texts: res.data.text_masked || 0
                });
            }
        );
    });
}

async function sanitizeImageLocally(file) {
    const dataUrl = await fileToDataUrl(file);
    const res = await scanDataUrlViaBackground(dataUrl, file.name);
    if (!res.ok) return { ok: false };
    return {
        ok: true,
        file: dataUrlToFile(res.maskedImage, file.name),
        faces: res.faces,
        texts: res.texts
    };
}

function addShieldBadge() {
    if (document.getElementById("privacyai-badge")) return;
    const badge = document.createElement("div");
    badge.id = "privacyai-badge";
    Object.assign(badge.style, {
        position: "fixed",
        top: "10px",
        left: "50%",
        transform: "translateX(-50%)",
        zIndex: "999999",
        border: "1px solid #10b981",
        padding: "5px 14px",
        borderRadius: "999px",
        fontSize: "12px",
        fontWeight: "600",
        fontFamily: "Segoe UI, sans-serif",
        boxShadow: "0 4px 14px rgba(0,0,0,0.35)",
        pointerEvents: "none"
    });
    document.body.appendChild(badge);
    updateBadgeState();
}

function showToast(message, isError = false) {
    let toast = document.getElementById("privacyai-toast");
    if (!toast) {
        toast = document.createElement("div");
        toast.id = "privacyai-toast";
        Object.assign(toast.style, {
            position: "fixed",
            top: "48px",
            left: "50%",
            transform: "translateX(-50%)",
            zIndex: "999999",
            padding: "10px 18px",
            borderRadius: "10px",
            fontSize: "13px",
            fontWeight: "600",
            fontFamily: "Segoe UI, sans-serif",
            boxShadow: "0 8px 24px rgba(0,0,0,0.45)",
            transition: "opacity 0.3s ease"
        });
        document.body.appendChild(toast);
    }
    toast.style.background = isError ? "#3b0a14" : "#071614";
    toast.style.color = isError ? "#fda4af" : "#34d399";
    toast.style.border = isError ? "1px solid #f43f5e" : "1px solid #10b981";
    toast.textContent = message;
    toast.style.opacity = "1";
    clearTimeout(window.__privacyAiToastTimer);
    window.__privacyAiToastTimer = setTimeout(() => {
        toast.style.opacity = "0";
    }, 4000);
}

// A. Bridge for page_hook.js (File Upload '+' Button) with Yes/No Consent
window.addEventListener("message", async (e) => {
    if (e.source !== window || !e.data || e.data.source !== "PRIVACYAI_PAGE") return;
    if (e.data.type !== "BLUR_BATCH_REQ") return;

    const choice = await askUserConsent({
        title: "🛡️ Image Upload Privacy Check",
        message: "Do you want PrivacyAI to scan & blur faces and sensitive text locally before attaching this image?",
        yesLabel: "✅ Yes, Blur & Attach",
        noLabel: "⚠️ No, Keep Original"
    });

    if (choice === "cancel") {
        showToast("🚫 Image upload cancelled.");
        window.postMessage(
            { source: "PRIVACYAI_EXT", type: "BLUR_BATCH_RES", reqId: e.data.reqId, ok: false },
            "*"
        );
        return;
    }

    if (choice === "no") {
        showToast("⏭️ Blurring skipped. Attaching original image.");
        window.postMessage(
            { source: "PRIVACYAI_EXT", type: "BLUR_BATCH_RES", reqId: e.data.reqId, ok: true, mode: "original" },
            "*"
        );
        return;
    }

    showToast("🛡️ Scanning & blurring face/PII locally on your device...");

    const results = [];
    let totalFaces = 0;
    let totalTexts = 0;

    for (const img of e.data.images) {
        const res = await scanDataUrlViaBackground(img.dataUrl, img.fileName);
        if (!res.ok) {
            showToast("❌ Image blocked! Start local FastAPI server (uvicorn) first.", true);
            window.postMessage(
                { source: "PRIVACYAI_EXT", type: "BLUR_BATCH_RES", reqId: e.data.reqId, ok: false },
                "*"
            );
            return;
        }
        results.push({
            index: img.index,
            fileName: img.fileName,
            maskedImage: res.maskedImage
        });
        totalFaces += res.faces;
        totalTexts += res.texts;
    }

    showToast(`🛡️ Safe image ready! Blurred ${totalFaces} face(s) & ${totalTexts} PII item(s).`);
    window.postMessage(
        { source: "PRIVACYAI_EXT", type: "BLUR_BATCH_RES", reqId: e.data.reqId, ok: true, mode: "blurred", results },
        "*"
    );
});

// B. Intercept DRAG & DROP Images with Yes/No Consent
document.addEventListener("drop", async (e) => {
    if (!shieldEnabled || isModalOpen) return;
    if (window.__privacyAiSkipDrop) {
        window.__privacyAiSkipDrop = false;
        return;
    }

    const files = Array.from(e.dataTransfer?.files || []);
    if (!files.some((f) => f.type.startsWith("image/"))) return;

    const dropTarget = e.target;
    e.preventDefault();
    e.stopImmediatePropagation();

    const choice = await askUserConsent({
        title: "🛡️ Dropped Image Privacy Check",
        message: "Blur faces and sensitive details in this dropped image before attaching?",
        yesLabel: "✅ Yes, Blur & Attach",
        noLabel: "⚠️ No, Keep Original"
    });

    if (choice === "cancel") {
        showToast("🚫 Dropped image cancelled.");
        return;
    }

    const dt = new DataTransfer();

    if (choice === "no") {
        files.forEach((f) => dt.items.add(f));
        window.__privacyAiSkipDrop = true;
        dropTarget.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
        showToast("⏭️ Blurring skipped. Attached original image.");
        return;
    }

    showToast("🛡️ Blurring dropped image locally before attaching...");
    let totalFaces = 0;
    let totalTexts = 0;

    for (const file of files) {
        if (file.type.startsWith("image/")) {
            const result = await sanitizeImageLocally(file);
            if (!result.ok) {
                showToast("❌ Dropped image blocked! Start local FastAPI server first.", true);
                return;
            }
            dt.items.add(result.file);
            totalFaces += result.faces;
            totalTexts += result.texts;
        } else {
            dt.items.add(file);
        }
    }

    window.__privacyAiSkipDrop = true;
    dropTarget.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
    showToast(`🛡️ Dropped safe image! Blurred ${totalFaces} face(s) & ${totalTexts} PII item(s).`);
}, true);

// C. Intercept PASTE (Text + Image) with Yes/No Consent
document.addEventListener("paste", async (e) => {
    if (!shieldEnabled || isModalOpen) return;
    if (window.__privacyAiSkipPaste) {
        window.__privacyAiSkipPaste = false;
        return;
    }

    const items = Array.from(e.clipboardData?.items || []);
    const imgFiles = items
        .filter((it) => it.type.startsWith("image/"))
        .map((it) => it.getAsFile())
        .filter(Boolean);

    if (imgFiles.length > 0) {
        const pasteTarget = findChatInput() || e.target;
        e.preventDefault();
        e.stopImmediatePropagation();

        const choice = await askUserConsent({
            title: "🛡️ Pasted Image Privacy Check",
            message: "Blur faces and sensitive details in this pasted screenshot before attaching?",
            yesLabel: "✅ Yes, Blur & Paste",
            noLabel: "⚠️ No, Keep Original"
        });

        if (choice === "cancel") {
            showToast("🚫 Image paste cancelled.");
            return;
        }

        const dt = new DataTransfer();

        if (choice === "no") {
            imgFiles.forEach((f) => dt.items.add(f));
            window.__privacyAiSkipPaste = true;
            pasteTarget.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt }));
            showToast("⏭️ Blurring skipped. Pasted original image.");
            return;
        }

        showToast("🛡️ Blurring pasted screenshot locally before attaching...");
        let totalFaces = 0;
        let totalTexts = 0;

        for (const file of imgFiles) {
            const result = await sanitizeImageLocally(file);
            if (!result.ok) {
                showToast("❌ Pasted image blocked! Start local FastAPI server first.", true);
                return;
            }
            dt.items.add(result.file);
            totalFaces += result.faces;
            totalTexts += result.texts;
        }

        window.__privacyAiSkipPaste = true;
        pasteTarget.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt }));
        showToast(`🛡️ Pasted safe image! Blurred ${totalFaces} face(s) & ${totalTexts} PII item(s).`);
        return;
    }

    const inputEl = findChatInput();
    if (!inputEl) return;
    const pasted = (e.clipboardData || window.clipboardData).getData("text/plain");
    if (!pasted) return;

    const masked = maskPII(pasted);
    if (masked !== pasted) {
        e.preventDefault();
        e.stopImmediatePropagation();

        const choice = await askUserConsent({
            title: "🛡️ Sensitive Text Detected",
            message: "Mask personal details (Email, Phone, PAN, Aadhaar, Password) before pasting?",
            preview: masked,
            yesLabel: "✅ Yes, Mask PII",
            noLabel: "⚠️ No, Paste Original"
        });

        if (choice === "cancel") {
            showToast("🚫 Paste cancelled.");
            return;
        }

        inputEl.focus();
        if (choice === "yes") {
            document.execCommand("insertText", false, masked);
            showToast("🛡️ Sensitive text masked before pasting!");
        } else {
            allowedUnmaskedText = pasted;
            document.execCommand("insertText", false, pasted);
            showToast("⏭️ Masking skipped. Original text pasted.");
        }
    }
}, true);

async function handleSensitiveSubmit(inputEl, raw, masked) {
    const choice = await askUserConsent({
        title: "🛡️ Sensitive Data Before Sending",
        message: "Sensitive details were found in your prompt. Do you want to mask them before sending to AI?",
        preview: masked,
        yesLabel: "✅ Yes, Mask PII",
        noLabel: "⚠️ No, Keep Original"
    });

    if (choice === "yes") {
        replaceInputText(inputEl, masked);
        showToast("🛡️ PII masked! Press Enter / Send again to send safely.");
    } else if (choice === "no") {
        allowedUnmaskedText = raw;
        showToast("⏭️ Masking skipped. Press Enter / Send again to send original.");
    } else {
        showToast("🚫 Sending paused.");
    }
}

// D. Intercept ENTER key
document.addEventListener("keydown", (e) => {
    if (!shieldEnabled || isModalOpen) return;
    if (e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.altKey) {
        const inputEl = findChatInput();
        if (!inputEl) return;
        const raw = getInputText(inputEl);
        if (!raw || !raw.trim()) return;

        if (allowedUnmaskedText && raw.trim() === allowedUnmaskedText.trim()) {
            allowedUnmaskedText = null;
            return;
        }

        const masked = maskPII(raw);
        if (masked !== raw) {
            e.preventDefault();
            e.stopImmediatePropagation();
            handleSensitiveSubmit(inputEl, raw, masked);
        }
    }
}, true);

// E. Intercept SEND button click
document.addEventListener("click", (e) => {
    if (!shieldEnabled || isModalOpen) return;
    const btn = e.target.closest("button");
    if (!btn) return;
    const meta = (
        (btn.getAttribute("aria-label") || "") + " " +
        (btn.getAttribute("data-testid") || "") + " " +
        (btn.innerText || "")
    ).toLowerCase();

    if (!(meta.includes("send") || meta.includes("submit") || btn.type === "submit")) return;

    const inputEl = findChatInput();
    if (!inputEl) return;
    const raw = getInputText(inputEl);
    if (!raw || !raw.trim()) return;

    if (allowedUnmaskedText && raw.trim() === allowedUnmaskedText.trim()) {
        allowedUnmaskedText = null;
        return;
    }

    const masked = maskPII(raw);
    if (masked !== raw) {
        e.preventDefault();
        e.stopImmediatePropagation();
        handleSensitiveSubmit(inputEl, raw, masked);
    }
}, true);

addShieldBadge();