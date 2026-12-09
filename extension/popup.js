let currentTabId;

const shieldToggle = document.getElementById("shieldToggle");
const shieldState = document.getElementById("shieldState");

function updateShieldUI(enabled) {
    shieldToggle.checked = enabled;
    shieldState.textContent = enabled
        ? "Active — Blocking Text + Face Uploads"
        : "Paused — External AI Shield is OFF";
    shieldState.style.color = enabled ? "#34d399" : "#fda4af";
}

chrome.storage.local.get({ shieldEnabled: true }, (res) => {
    updateShieldUI(res.shieldEnabled);
});

shieldToggle.addEventListener("change", () => {
    const enabled = shieldToggle.checked;
    chrome.storage.local.set({ shieldEnabled: enabled }, () => {
        updateShieldUI(enabled);
    });
});

function applyLocalMask(text) {
    const patterns = [
        [/\b[\w.-]+@[\w.-]+\.\w+\b/g, "[EMAIL]"],
        [/\b(password|passwd|pwd|passcode|pass|pin|otp|secret|api[_ -]?key|token)\s*[:=\-]\s*([^\s,;\n]+)/gi, "$1: [PASSWORD]"],
        [/\b(password|passwd|pwd|passcode|pin|otp)\s+(is|hai)\s+([^\s,;\n]+)/gi, "$1 $2 [PASSWORD]"],
        [/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, "[CARD NUMBER]"],
        [/(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)/g, "[AADHAAR]"],
        [/(?<!\d)(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3})(?!\d)/g, "[PHONE]"],
        [/\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b/gi, "[PAN]"]
    ];

    let masked = text;
    patterns.forEach(([regex, replacement]) => {
        masked = masked.replace(regex, replacement);
    });
    return masked;
}

document.getElementById("scanBtn").addEventListener("click", async () => {
    const status = document.getElementById("status");
    const result = document.getElementById("result");
    const permission = document.getElementById("permission");

    permission.style.display = "none";
    status.textContent = "⏳ Scanning page locally...";
    result.style.display = "none";
    result.textContent = "";

    try {
        const [tab] = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        currentTabId = tab.id;

        const [page] = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: () => document.body.innerText
        });

        const response = await fetch("http://127.0.0.1:8000/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text: page.result })
        });

        if (!response.ok) throw new Error("Backend error");

        const data = await response.json();
        const combinedMasked = applyLocalMask(data.masked_text || page.result);

        if (combinedMasked === page.result) {
            status.textContent = "✅ No sensitive information detected!";
            return;
        }

        status.textContent = "⚠️ Sensitive information detected!";
        result.textContent = combinedMasked.substring(0, 1000);
        result.style.display = "block";

        permission.style.display = "block";
    } catch (error) {
        status.textContent = "❌ Scan failed. Check FastAPI server (uvicorn).";
        console.error(error);
    }
});

document.getElementById("yesBtn").addEventListener("click", async () => {
    try {
        await chrome.scripting.executeScript({
            target: { tabId: currentTabId },
            func: () => {
                const patterns = [
                    [/\b[\w.-]+@[\w.-]+\.\w+\b/g, "[EMAIL]"],
                    [/\b(password|passwd|pwd|passcode|pass|pin|otp|secret|api[_ -]?key|token)\s*[:=\-]\s*([^\s,;\n]+)/gi, "$1: [PASSWORD]"],
                    [/\b(password|passwd|pwd|passcode|pin|otp)\s+(is|hai)\s+([^\s,;\n]+)/gi, "$1 $2 [PASSWORD]"],
                    [/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, "[CARD NUMBER]"],
                    [/(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)/g, "[AADHAAR]"],
                    [/(?<!\d)(?:\+91[ -]?)?[6-9](?:\d{9}|\d{4}[ -]\d{5}|\d{2}[ -]\d{3}[ -]\d{4}|\d{3}[ -]\d{3}[ -]\d{3})(?!\d)/g, "[PHONE]"],
                    [/\b[A-Z]{5}\s?\d{4}\s?[A-Z]\b/gi, "[PAN]"]
                ];

                const walker = document.createTreeWalker(
                    document.body,
                    NodeFilter.SHOW_TEXT
                );

                let node;
                while ((node = walker.nextNode())) {
                    if (!node.parentElement || node.parentElement.closest("script, style, noscript")) {
                        continue;
                    }
                    patterns.forEach(([regex, replacement]) => {
                        node.nodeValue = node.nodeValue.replace(regex, replacement);
                    });
                }
            }
        });

        document.getElementById("status").textContent =
            "✅ Sensitive information masked successfully!";
        document.getElementById("permission").style.display = "none";
    } catch (error) {
        document.getElementById("status").textContent = "❌ Masking failed on this page.";
        console.error(error);
    }
});

document.getElementById("noBtn").addEventListener("click", () => {
    document.getElementById("permission").style.display = "none";
    document.getElementById("status").textContent =
        "⏭️ Masking skipped. No changes made.";
});