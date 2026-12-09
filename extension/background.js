function dataUrlToBlob(dataUrl) {
    const [header, b64] = dataUrl.split(",");
    const mime = (header.match(/:(.*?);/) || [])[1] || "image/png";
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return new Blob([bytes], { type: mime });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === "SCAN_IMAGE") {
        (async () => {
            try {
                const blob = dataUrlToBlob(msg.dataUrl);
                const formData = new FormData();
                formData.append("file", blob, msg.fileName || "upload.png");
                formData.append("mask_email", "true");
                formData.append("mask_phone", "true");
                formData.append("mask_id", "true");
                formData.append("mask_card", "true");
                formData.append("blur_faces", "true");

                const res = await fetch("http://127.0.0.1:8000/scan-image-upload", {
                    method: "POST",
                    body: formData
                });

                if (!res.ok) throw new Error("Backend error " + res.status);
                const data = await res.json();
                sendResponse({ ok: true, data });
            } catch (err) {
                sendResponse({ ok: false, error: err.message });
            }
        })();
        return true;
    }
});