// PrivacyAI — MAIN World Hook (Catches Detached & Shadow DOM Image Uploads on ChatGPT/Gemini)
(function () {
    let shieldEnabled = true;
    const hookedRoots = new WeakSet();
    const pendingReqs = new Map();

    window.addEventListener("message", (e) => {
        if (e.source !== window || !e.data || e.data.source !== "PRIVACYAI_EXT") return;
        if (e.data.type === "SHIELD_STATE") {
            shieldEnabled = e.data.enabled;
        } else if (e.data.type === "BLUR_BATCH_RES") {
            const resolve = pendingReqs.get(e.data.reqId);
            if (resolve) {
                pendingReqs.delete(e.data.reqId);
                resolve(e.data);
            }
        }
    });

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

    async function handleFileChange(e) {
        if (!shieldEnabled) return;
        const input = e.target;
        if (!input || input.tagName !== "INPUT" || input.type !== "file") return;

        if (input.dataset.privacyAiClean === "1") {
            input.dataset.privacyAiClean = "0";
            return;
        }

        const files = Array.from(input.files || []);
        if (!files.some((f) => f.type.startsWith("image/"))) return;

        e.preventDefault();
        e.stopImmediatePropagation();

        const images = [];
        for (let i = 0; i < files.length; i++) {
            if (files[i].type.startsWith("image/")) {
                const dataUrl = await fileToDataUrl(files[i]);
                images.push({ index: i, dataUrl, fileName: files[i].name });
            }
        }

        const reqId = Date.now() + "_" + Math.random().toString(36).slice(2);
        const res = await new Promise((resolve) => {
            pendingReqs.set(reqId, resolve);
            window.postMessage(
                { source: "PRIVACYAI_PAGE", type: "BLUR_BATCH_REQ", reqId, images },
                "*"
            );
        });

        if (!res || !res.ok) {
            input.value = "";
            return;
        }

        const blurredMap = new Map();
        for (const item of res.results) {
            blurredMap.set(item.index, dataUrlToFile(item.maskedImage, item.fileName));
        }

        const dt = new DataTransfer();
        for (let i = 0; i < files.length; i++) {
            dt.items.add(blurredMap.has(i) ? blurredMap.get(i) : files[i]);
        }

        input.files = dt.files;
        input.dataset.privacyAiClean = "1";
        input.dispatchEvent(new Event("change", { bubbles: true }));

        if (input.dataset.privacyAiTemp === "1") {
            setTimeout(() => {
                if (input.isConnected) input.remove();
            }, 3000);
        }
    }

    function hookRoot(root) {
        if (!root || hookedRoots.has(root)) return;
        hookedRoots.add(root);
        root.addEventListener("change", handleFileChange, true);
    }

    hookRoot(document);

    // 1. Catch Shadow DOM file inputs (Gemini / Web Components)
    const origAttachShadow = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) {
        const shadow = origAttachShadow.call(this, init);
        hookRoot(shadow);
        return shadow;
    };

    // 2. Catch Detached file inputs created in memory (ChatGPT / Gemini '+' button)
    const origClick = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function () {
        if (this.type === "file") {
            if (!this.isConnected) {
                this.style.display = "none";
                this.dataset.privacyAiTemp = "1";
                (document.body || document.documentElement).appendChild(this);
            } else {
                hookRoot(this.getRootNode());
            }
        }
        return origClick.call(this);
    };
})();