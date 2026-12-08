/**
 * Offscreen document strictly for local clipboard write/auto-clear
 * and offline Canvas QR code cropping/decoding.
 */
import { decodeQrFromRgba, parseOtpAuthUri } from "../lib/qr_decoder.js";

async function decodeQrFromDataUrl(dataUrl, cropNorm = null) {
  const img = new Image();
  await new Promise((resolve, reject) => {
    img.onload = resolve;
    img.onerror = () => reject(new Error("Failed to load screenshot image"));
    img.src = dataUrl;
  });

  const canvas = document.getElementById("qr-canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });

  let sx = 0;
  let sy = 0;
  let sw = img.naturalWidth;
  let sh = img.naturalHeight;

  if (cropNorm && cropNorm.w > 0 && cropNorm.h > 0) {
    sx = Math.max(0, Math.floor(cropNorm.x * img.naturalWidth));
    sy = Math.max(0, Math.floor(cropNorm.y * img.naturalHeight));
    sw = Math.min(img.naturalWidth - sx, Math.ceil(cropNorm.w * img.naturalWidth));
    sh = Math.min(img.naturalHeight - sy, Math.ceil(cropNorm.h * img.naturalHeight));
  }

  // Cap very large 4K full-page captures while keeping crops crisp
  const maxDim = cropNorm ? 1200 : 1800;
  const scale = Math.min(1, maxDim / Math.max(sw, sh));
  canvas.width = Math.max(1, Math.round(sw * scale));
  canvas.height = Math.max(1, Math.round(sh * scale));
  ctx.drawImage(img, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);

  // Try native Chrome BarcodeDetector first if available on this platform
  const nativeDecoded = [];
  if (typeof BarcodeDetector === "function") {
    try {
      const bd = new BarcodeDetector({ formats: ["qr_code"] });
      const hits = await bd.detect(canvas);
      for (const h of hits || []) {
        if (h.rawValue) nativeDecoded.push(h.rawValue);
      }
    } catch {
      // Fall back to built-in offline ISO 18004 decoder
    }
  }

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const offlineDecoded = decodeQrFromRgba(imageData.data, canvas.width, canvas.height);
  const allTexts = [...new Set([...nativeDecoded, ...offlineDecoded])];

  // Clear canvas memory immediately
  canvas.width = 1;
  canvas.height = 1;

  for (const text of allTexts) {
    const otp = parseOtpAuthUri(text);
    if (otp) return { found: true, otp, raw: text };
  }
  if (allTexts.length > 0) {
    return { found: true, otp: null, raw: allTexts[0] };
  }
  return { found: false, otp: null, raw: "" };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.target !== "offscreen") return false;

  const textarea = document.getElementById("clip-buf");

  function writeTextFallback(text) {
    textarea.value = text;
    textarea.focus();
    textarea.select();
    document.execCommand("copy");
    textarea.value = "";
  }

  function readTextFallback() {
    textarea.value = "";
    textarea.focus();
    document.execCommand("paste");
    const val = textarea.value;
    textarea.value = "";
    return val;
  }

  if (msg.action === "clipboard_write") {
    try {
      writeTextFallback(msg.text || "");
      sendResponse({ ok: true });
    } catch (err) {
      sendResponse({ ok: false, error: err.message });
    }
    return false;
  }

  if (msg.action === "clipboard_clear_if_match") {
    try {
      const current = readTextFallback();
      if (!current || current === msg.expected) {
        writeTextFallback(" ");
      }
      sendResponse({ ok: true });
    } catch {
      writeTextFallback(" ");
      sendResponse({ ok: true });
    }
    return false;
  }

  if (msg.action === "decode_qr_image") {
    decodeQrFromDataUrl(msg.dataUrl, msg.cropNorm || null)
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  return false;
});
