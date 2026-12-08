/**
 * LocalVault MV3 Service Worker
 * - Communicates ONLY with local Native Messaging host (com.localvault.host).
 * - Zero internet / zero external connections.
 * - Never persists secrets to chrome.storage.
 * - Auto-locks on OS screen lock (chrome.idle) and inactivity timeout.
 * - Persists pending Save/Update prompts in RAM across post-login redirects.
 */

import { getRegistrableDomain, parseWebUrl } from "../lib/domain.js";

const NATIVE_HOST_NAME = "com.localvault.host";
const HEARTBEAT_ALARM = "localvault-heartbeat";
const CLIPBOARD_ALARM = "localvault-clipboard-clear";
const MULTISTEP_TTL_MS = 5 * 60 * 1000;
const PENDING_SAVE_TTL_MS = 90 * 1000;

let nativePort = null;
let nextReqId = 1;
const pendingRequests = new Map();
let lastKnownUnlocked = false;
let lastClipboardSecret = "";

// Short-lived in-memory caches (never written to disk; wiped on lock)
// tabId -> { origin, username, ts }
const multistepUsernames = new Map();
// tabId -> { candidate, origin, regDomain, username, password, ts }
const pendingSavePrompts = new Map();
// tabId -> { dataUrl, ts } (ephemeral screenshot during 1Password-style QR region select)
const pendingQrScreenshots = new Map();

function wipeInMemoryCaches() {
  multistepUsernames.clear();
  pendingSavePrompts.clear();
  pendingQrScreenshots.clear();
}

function broadcastVaultState(unlocked) {
  chrome.tabs.query({}, (tabs) => {
    for (const tab of tabs || []) {
      if (!tab.id || !tab.url || !parseWebUrl(tab.url)) continue;
      chrome.tabs.sendMessage(tab.id, { action: "vault_state_changed", locked: !unlocked }).catch(() => {});
    }
  });
}

function ensurePort() {
  if (nativePort) return nativePort;

  nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  nativePort.onMessage.addListener((msg) => {
    const req = pendingRequests.get(msg.id);
    if (!req) return;
    pendingRequests.delete(msg.id);
    clearTimeout(req.timer);
    if (msg.ok) {
      req.resolve(msg.data);
    } else {
      const err = new Error(msg.error || "Native host error");
      err.code = msg.error_code || "HOST_ERROR";
      req.reject(err);
    }
  });

  nativePort.onDisconnect.addListener(() => {
    const reason = chrome.runtime.lastError?.message || "Native host disconnected";
    nativePort = null;
    const wasUnlocked = lastKnownUnlocked;
    lastKnownUnlocked = false;
    wipeInMemoryCaches();
    updateToolbarIcon(false);
    if (wasUnlocked) broadcastVaultState(false);
    for (const [id, req] of pendingRequests.entries()) {
      clearTimeout(req.timer);
      const err = new Error(reason);
      err.code = "HOST_DISCONNECTED";
      req.reject(err);
      pendingRequests.delete(id);
    }
  });

  return nativePort;
}

function sendNative(action, payload = {}, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensurePort();
    } catch (err) {
      reject(err);
      return;
    }
    const id = nextReqId++;
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      reject(new Error(`Native host timed out on action '${action}'`));
    }, timeoutMs);

    pendingRequests.set(id, { resolve, reject, timer });
    try {
      port.postMessage({ id, action, payload });
    } catch (err) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      nativePort = null;
      reject(err);
    }
  });
}

function updateToolbarIcon(unlocked) {
  const suffix = unlocked ? "" : "_locked";
  chrome.action.setIcon({
    path: {
      16: `../icons/icon16${suffix}.png`,
      32: `../icons/icon32${suffix}.png`,
      48: `../icons/icon48${suffix}.png`,
      128: `../icons/icon128${suffix}.png`,
    },
  }).catch(() => {});
  if (!unlocked) {
    chrome.action.setBadgeText({ text: "" }).catch(() => {});
  }
}

function setUnlockedState(unlocked) {
  const changed = unlocked !== lastKnownUnlocked;
  lastKnownUnlocked = unlocked;
  if (!unlocked) {
    wipeInMemoryCaches();
  }
  updateToolbarIcon(unlocked);
  if (changed) {
    broadcastVaultState(unlocked);
  }
}

async function refreshTabBadge(tabId, url) {
  if (!tabId || !url || !parseWebUrl(url)) {
    if (tabId) {
      chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    }
    return;
  }
  if (!lastKnownUnlocked) {
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    return;
  }
  try {
    const res = await sendNative("match_origin", { url });
    const count = (res.matches || []).length;
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#2563eb" });
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : "" });
  } catch (err) {
    if (err.code === "VAULT_LOCKED") {
      setUnlockedState(false);
    }
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
  }
}

async function refreshActiveTabBadge() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id && tab?.url) {
      await refreshTabBadge(tab.id, tab.url);
    }
  } catch {
    // Ignore when no active window
  }
}

async function ensureOffscreenDocument() {
  const existing = await chrome.offscreen.hasDocument();
  if (existing) return;
  await chrome.offscreen.createDocument({
    url: "offscreen/offscreen.html",
    reasons: ["CLIPBOARD"],
    justification: "Copy credentials and automatically clear clipboard after timeout.",
  });
}

async function copyToClipboardWithAutoClear(text, clearSeconds = 30) {
  await ensureOffscreenDocument();
  lastClipboardSecret = text;
  await chrome.runtime.sendMessage({
    target: "offscreen",
    action: "clipboard_write",
    text,
  });
  await chrome.alarms.clear(CLIPBOARD_ALARM);
  chrome.alarms.create(CLIPBOARD_ALARM, { delayInMinutes: Math.max(5, clearSeconds) / 60 });
}

async function clearClipboardIfUnchanged() {
  if (!lastClipboardSecret) return;
  const expected = lastClipboardSecret;
  lastClipboardSecret = "";
  try {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: "offscreen",
      action: "clipboard_clear_if_match",
      expected,
    });
  } catch {
    // Best-effort clear
  }
}

function cacheMultistepUsername(tabId, url, username) {
  if (!tabId || !username) return;
  const parsed = parseWebUrl(url);
  if (!parsed) return;
  multistepUsernames.set(tabId, {
    origin: parsed.origin,
    regDomain: getRegistrableDomain(parsed.host),
    username: username.trim(),
    ts: Date.now(),
  });
}

function getCachedMultistepUsername(tabId, url) {
  const rec = multistepUsernames.get(tabId);
  if (!rec) return "";
  if (Date.now() - rec.ts > MULTISTEP_TTL_MS) {
    multistepUsernames.delete(tabId);
    return "";
  }
  const parsed = parseWebUrl(url);
  if (!parsed) return "";
  if (parsed.origin !== rec.origin && getRegistrableDomain(parsed.host) !== rec.regDomain) {
    return "";
  }
  return rec.username;
}

function storePendingSave(tabId, url, candidate, username, password) {
  if (!tabId || !password) return;
  const parsed = parseWebUrl(url);
  if (!parsed) return;
  pendingSavePrompts.set(tabId, {
    candidate,
    origin: parsed.origin,
    regDomain: getRegistrableDomain(parsed.host),
    username,
    password,
    ts: Date.now(),
  });
}

function getPendingSaveForTab(tabId, currentUrl) {
  const rec = pendingSavePrompts.get(tabId);
  if (!rec) return null;
  if (!lastKnownUnlocked || Date.now() - rec.ts > PENDING_SAVE_TTL_MS) {
    pendingSavePrompts.delete(tabId);
    return null;
  }
  const parsed = parseWebUrl(currentUrl);
  if (!parsed) return null;
  // Allow same registrable domain so login.example.com -> app.example.com redirect still prompts!
  if (parsed.origin !== rec.origin && getRegistrableDomain(parsed.host) !== rec.regDomain) {
    return null;
  }
  return rec;
}

// Keep native port health & inactivity auto-lock synced via 1-min alarm
chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 });
  updateToolbarIcon(false);
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 });
  setUnlockedState(false);
});

// Auto-lock immediately when Linux screen locks or system suspends
if (chrome.idle?.onStateChanged) {
  chrome.idle.onStateChanged.addListener(async (newState) => {
    if (newState === "locked") {
      await clearClipboardIfUnchanged();
      if (nativePort) {
        try {
          await sendNative("lock", { reason: "os_screen_locked" });
        } catch {
          // Ignore if already disconnected
        }
      }
      setUnlockedState(false);
    }
  });
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === CLIPBOARD_ALARM) {
    await clearClipboardIfUnchanged();
    return;
  }
  if (alarm.name === HEARTBEAT_ALARM && nativePort) {
    try {
      const st = await sendNative("status");
      const unlocked = !st.locked;
      if (unlocked !== lastKnownUnlocked) {
        setUnlockedState(unlocked);
        await refreshActiveTabBadge();
      }
    } catch {
      setUnlockedState(false);
    }
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await refreshTabBadge(tabId, tab.url);
  } catch {
    // Ignore closed tab
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    refreshTabBadge(tabId, tab.url);
    const pending = getPendingSaveForTab(tabId, tab.url);
    if (pending) {
      chrome.tabs
        .sendMessage(tabId, {
          action: "show_pending_save_banner",
          candidate: pending.candidate,
          username: pending.username,
        })
        .catch(() => {});
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  multistepUsernames.delete(tabId);
  pendingSavePrompts.delete(tabId);
  pendingQrScreenshots.delete(tabId);
});

// Keyboard shortcut: Alt+Shift+L triggers autofill on active tab
chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "autofill-active") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab?.url || !parseWebUrl(tab.url)) return;
  if (!lastKnownUnlocked) {
    chrome.action.openPopup().catch(() => {});
    return;
  }
  try {
    const { matches } = await sendNative("match_origin", { url: tab.url });
    if (!matches || matches.length === 0) return;
    const top = matches[0];
    const cred = await sendNative("get_credential_for_fill", {
      entry_id: top.id,
      frame_url: tab.url,
    });
    await chrome.tabs.sendMessage(tab.id, {
      action: "perform_autofill",
      credential: cred,
    });
  } catch {
    // Ignore if content script not ready or locked
  }
});

// Main message router between popup, content scripts, and native host
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target === "offscreen") return false;

  (async () => {
    const isContentScript = Boolean(sender.tab);
    const trustedFrameUrl = sender.url || sender.tab?.url || "";

    switch (msg?.action) {
      // --- Content Script Actions (strictly origin-scoped via Chrome's trusted sender.url) ---
      case "cs_get_matches": {
        if (!trustedFrameUrl || !parseWebUrl(trustedFrameUrl)) {
          return { ok: true, locked: !lastKnownUnlocked, matches: [] };
        }
        try {
          const st = await sendNative("status");
          setUnlockedState(!st.locked);
          if (st.locked) {
            return { ok: true, locked: true, initialized: st.initialized, matches: [] };
          }
          const res = await sendNative("match_origin", { url: trustedFrameUrl });
          if (sender.tab?.id && sender.frameId === 0) {
            refreshTabBadge(sender.tab.id, trustedFrameUrl);
          }
          return { ok: true, locked: false, matches: res.matches || [] };
        } catch (err) {
          return { ok: false, locked: true, error: err.message, code: err.code };
        }
      }

      case "cs_get_lock_state": {
        return { ok: true, locked: !lastKnownUnlocked };
      }

      case "cs_request_fill": {
        if (!trustedFrameUrl || !parseWebUrl(trustedFrameUrl)) {
          return { ok: false, error: "Unsupported page origin" };
        }
        const cred = await sendNative("get_credential_for_fill", {
          entry_id: msg.entryId,
          frame_url: trustedFrameUrl,
        });
        return { ok: true, credential: cred };
      }

      case "cs_generate_password": {
        const res = await sendNative("generate_password", msg.options || {});
        return { ok: true, data: res };
      }

      case "cs_cache_username": {
        if (sender.tab?.id && trustedFrameUrl && msg.username) {
          cacheMultistepUsername(sender.tab.id, trustedFrameUrl, msg.username);
        }
        return { ok: true };
      }

      case "cs_credential_submitted": {
        if (!trustedFrameUrl || !parseWebUrl(trustedFrameUrl)) {
          return { ok: true, candidate: { action: "ignore" } };
        }
        if (!lastKnownUnlocked) {
          return { ok: true, candidate: { action: "ignore", reason: "locked" } };
        }
        let username = (msg.username || "").trim();
        if (!username && sender.tab?.id) {
          username = getCachedMultistepUsername(sender.tab.id, trustedFrameUrl);
        }
        const password = msg.password || "";
        if (!password) {
          return { ok: true, candidate: { action: "ignore" } };
        }
        const candidate = await sendNative("check_save_candidate", {
          url: trustedFrameUrl,
          username,
          password,
        });
        if (sender.tab?.id && ["save", "update"].includes(candidate.action)) {
          storePendingSave(
            sender.tab.id,
            trustedFrameUrl,
            candidate,
            candidate.username || username,
            password
          );
        }
        return { ok: true, candidate };
      }

      case "cs_check_pending_save": {
        if (!sender.tab?.id || sender.frameId !== 0 || !trustedFrameUrl) {
          return { ok: true, pending: null };
        }
        const rec = getPendingSaveForTab(sender.tab.id, trustedFrameUrl);
        if (!rec) return { ok: true, pending: null };
        // Notice: never send plaintext password back into the destination page DOM!
        return {
          ok: true,
          pending: {
            candidate: rec.candidate,
            username: rec.username,
          },
        };
      }

      case "cs_dismiss_pending_save": {
        if (sender.tab?.id) {
          pendingSavePrompts.delete(sender.tab.id);
        }
        return { ok: true };
      }

      case "cs_save_captured_credential": {
        if (!trustedFrameUrl || !parseWebUrl(trustedFrameUrl)) {
          return { ok: false, error: "Unsupported origin" };
        }
        const pending = sender.tab?.id ? pendingSavePrompts.get(sender.tab.id) : null;
        const password = msg.password || pending?.password || "";
        const targetOrigin = pending?.origin || parseWebUrl(trustedFrameUrl).origin;
        if (!password) {
          return { ok: false, error: "No pending password to save" };
        }
        let entryPayload;
        if (msg.existingId) {
          const { entry } = await sendNative("get_entry", { entry_id: msg.existingId });
          entryPayload = {
            ...entry,
            username: msg.username || entry.username,
            password,
          };
        } else {
          entryPayload = {
            title: msg.title || parseWebUrl(targetOrigin).host,
            urls: [targetOrigin],
            username: msg.username || "",
            password,
          };
        }
        const saved = await sendNative("save_entry", { entry: entryPayload });
        if (sender.tab?.id) {
          pendingSavePrompts.delete(sender.tab.id);
          refreshTabBadge(sender.tab.id, trustedFrameUrl);
        }
        return { ok: true, entry: saved.entry };
      }

      case "cs_never_save_origin": {
        if (!trustedFrameUrl) return { ok: false };
        const pending = sender.tab?.id ? pendingSavePrompts.get(sender.tab.id) : null;
        const targetUrl = pending?.origin || trustedFrameUrl;
        await sendNative("add_never_save_origin", { url: targetUrl });
        if (sender.tab?.id) {
          pendingSavePrompts.delete(sender.tab.id);
        }
        return { ok: true };
      }

      case "cs_qr_region_selected": {
        const tabId = sender.tab?.id;
        const shot = tabId ? pendingQrScreenshots.get(tabId) : null;
        if (tabId) pendingQrScreenshots.delete(tabId);
        if (!shot || Date.now() - shot.ts > 60000) {
          return { ok: false, error: "QR capture expired. Click Select Area again." };
        }
        await ensureOffscreenDocument();
        const decoded = await chrome.runtime.sendMessage({
          target: "offscreen",
          action: "decode_qr_image",
          dataUrl: shot.dataUrl,
          cropNorm: msg.cropNorm,
        });
        if (!decoded?.ok || !decoded.found) {
          return { ok: false, error: "No QR code detected in the selected area." };
        }
        if (!decoded.otp) {
          return { ok: false, error: "QR code found, but it is not a 2FA (otpauth://totp/) code." };
        }
        const totp = await sendNative("get_totp", { secret: decoded.otp.uri });
        const { matches } = trustedFrameUrl
          ? await sendNative("match_origin", { url: trustedFrameUrl })
          : { matches: [] };
        return { ok: true, otp: decoded.otp, totp, matches: matches || [] };
      }

      case "cs_qr_region_cancel": {
        if (sender.tab?.id) pendingQrScreenshots.delete(sender.tab.id);
        return { ok: true };
      }

      case "cs_save_2fa_secret": {
        if (!trustedFrameUrl || !parseWebUrl(trustedFrameUrl)) {
          return { ok: false, error: "Unsupported origin" };
        }
        const totpUri = String(msg.totpUri || "").trim();
        if (!totpUri) return { ok: false, error: "Missing 2FA secret" };
        // Validate via vault_core before saving
        const totp = await sendNative("get_totp", { secret: totpUri });
        let entryPayload;
        if (msg.entryId) {
          const { entry } = await sendNative("get_entry", { entry_id: msg.entryId });
          entryPayload = { ...entry, totp_secret: totpUri };
        } else {
          const parsed = parseWebUrl(trustedFrameUrl);
          entryPayload = {
            title: msg.title || parsed.host,
            urls: [parsed.origin],
            username: msg.username || "",
            password: "",
            totp_secret: totpUri,
          };
        }
        const saved = await sendNative("save_entry", { entry: entryPayload });
        if (sender.tab?.id) refreshTabBadge(sender.tab.id, trustedFrameUrl);
        return { ok: true, entry: saved.entry, totp };
      }

      case "cs_copy_totp": {
        await copyToClipboardWithAutoClear(String(msg.code || ""), 30);
        return { ok: true };
      }

      // --- Popup-Only Actions (reject if coming from a web page content script!) ---
      case "popup_start_qr_region_select": {
        if (isContentScript) {
          return { ok: false, error: "Forbidden from content script" };
        }
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id || !tab?.url || !parseWebUrl(tab.url)) {
          return { ok: false, error: "Open a website with a 2FA QR code first." };
        }
        const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "png" });
        pendingQrScreenshots.set(tab.id, { dataUrl, ts: Date.now() });
        await chrome.tabs.sendMessage(tab.id, { action: "start_qr_region_select" });
        return { ok: true };
      }

      case "popup_native": {
        if (isContentScript) {
          return { ok: false, error: "Forbidden from content script" };
        }
        const data = await sendNative(msg.nativeAction, msg.payload || {});
        if (["status", "init", "unlock", "lock", "restore_backup"].includes(msg.nativeAction)) {
          setUnlockedState(!data.locked);
          await refreshActiveTabBadge();
        } else if (["save_entry", "delete_entry", "import_csv"].includes(msg.nativeAction)) {
          await refreshActiveTabBadge();
        }
        return { ok: true, data };
      }

      case "popup_copy_secret": {
        if (isContentScript) {
          return { ok: false, error: "Forbidden from content script" };
        }
        await copyToClipboardWithAutoClear(msg.text || "", msg.clearSeconds || 30);
        return { ok: true };
      }

      case "popup_fill_active_tab": {
        if (isContentScript) {
          return { ok: false, error: "Forbidden from content script" };
        }
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id || !tab?.url) {
          return { ok: false, error: "No active web tab" };
        }
        const cred = await sendNative("get_credential_for_fill", {
          entry_id: msg.entryId,
          frame_url: tab.url,
        });
        await chrome.tabs.sendMessage(tab.id, {
          action: "perform_autofill",
          credential: cred,
          fillTotpOnly: Boolean(msg.fillTotpOnly),
        });
        return { ok: true };
      }

      default:
        return { ok: false, error: `Unknown message action: ${msg?.action}` };
    }
  })()
    .then(sendResponse)
    .catch((err) => {
      sendResponse({ ok: false, error: err.message || "Request failed", code: err.code || "" });
    });

  return true; // Keep async response channel open
});
