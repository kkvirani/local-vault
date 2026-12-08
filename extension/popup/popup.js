/**
 * LocalVault Extension Popup UI (100% offline, CSP-strict, no inline handlers)
 */
import { formatOriginDisplay, parseWebUrl } from "../lib/domain.js";
import { decodeQrFromRgba, parseOtpAuthUri } from "../lib/qr_decoder.js";

const $ = (id) => document.getElementById(id);

let currentTabUrl = "";
let clipboardClearSeconds = 30;
let generatorMode = "random";
let totpInterval = null;
let siteTotpInterval = null;
let currentModalTotpSecret = "";
let currentSiteMatches = [];
let currentFilteredEntries = [];
const liveSiteTotpElements = new Map(); // entryId -> { codeEl, remEl, lastCode }

function setButtonLoading(btn, loading, loadingText, defaultText) {
  if (!btn) return;
  btn.disabled = loading;
  if (loading) {
    btn.innerHTML = `<span class="spinner" aria-hidden="true"></span>${loadingText}`;
  } else {
    btn.textContent = defaultText;
  }
}

function formatTotpDisplay(code) {
  const s = String(code || "");
  return s.length === 6 ? `${s.slice(0, 3)} ${s.slice(3)}` : s;
}

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 2600);
}

async function callNative(nativeAction, payload = {}) {
  const resp = await chrome.runtime.sendMessage({
    action: "popup_native",
    nativeAction,
    payload,
  });
  if (!resp || !resp.ok) {
    const err = new Error(resp?.error || "Connection to LocalVault host failed");
    err.code = resp?.code || "";
    throw err;
  }
  return resp.data;
}

async function copySecret(text, label = "Copied") {
  await chrome.runtime.sendMessage({
    action: "popup_copy_secret",
    text,
    clearSeconds: clipboardClearSeconds,
  });
  showToast(`${label} (auto-clears in ${clipboardClearSeconds}s)`);
}

function estimateLocalStrength(pw) {
  if (!pw) return { label: "—", bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  const bits = pool > 1 ? Math.round(pw.length * Math.log2(pool) * 10) / 10 : 0;
  let label = "Weak";
  if (bits >= 80) label = "Very Strong";
  else if (bits >= 60) label = "Strong";
  else if (bits >= 40) label = "Fair";
  return { label, bits };
}

function showView(viewId) {
  for (const id of ["view-error", "view-setup", "view-unlock", "view-main"]) {
    $(id).classList.toggle("hidden", id !== viewId);
  }
  $("btn-lock").classList.toggle("hidden", viewId !== "view-main");
}

function clearTotpTimer() {
  if (totpInterval) {
    clearInterval(totpInterval);
    totpInterval = null;
  }
}

function clearSiteTotpTimer() {
  if (siteTotpInterval) {
    clearInterval(siteTotpInterval);
    siteTotpInterval = null;
  }
  liveSiteTotpElements.clear();
}

async function tickSiteTotpBadges() {
  for (const [entryId, refs] of liveSiteTotpElements.entries()) {
    try {
      const t = await callNative("get_totp", { entry_id: entryId });
      refs.lastCode = t.code;
      refs.codeEl.textContent = formatTotpDisplay(t.code);
      refs.remEl.textContent = `${t.remaining_seconds}s`;
    } catch {
      refs.codeEl.textContent = "------";
    }
  }
}

async function loadActiveTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTabUrl = tab?.url || "";
  } catch {
    currentTabUrl = "";
  }
}

async function initPopup() {
  await loadActiveTab();
  try {
    const status = await callNative("status");
    clipboardClearSeconds = status.clipboard_clear_seconds || 30;
    if (!status.initialized) {
      showView("view-setup");
      $("setup-pw").focus();
      return;
    }
    if (status.locked) {
      $("unlock-vault-path").textContent = status.vault_path || "";
      showView("view-unlock");
      $("unlock-pw").focus();
      return;
    }
    showView("view-main");
    const badge = $("security-status-badge");
    if (badge) {
      badge.textContent = status.memory_hardened
        ? "Linux RAM Hardened (core dumps & ptrace disabled) • Zero Network"
        : "100% Offline Local Vault • Zero Network";
    }
    await refreshVaultView();
    await refreshGenerator();
    await loadSettingsView();
  } catch (err) {
    $("error-detail").textContent = err.message;
    showView("view-error");
  }
}

function createEntryRow(entry, isSiteMatch = false) {
  const row = document.createElement("div");
  row.className = "entry-row";

  const info = document.createElement("div");
  info.className = "entry-info";
  info.addEventListener("click", () => openEntryModal(entry.id));

  const title = document.createElement("div");
  title.className = "entry-title";
  title.textContent = `${entry.favorite ? "★ " : ""}${entry.title}`;

  const sub = document.createElement("div");
  sub.className = "entry-sub";
  sub.textContent = entry.username || (entry.urls?.[0] || "(no username)");

  info.appendChild(title);
  info.appendChild(sub);

  if (isSiteMatch && entry.has_totp) {
    const totpWrap = document.createElement("div");
    totpWrap.className = "totp-row-inline";

    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = "totp-pill mono";
    pill.title = "Click to copy live 2FA code";
    const codeEl = document.createElement("span");
    codeEl.textContent = "--- ---";
    const remEl = document.createElement("span");
    remEl.className = "totp-pill-rem";
    remEl.textContent = "--s";
    pill.appendChild(codeEl);
    pill.appendChild(remEl);

    const refs = { codeEl, remEl, lastCode: "" };
    liveSiteTotpElements.set(entry.id, refs);

    pill.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const code = refs.lastCode || (await callNative("get_totp", { entry_id: entry.id })).code;
        await copySecret(code, `2FA ${code} copied`);
      } catch (err) {
        showToast(err.message);
      }
    });

    const fill2faBtn = document.createElement("button");
    fill2faBtn.type = "button";
    fill2faBtn.className = "btn ghost small-btn";
    fill2faBtn.textContent = "Fill 2FA";
    fill2faBtn.title = "Autofill 2FA code into active tab";
    fill2faBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const resp = await chrome.runtime.sendMessage({
          action: "popup_fill_active_tab",
          entryId: entry.id,
          fillTotpOnly: true,
        });
        if (!resp?.ok) throw new Error(resp?.error || "Unable to fill 2FA");
        showToast("2FA code filled on page");
        window.close();
      } catch (err) {
        showToast(err.message);
      }
    });

    totpWrap.appendChild(pill);
    totpWrap.appendChild(fill2faBtn);
    info.appendChild(totpWrap);
  }

  const actions = document.createElement("div");
  actions.className = "entry-actions";

  if (isSiteMatch) {
    const fillBtn = document.createElement("button");
    fillBtn.className = "btn primary small-btn";
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", async () => {
      try {
        const resp = await chrome.runtime.sendMessage({
          action: "popup_fill_active_tab",
          entryId: entry.id,
        });
        if (!resp?.ok) throw new Error(resp?.error || "Unable to fill");
        showToast("Filled on active tab");
        window.close();
      } catch (err) {
        showToast(err.message);
      }
    });
    actions.appendChild(fillBtn);
  }

  if (entry.username) {
    const copyUserBtn = document.createElement("button");
    copyUserBtn.className = "btn ghost small-btn";
    copyUserBtn.textContent = "User";
    copyUserBtn.title = "Copy username";
    copyUserBtn.addEventListener("click", async () => {
      await copySecret(entry.username, "Username copied");
    });
    actions.appendChild(copyUserBtn);
  }

  const copyPwBtn = document.createElement("button");
  copyPwBtn.className = "btn ghost small-btn";
  copyPwBtn.textContent = "Pass";
  copyPwBtn.title = "Copy password";
  copyPwBtn.addEventListener("click", async () => {
    try {
      const { entry: full } = await callNative("get_entry", { entry_id: entry.id });
      await copySecret(full.password, "Password copied");
    } catch (err) {
      showToast(err.message);
    }
  });
  actions.appendChild(copyPwBtn);

  if (entry.has_totp && !isSiteMatch) {
    const totpBtn = document.createElement("button");
    totpBtn.className = "btn ghost small-btn";
    totpBtn.textContent = "2FA";
    totpBtn.title = "Copy current 2FA TOTP code";
    totpBtn.addEventListener("click", async () => {
      try {
        const t = await callNative("get_totp", { entry_id: entry.id });
        await copySecret(t.code, `2FA ${t.code} copied`);
      } catch (err) {
        showToast(err.message);
      }
    });
    actions.appendChild(totpBtn);
  }

  row.appendChild(info);
  row.appendChild(actions);
  return row;
}

async function refreshVaultView() {
  const query = $("search-input").value.trim();
  clearSiteTotpTimer();
  currentSiteMatches = [];

  // Current website matches
  const siteSection = $("current-site-section");
  const siteList = $("current-site-list");
  siteList.innerHTML = "";
  if (!query && parseWebUrl(currentTabUrl)) {
    const { matches } = await callNative("match_origin", { url: currentTabUrl });
    if (matches && matches.length > 0) {
      currentSiteMatches = matches;
      $("current-site-host").textContent = formatOriginDisplay(currentTabUrl);
      for (const m of matches) {
        siteList.appendChild(createEntryRow(m, true));
      }
      siteSection.classList.remove("hidden");
      if (liveSiteTotpElements.size > 0) {
        await tickSiteTotpBadges();
        siteTotpInterval = setInterval(tickSiteTotpBadges, 1000);
      }
    } else {
      siteSection.classList.add("hidden");
    }
  } else {
    siteSection.classList.add("hidden");
  }

  // All / filtered entries
  const { entries } = await callNative("list_entries", { query });
  currentFilteredEntries = entries;
  $("all-count").textContent = String(entries.length);
  const allList = $("all-entries-list");
  allList.innerHTML = "";
  if (entries.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted small";
    empty.textContent = query ? "No matching entries." : "Your vault is empty. Click + Add to save a login.";
    allList.appendChild(empty);
  } else {
    for (const e of entries) {
      allList.appendChild(createEntryRow(e, false));
    }
  }
}

// --- Modal Add / Edit ---
async function updateModalTotp() {
  const secret = currentModalTotpSecret.trim();
  const box = $("entry-totp-live");
  if (!secret) {
    box.classList.add("hidden");
    return;
  }
  try {
    const t = await callNative("get_totp", { secret });
    $("entry-totp-code").textContent = t.code;
    $("entry-totp-rem").textContent = `${t.remaining_seconds}s`;
    box.classList.remove("hidden");
  } catch {
    box.classList.add("hidden");
  }
}

async function openEntryModal(entryId = null) {
  clearTotpTimer();
  $("form-entry").reset();
  $("entry-password").type = "password";
  $("btn-toggle-pw").textContent = "Show";
  $("entry-history-wrap").classList.add("hidden");
  $("entry-history-list").innerHTML = "";

  if (entryId) {
    const { entry } = await callNative("get_entry", { entry_id: entryId });
    $("modal-title").textContent = "Edit Login";
    $("entry-id").value = entry.id;
    $("entry-title").value = entry.title || "";
    $("entry-urls").value = (entry.urls || []).join("\n");
    $("entry-username").value = entry.username || "";
    $("entry-password").value = entry.password || "";
    $("entry-totp").value = entry.totp_secret || "";
    $("entry-tags").value = (entry.tags || []).join(", ");
    $("entry-notes").value = entry.notes || "";
    $("entry-favorite").checked = Boolean(entry.favorite);
    $("btn-delete-entry").classList.remove("hidden");

    if (entry.password_history && entry.password_history.length > 0) {
      const list = $("entry-history-list");
      for (const h of entry.password_history) {
        const div = document.createElement("div");
        div.className = "history-item";
        div.textContent = `${h.changed_at.slice(0, 10)}: ${h.password}`;
        list.appendChild(div);
      }
      $("entry-history-wrap").classList.remove("hidden");
    }
  } else {
    $("modal-title").textContent = "Add Login";
    $("entry-id").value = "";
    const parsed = parseWebUrl(currentTabUrl);
    if (parsed) {
      $("entry-title").value = parsed.host;
      $("entry-urls").value = parsed.origin;
    }
    $("btn-delete-entry").classList.add("hidden");
  }

  currentModalTotpSecret = $("entry-totp").value;
  await updateModalTotp();
  totpInterval = setInterval(updateModalTotp, 1000);
  $("modal-entry").classList.remove("hidden");
}

function closeEntryModal() {
  clearTotpTimer();
  $("modal-entry").classList.add("hidden");
}

// --- Password Generator ---
async function refreshGenerator() {
  const options =
    generatorMode === "passphrase"
      ? {
          mode: "passphrase",
          words: parseInt($("gen-words").value, 10),
          separator: $("gen-sep").value || "-",
          capitalize: $("gen-cap").checked,
          include_number: $("gen-num").checked,
        }
      : {
          mode: "random",
          length: parseInt($("gen-len").value, 10),
          upper: $("gen-upper").checked,
          lower: $("gen-lower").checked,
          digits: $("gen-digits").checked,
          symbols: $("gen-symbols").checked,
          exclude_ambiguous: $("gen-no-ambig").checked,
        };
  try {
    const res = await callNative("generate_password", options);
    $("gen-output").value = res.password;
    $("gen-strength").textContent = `${res.strength} (${res.entropy_bits} bits)`;
  } catch (err) {
    showToast(err.message);
  }
}

// --- Settings & Never-Save ---
async function loadSettingsView() {
  const s = await callNative("get_settings");
  $("set-autolock").value = s.auto_lock_minutes || 15;
  $("set-clipboard").value = s.clipboard_clear_seconds || 30;
  clipboardClearSeconds = s.clipboard_clear_seconds || 30;

  const container = $("never-save-list");
  container.innerHTML = "";
  const origins = s.never_save_origins || [];
  if (origins.length === 0) {
    container.textContent = "None";
    return;
  }
  for (const orig of origins) {
    const row = document.createElement("div");
    row.className = "never-row";
    const span = document.createElement("span");
    span.textContent = orig;
    const btn = document.createElement("button");
    btn.className = "btn ghost small-btn";
    btn.textContent = "Remove";
    btn.addEventListener("click", async () => {
      await callNative("remove_never_save_origin", { origin: orig });
      await loadSettingsView();
    });
    row.appendChild(span);
    row.appendChild(btn);
    container.appendChild(row);
  }
}

// --- Event Wiring ---
$("btn-retry-connect").addEventListener("click", initPopup);

$("setup-pw").addEventListener("input", () => {
  const { label, bits } = estimateLocalStrength($("setup-pw").value);
  $("setup-strength").textContent = `Strength: ${label} (${bits} bits)`;
});

$("form-setup").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw1 = $("setup-pw").value;
  const pw2 = $("setup-pw2").value;
  const errEl = $("setup-error");
  errEl.classList.add("hidden");
  if (pw1 !== pw2) {
    errEl.textContent = "Passwords do not match.";
    errEl.classList.remove("hidden");
    return;
  }
  const btn = $("btn-setup-submit");
  setButtonLoading(btn, true, "Encrypting vault...", "Create Encrypted Vault");
  try {
    await callNative("init", { master_password: pw1 });
    $("setup-pw").value = "";
    $("setup-pw2").value = "";
    showToast("Encrypted vault created!");
    await initPopup();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  } finally {
    setButtonLoading(btn, false, "Encrypting vault...", "Create Encrypted Vault");
  }
});

$("form-unlock").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("unlock-pw").value;
  const errEl = $("unlock-error");
  errEl.classList.add("hidden");
  const btn = $("btn-unlock-submit");
  setButtonLoading(btn, true, "Unlocking...", "Unlock");
  try {
    await callNative("unlock", { master_password: pw });
    $("unlock-pw").value = "";
    await initPopup();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
    $("unlock-pw").select();
  } finally {
    setButtonLoading(btn, false, "Unlocking...", "Unlock");
  }
});

$("btn-lock").addEventListener("click", async () => {
  clearSiteTotpTimer();
  await callNative("lock", { reason: "manual" });
  closeEntryModal();
  await initPopup();
});

// Popup keyboard shortcuts: / focuses search, Enter fills top site match, Esc closes modal
document.addEventListener("keydown", async (e) => {
  const modalOpen = !$("modal-entry").classList.contains("hidden");
  if (e.key === "Escape" && modalOpen) {
    e.preventDefault();
    closeEntryModal();
    return;
  }
  if (modalOpen || $("view-main").classList.contains("hidden")) return;
  const activeTag = document.activeElement?.tagName;
  const isTyping = activeTag === "INPUT" || activeTag === "TEXTAREA";

  if (e.key === "/" && !isTyping) {
    e.preventDefault();
    $("search-input").focus();
    return;
  }
  if (e.key === "Enter" && $("tab-vault").classList.contains("active")) {
    const query = $("search-input").value.trim();
    if (!query && currentSiteMatches.length > 0 && !isTyping) {
      e.preventDefault();
      const resp = await chrome.runtime.sendMessage({
        action: "popup_fill_active_tab",
        entryId: currentSiteMatches[0].id,
      });
      if (resp?.ok) window.close();
    } else if (query && currentFilteredEntries.length === 1 && document.activeElement === $("search-input")) {
      e.preventDefault();
      openEntryModal(currentFilteredEntries[0].id);
    }
  }
});

// Tabs
document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    const target = tabBtn.dataset.tab;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === tabBtn));
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${target}`);
    });
  });
});

$("search-input").addEventListener("input", () => refreshVaultView());
$("btn-add-entry").addEventListener("click", () => openEntryModal(null));
$("btn-close-modal").addEventListener("click", closeEntryModal);
$("btn-cancel-modal").addEventListener("click", closeEntryModal);

$("btn-toggle-pw").addEventListener("click", () => {
  const el = $("entry-password");
  const show = el.type === "password";
  el.type = show ? "text" : "password";
  $("btn-toggle-pw").textContent = show ? "Hide" : "Show";
});

$("btn-entry-gen").addEventListener("click", async () => {
  const res = await callNative("generate_password", { length: 20 });
  $("entry-password").value = res.password;
  $("entry-password").type = "text";
  $("btn-toggle-pw").textContent = "Hide";
});

$("btn-entry-copy-pw").addEventListener("click", async () => {
  if ($("entry-password").value) {
    await copySecret($("entry-password").value, "Password copied");
  }
});

$("entry-totp").addEventListener("input", () => {
  currentModalTotpSecret = $("entry-totp").value;
  updateModalTotp();
});

$("btn-copy-totp").addEventListener("click", async () => {
  const code = $("entry-totp-code").textContent;
  if (code && /^\d+$/.test(code)) {
    await copySecret(code, `2FA ${code} copied`);
  }
});

$("btn-fill-totp").addEventListener("click", async () => {
  const code = $("entry-totp-code").textContent;
  if (!code || !/^\d+$/.test(code)) return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) throw new Error("No active web tab");
    await chrome.tabs.sendMessage(tab.id, {
      action: "perform_autofill",
      credential: { totp: { code } },
      fillTotpOnly: true,
    });
    showToast("2FA code filled on page");
  } catch {
    await copySecret(code, `2FA ${code} copied`);
  }
});

// --- Offline 2FA QR Scanning (Page Capture, Region Select, Image Upload) ---
async function decodeQrFromImageSource(srcUrl) {
  const img = new Image();
  await new Promise((resolve, reject) => {
    img.onload = resolve;
    img.onerror = () => reject(new Error("Could not read image"));
    img.src = srcUrl;
  });

  const canvas = document.createElement("canvas");
  const maxDim = 1800;
  const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
  canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
  canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

  const decodedTexts = [];
  if (typeof BarcodeDetector === "function") {
    try {
      const bd = new BarcodeDetector({ formats: ["qr_code"] });
      const hits = await bd.detect(canvas);
      for (const h of hits || []) {
        if (h.rawValue) decodedTexts.push(h.rawValue);
      }
    } catch {
      // Fall back to offline pure-JS ISO 18004 decoder
    }
  }

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  for (const t of decodeQrFromRgba(imageData.data, canvas.width, canvas.height)) {
    if (!decodedTexts.includes(t)) decodedTexts.push(t);
  }
  canvas.width = 1;
  canvas.height = 1;

  for (const text of decodedTexts) {
    const otp = parseOtpAuthUri(text);
    if (otp) return { otp, raw: text };
  }
  return { otp: null, raw: decodedTexts[0] || "" };
}

async function scanActiveTabFor2faQr() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab?.url || !parseWebUrl(tab.url)) {
    throw new Error("Open a website showing a 2FA QR code first.");
  }

  // Fast path: check for direct otpauth:// links in the page DOM
  try {
    const linkResp = await chrome.tabs.sendMessage(tab.id, { action: "find_otpauth_links" });
    for (const href of linkResp?.links || []) {
      const otp = parseOtpAuthUri(href);
      if (otp) return { otp, raw: href };
    }
  } catch {
    // Content script may not be injected; screenshot capture still works
  }

  const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "png" });
  return decodeQrFromImageSource(dataUrl);
}

async function launchRegionSelectOverlay() {
  try {
    const resp = await chrome.runtime.sendMessage({ action: "popup_start_qr_region_select" });
    if (!resp?.ok) throw new Error(resp?.error || "Could not start QR selector");
    window.close();
  } catch (err) {
    showToast(err.message);
  }
}

$("btn-scan-qr-main").addEventListener("click", async () => {
  const btn = $("btn-scan-qr-main");
  const quickBar = $("qr-quick-bar");
  quickBar.classList.add("hidden");
  setButtonLoading(btn, true, "Scanning...", "Scan QR");
  try {
    const res = await scanActiveTabFor2faQr();
    if (res.otp) {
      // Attach to existing site login if one exists, otherwise pre-fill new entry
      if (currentSiteMatches.length > 0) {
        await openEntryModal(currentSiteMatches[0].id);
      } else {
        await openEntryModal(null);
        if (res.otp.issuer) $("entry-title").value = res.otp.issuer;
        if (res.otp.account && !$("entry-username").value) {
          $("entry-username").value = res.otp.account;
        }
      }
      $("entry-totp").value = res.otp.uri;
      currentModalTotpSecret = res.otp.uri;
      await updateModalTotp();
      showToast("2FA QR code scanned! Click Save to store it.");
    } else {
      $("qr-quick-msg").textContent = res.raw
        ? "Found a non-2FA QR code. Try selecting the 2FA QR directly:"
        : "QR not auto-detected (may be small or scrolled). Drag to select it:";
      quickBar.classList.remove("hidden");
    }
  } catch (err) {
    showToast(err.message);
  } finally {
    setButtonLoading(btn, false, "Scanning...", "Scan QR");
  }
});

$("btn-select-qr-area").addEventListener("click", launchRegionSelectOverlay);
$("btn-modal-select-qr").addEventListener("click", launchRegionSelectOverlay);

$("btn-modal-scan-qr").addEventListener("click", async () => {
  const btn = $("btn-modal-scan-qr");
  setButtonLoading(btn, true, "Scanning...", "Scan Page QR");
  try {
    const res = await scanActiveTabFor2faQr();
    if (res.otp) {
      $("entry-totp").value = res.otp.uri;
      currentModalTotpSecret = res.otp.uri;
      if (!$("entry-title").value && res.otp.issuer) $("entry-title").value = res.otp.issuer;
      if (!$("entry-username").value && res.otp.account) $("entry-username").value = res.otp.account;
      await updateModalTotp();
      showToast("2FA QR scanned! Click Save to keep it.");
    } else {
      showToast("No 2FA QR auto-detected — try 'Select Area' or 'From Image'");
    }
  } catch (err) {
    showToast(err.message);
  } finally {
    setButtonLoading(btn, false, "Scanning...", "Scan Page QR");
  }
});

$("file-qr-image").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  try {
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("Could not read image file"));
      reader.readAsDataURL(file);
    });
    const res = await decodeQrFromImageSource(dataUrl);
    if (res.otp) {
      $("entry-totp").value = res.otp.uri;
      currentModalTotpSecret = res.otp.uri;
      if (!$("entry-title").value && res.otp.issuer) $("entry-title").value = res.otp.issuer;
      if (!$("entry-username").value && res.otp.account) $("entry-username").value = res.otp.account;
      await updateModalTotp();
      showToast("2FA QR decoded from image!");
    } else {
      showToast(res.raw ? "Image QR is not a 2FA otpauth:// code" : "No QR code found in image");
    }
  } catch (err) {
    showToast(err.message);
  }
});

$("form-entry").addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    id: $("entry-id").value || undefined,
    title: $("entry-title").value.trim(),
    urls: $("entry-urls").value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean),
    username: $("entry-username").value.trim(),
    password: $("entry-password").value,
    totp_secret: $("entry-totp").value.trim(),
    tags: $("entry-tags").value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    notes: $("entry-notes").value,
    favorite: $("entry-favorite").checked,
  };
  try {
    await callNative("save_entry", { entry: payload });
    closeEntryModal();
    await refreshVaultView();
    showToast("Saved to encrypted vault");
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-delete-entry").addEventListener("click", async () => {
  const id = $("entry-id").value;
  if (!id) return;
  if (!window.confirm("Delete this login from your vault?")) return;
  await callNative("delete_entry", { entry_id: id });
  closeEntryModal();
  await refreshVaultView();
  showToast("Entry deleted");
});

// Generator controls
$("mode-random").addEventListener("click", () => {
  generatorMode = "random";
  $("mode-random").classList.add("active");
  $("mode-passphrase").classList.remove("active");
  $("opts-random").classList.remove("hidden");
  $("opts-passphrase").classList.add("hidden");
  refreshGenerator();
});

$("mode-passphrase").addEventListener("click", () => {
  generatorMode = "passphrase";
  $("mode-passphrase").classList.add("active");
  $("mode-random").classList.remove("active");
  $("opts-passphrase").classList.remove("hidden");
  $("opts-random").classList.add("hidden");
  refreshGenerator();
});

for (const id of [
  "gen-len", "gen-upper", "gen-lower", "gen-digits", "gen-symbols", "gen-no-ambig",
  "gen-words", "gen-cap", "gen-num", "gen-sep",
]) {
  $(id).addEventListener("input", () => {
    $("gen-len-val").textContent = $("gen-len").value;
    $("gen-words-val").textContent = $("gen-words").value;
    refreshGenerator();
  });
}

$("btn-gen-refresh").addEventListener("click", refreshGenerator);
$("btn-gen-copy").addEventListener("click", () => copySecret($("gen-output").value, "Generated password copied"));

// Settings & Import/Export
$("form-settings").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await callNative("update_settings", {
      settings: {
        auto_lock_minutes: parseInt($("set-autolock").value, 10),
        clipboard_clear_seconds: parseInt($("set-clipboard").value, 10),
      },
    });
    await loadSettingsView();
    showToast("Settings saved");
  } catch (err) {
    showToast(err.message);
  }
});

$("file-import-csv").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  try {
    const csvText = await file.text();
    const res = await callNative("import_csv", { csv_text: csvText });
    await refreshVaultView();
    showToast(`Imported ${res.added} logins (${res.format}; ${res.skipped_duplicates} skipped)`);
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-export-backup").addEventListener("click", async () => {
  try {
    const res = await callNative("export_backup");
    const raw = atob(res.blob_b64);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename || "local-vault-backup.lvault";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    showToast("Encrypted backup downloaded");
  } catch (err) {
    showToast(err.message);
  }
});

$("file-restore-backup").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  const pw = window.prompt("Enter the master password for this backup archive:");
  if (!pw) return;
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
    const res = await callNative("restore_backup", {
      blob_b64: btoa(bin),
      master_password: pw,
    });
    await refreshVaultView();
    showToast(`Restored ${res.entry_count} entries from encrypted backup`);
  } catch (err) {
    showToast(err.message);
  }
});

$("form-change-pw").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cur = $("chg-cur").value;
  const n1 = $("chg-new1").value;
  const n2 = $("chg-new2").value;
  if (n1 !== n2) {
    showToast("New passwords do not match");
    return;
  }
  try {
    await callNative("change_master_password", {
      current_password: cur,
      new_password: n1,
    });
    $("form-change-pw").reset();
    showToast("Master password updated!");
  } catch (err) {
    showToast(err.message);
  }
});

initPopup();
