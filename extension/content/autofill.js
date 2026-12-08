/**
 * LocalVault Autofill, Closed-Shadow-DOM Inline Picker, and Save/Update Prompt Banner
 * - Explicit user-triggered autofill (inline icon, popup, or Alt+Shift+L).
 * - Framework-safe input filling for React, Vue, Angular, Svelte, and native forms.
 * - Closed Shadow DOM prevents host page CSS breakage and JS credential scraping.
 * - Optimized for SPAs: rAF icon repositioning, automatic orphaned icon cleanup,
 *   keyboard dropdown navigation, and post-redirect Save/Update banners.
 */
(function initAutofill() {
  "use strict";

  if (window.__LocalVaultAutofillLoaded) return;
  window.__LocalVaultAutofillLoaded = true;

  const detector = window.__LocalVaultDetector;
  if (!detector) return;

  let detectedGroups = [];
  const attachedInputs = new WeakMap(); // input -> record { input, host, btn, svg, group, fieldRole }
  const activeIconRecords = new Set(); // iterable set for cleanup & lock-state updates
  let activeDropdownHost = null;
  let activeDropdownKeyHandler = null;
  let activeBannerHost = null;
  let scanTimer = null;
  let rafScheduled = false;
  let vaultLocked = true;
  let lastSubmittedSignature = "";

  // --- Framework-safe native value setter ---
  function setNativeInputValue(input, value) {
    if (!input || input.disabled || input.readOnly) return false;
    input.focus({ preventScroll: true });

    const proto = Object.getPrototypeOf(input);
    const descriptor =
      Object.getOwnPropertyDescriptor(proto, "value") ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");

    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }

    const evtOpts = { bubbles: true, cancelable: true, composed: true };
    try {
      input.dispatchEvent(new KeyboardEvent("keydown", { ...evtOpts, key: "Unidentified" }));
      input.dispatchEvent(new InputEvent("input", { ...evtOpts, inputType: "insertText", data: null }));
    } catch {
      input.dispatchEvent(new Event("input", evtOpts));
    }
    input.dispatchEvent(new Event("change", evtOpts));
    try {
      input.dispatchEvent(new KeyboardEvent("keyup", { ...evtOpts, key: "Unidentified" }));
    } catch {
      // Ignore
    }
    return true;
  }

  function fillOtpCode(group, code, anchorInput = null) {
    if (!code) return false;
    const otpList = group?.otpInputs || (group?.otpInput ? [group.otpInput] : []);
    // Split multi-box 6/8-digit OTP inputs (maxlength="1")
    if (otpList.length >= 6 && otpList.length <= 8) {
      let ok = false;
      for (let i = 0; i < otpList.length && i < code.length; i++) {
        if (setNativeInputValue(otpList[i], code[i])) ok = true;
      }
      return ok;
    }
    const target = anchorInput || group?.otpInput || otpList[0];
    if (target) {
      return setNativeInputValue(target, code);
    }
    return false;
  }

  function fillGroup(group, credential, fillTotpOnly = false, anchorInput = null) {
    if (!group || !credential) return false;
    let filled = false;

    if (fillTotpOnly || group.kind === "otp") {
      if (credential.totp?.code) {
        return fillOtpCode(group, credential.totp.code, anchorInput);
      }
      return false;
    }

    if (group.usernameInput && credential.username) {
      if (setNativeInputValue(group.usernameInput, credential.username)) {
        filled = true;
      }
    }

    // Do NOT overwrite new-password fields with an existing password on signup/change-password forms
    if (group.passwordInput && credential.password && group.kind !== "signup") {
      if (setNativeInputValue(group.passwordInput, credential.password)) {
        filled = true;
      }
    }

    if (group.otpInput && credential.totp?.code) {
      if (fillOtpCode(group, credential.totp.code)) {
        filled = true;
      }
    }
    return filled;
  }

  function fillGeneratedPassword(group, password) {
    if (!group || !password) return;
    if (group.newPasswordFields && group.newPasswordFields.length > 0) {
      for (const el of group.newPasswordFields) {
        setNativeInputValue(el, password);
      }
    } else if (group.passwordInput) {
      setNativeInputValue(group.passwordInput, password);
    }
  }

  // --- Messaging helpers ---
  function sendToBackground(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
          } else {
            resolve(resp || { ok: false });
          }
        });
      } catch (err) {
        resolve({ ok: false, error: err.message });
      }
    });
  }

  // --- Closed Shadow DOM Dropdown with Keyboard Navigation ---
  function closeDropdown() {
    if (activeDropdownKeyHandler) {
      document.removeEventListener("keydown", activeDropdownKeyHandler, true);
      activeDropdownKeyHandler = null;
    }
    if (activeDropdownHost) {
      activeDropdownHost.remove();
      activeDropdownHost = null;
    }
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function openPickerDropdown(anchorInput, group, fieldRole) {
    closeDropdown();

    const rect = anchorInput.getBoundingClientRect();
    const host = document.createElement("div");
    host.setAttribute("data-localvault-ui", "dropdown");
    host.style.cssText = [
      "position: fixed",
      `top: ${Math.min(window.innerHeight - 60, rect.bottom + 4)}px`,
      `left: ${Math.max(8, Math.min(window.innerWidth - 310, rect.left))}px`,
      "z-index: 2147483647",
      "width: 304px",
    ].join(";");

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .lv-menu {
        background: #0f172a; color: #f1f5f9; border: 1px solid #334155;
        border-radius: 10px; box-shadow: 0 12px 32px rgba(0,0,0,0.45);
        overflow: hidden; font-size: 13px;
      }
      .lv-head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 8px 12px; background: #1e293b; border-bottom: 1px solid #334155;
        font-weight: 600; font-size: 12px; color: #93c5fd;
      }
      .lv-item {
        display: flex; flex-direction: column; gap: 2px; width: 100%;
        text-align: left; background: transparent; border: none; color: inherit;
        padding: 9px 12px; cursor: pointer; border-bottom: 1px solid #1e293b;
        font-family: inherit; font-size: 13px; outline: none;
      }
      .lv-item:last-child { border-bottom: none; }
      .lv-item:hover, .lv-item.lv-active { background: #1e3a8a; }
      .lv-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; width: 100%; }
      .lv-row-main { min-width: 0; flex: 1; }
      .lv-title { font-weight: 600; color: #f8fafc; display: flex; justify-content: space-between; gap: 6px; }
      .lv-sub { font-size: 12px; color: #94a3b8; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .lv-badge { font-size: 10px; background: #1d4ed8; color: #eff6ff; padding: 1px 6px; border-radius: 999px; }
      .lv-2fa-btn {
        background: #0f172a; color: #60a5fa; border: 1px solid #3b82f6; border-radius: 6px;
        padding: 3px 7px; font-size: 11px; font-weight: 700; cursor: pointer; flex-shrink: 0;
      }
      .lv-2fa-btn:hover { background: #2563eb; color: #fff; }
      .lv-warn { font-size: 11px; color: #fbbf24; margin-top: 2px; }
      .lv-empty { padding: 12px; color: #94a3b8; font-size: 12px; line-height: 1.4; }
      .lv-gen { color: #34d399; font-weight: 600; }
      .lv-hint { padding: 5px 12px; background: #0b1120; color: #64748b; font-size: 10.5px; border-top: 1px solid #1e293b; }
    `;
    shadow.appendChild(style);

    const menu = document.createElement("div");
    menu.className = "lv-menu";
    menu.innerHTML = `<div class="lv-head"><span>LocalVault (Offline)</span><span>${escapeHtml(location.hostname)}</span></div><div class="lv-empty">Loading...</div>`;
    shadow.appendChild(menu);

    document.documentElement.appendChild(host);
    activeDropdownHost = host;

    const resp = await sendToBackground({ action: "cs_get_matches" });
    if (activeDropdownHost !== host) return;

    vaultLocked = Boolean(resp.locked);
    updateAllIconStyles();

    const body = document.createElement("div");
    const clickableItems = [];

    if (resp.locked) {
      const msg = document.createElement("div");
      msg.className = "lv-empty";
      msg.textContent =
        "LocalVault is locked. Click the LocalVault toolbar icon (or press Alt+Shift+P) to unlock with your master password.";
      body.appendChild(msg);
    } else {
      const matches = resp.matches || [];
      if (fieldRole === "new-password") {
        const genBtn = document.createElement("button");
        genBtn.type = "button";
        genBtn.className = "lv-item";
        genBtn.innerHTML = `<span class="lv-gen">+ Generate &amp; Fill Strong Password</span><span class="lv-sub">CSPRNG 20-char password (offline)</span>`;
        genBtn.addEventListener("click", async () => {
          const g = await sendToBackground({ action: "cs_generate_password", options: { length: 20 } });
          if (g.ok && g.data?.password) {
            fillGeneratedPassword(group, g.data.password);
          }
          closeDropdown();
        });
        body.appendChild(genBtn);
        clickableItems.push(genBtn);
      }

      if (matches.length === 0) {
        const empty = document.createElement("div");
        empty.className = "lv-empty";
        empty.textContent = "No saved logins found for this website.";
        body.appendChild(empty);
      } else {
        const isOtpMode = fieldRole === "otp";
        const displayMatches = isOtpMode ? matches.filter((m) => m.has_totp) : matches;
        if (displayMatches.length === 0) {
          const empty = document.createElement("div");
          empty.className = "lv-empty";
          empty.textContent = isOtpMode
            ? "No saved 2FA (TOTP) secrets found for this website."
            : "No saved logins found for this website.";
          body.appendChild(empty);
        }
        for (const item of displayMatches) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "lv-item";
          const actionHint = isOtpMode ? "Fill 2FA Code" : item.username || "(no username)";
          const totpBadge = isOtpMode
            ? `<span class="lv-badge">2FA Code</span>`
            : item.has_totp
              ? `<span class="lv-2fa-btn" data-lv-fill-2fa="1" title="Fill 6-digit 2FA code into this field">Fill 2FA</span>`
              : "";
          const warnHtml = item.http_downgrade_warning
            ? `<div class="lv-warn">Warning: Saved as HTTPS, page is insecure HTTP</div>`
            : "";
          btn.innerHTML = `
            <div class="lv-row">
              <div class="lv-row-main">
                <div class="lv-title"><span>${escapeHtml(item.title)}</span></div>
                <div class="lv-sub">${escapeHtml(actionHint)}</div>
              </div>
              ${totpBadge}
            </div>
            ${warnHtml}
          `;
          btn.addEventListener("click", async (ev) => {
            const clicked2faBtn = Boolean(ev.target?.closest?.('[data-lv-fill-2fa="1"]'));
            if (item.http_downgrade_warning) {
              const proceed = window.confirm(
                "Security Warning: This login was saved for HTTPS, but this page is unencrypted HTTP. Fill anyway?"
              );
              if (!proceed) return;
            }
            const fillResp = await sendToBackground({
              action: "cs_request_fill",
              entryId: item.id,
            });
            if (fillResp.ok && fillResp.credential) {
              const fillOnlyTotp = isOtpMode || clicked2faBtn;
              fillGroup(group, fillResp.credential, fillOnlyTotp, anchorInput);
            }
            closeDropdown();
          });
          body.appendChild(btn);
          clickableItems.push(btn);
        }
      }
    }

    const headLabel =
      fieldRole === "otp"
        ? "LocalVault • 2FA Code"
        : fieldRole === "new-password"
          ? "LocalVault • New Password"
          : "LocalVault (Offline)";
    menu.innerHTML = `<div class="lv-head"><span>${headLabel}</span><span>${escapeHtml(location.hostname)}</span></div>`;
    menu.appendChild(body);

    if (clickableItems.length > 0) {
      let selectedIdx = 0;
      const highlight = () => {
        clickableItems.forEach((el, idx) => el.classList.toggle("lv-active", idx === selectedIdx));
      };
      highlight();

      const hint = document.createElement("div");
      hint.className = "lv-hint";
      hint.textContent = "↑/↓ select • Enter fill • Esc close";
      menu.appendChild(hint);

      activeDropdownKeyHandler = (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          e.stopPropagation();
          selectedIdx = (selectedIdx + 1) % clickableItems.length;
          highlight();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          e.stopPropagation();
          selectedIdx = (selectedIdx - 1 + clickableItems.length) % clickableItems.length;
          highlight();
        } else if (e.key === "Enter") {
          e.preventDefault();
          e.stopPropagation();
          clickableItems[selectedIdx]?.click();
        } else if (e.key === "Escape") {
          e.preventDefault();
          closeDropdown();
        }
      };
      document.addEventListener("keydown", activeDropdownKeyHandler, true);
    }
  }

  // --- Inline field trigger icon (closed Shadow DOM) ---
  function applyIconTheme(record) {
    const unlocked = !vaultLocked;
    record.btn.style.border = unlocked ? "1px solid #3b82f6" : "1px solid #64748b";
    record.btn.style.background = unlocked ? "#1e293b" : "#0f172a";
    if (record.svg) {
      record.svg.setAttribute("stroke", unlocked ? "#60a5fa" : "#94a3b8");
    }
  }

  function updateAllIconStyles() {
    for (const rec of activeIconRecords) {
      applyIconTheme(rec);
    }
  }

  function positionFieldIcon(record) {
    const { input, host } = record;
    if (!input.isConnected) {
      host.remove();
      activeIconRecords.delete(record);
      return;
    }
    if (!detector.isElementVisible(input, window)) {
      host.style.display = "none";
      return;
    }
    const rect = input.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 16 || rect.bottom < 0 || rect.top > window.innerHeight) {
      host.style.display = "none";
      return;
    }
    host.style.display = "block";
    const size = Math.min(22, Math.max(16, rect.height - 8));
    host.style.top = `${rect.top + (rect.height - size) / 2}px`;
    host.style.left = `${rect.right - size - 8}px`;
    host.style.width = `${size}px`;
    host.style.height = `${size}px`;
  }

  function attachIconToInput(input, group, fieldRole) {
    const existing = attachedInputs.get(input);
    if (existing && existing.host.isConnected) {
      existing.group = group;
      existing.fieldRole = fieldRole;
      positionFieldIcon(existing);
      return;
    }

    const host = document.createElement("div");
    host.setAttribute("data-localvault-ui", "icon");
    host.style.cssText = "position: fixed; z-index: 2147483646; pointer-events: auto;";

    const shadow = host.attachShadow({ mode: "closed" });
    const btn = document.createElement("button");
    btn.type = "button";
    btn.title =
      fieldRole === "new-password"
        ? "LocalVault: Generate password"
        : fieldRole === "otp"
          ? "LocalVault: Fill 2FA code"
          : "LocalVault: Autofill";
    btn.style.cssText = [
      "all: initial",
      "display: flex",
      "align-items: center",
      "justify-content: center",
      "width: 100%",
      "height: 100%",
      "border-radius: 5px",
      "cursor: pointer",
      "padding: 2px",
      "box-sizing: border-box",
      "opacity: 0.88",
    ].join(";");

    btn.innerHTML =
      '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#60a5fa" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
    const svg = btn.querySelector("svg");

    const record = { input, host, btn, svg, group, fieldRole };
    applyIconTheme(record);

    btn.addEventListener("mouseenter", () => {
      btn.style.opacity = "1";
      btn.style.background = vaultLocked ? "#334155" : "#1d4ed8";
    });
    btn.addEventListener("mouseleave", () => {
      btn.style.opacity = "0.88";
      applyIconTheme(record);
    });
    btn.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const latest = attachedInputs.get(input);
      if (latest) {
        openPickerDropdown(input, latest.group, latest.fieldRole);
      }
    });

    shadow.appendChild(btn);
    document.documentElement.appendChild(host);
    attachedInputs.set(input, record);
    activeIconRecords.add(record);
    positionFieldIcon(record);
  }

  function cleanupOrphanedIcons() {
    for (const rec of Array.from(activeIconRecords)) {
      if (!rec.input.isConnected) {
        rec.host.remove();
        activeIconRecords.delete(rec);
      }
    }
  }

  function repositionAllIcons() {
    rafScheduled = false;
    for (const rec of Array.from(activeIconRecords)) {
      positionFieldIcon(rec);
    }
  }

  function scheduleReposition() {
    if (rafScheduled || activeIconRecords.size === 0) return;
    rafScheduled = true;
    requestAnimationFrame(repositionAllIcons);
  }

  // --- Save / Update Credential Prompt Banner (closed Shadow DOM) ---
  function closeBanner(notifyDismiss = false) {
    if (activeBannerHost) {
      activeBannerHost.remove();
      activeBannerHost = null;
    }
    if (notifyDismiss) {
      sendToBackground({ action: "cs_dismiss_pending_save" });
    }
  }

  function showSaveBanner(candidate, username, password = "") {
    closeBanner(false);
    const isUpdate = candidate.action === "update";

    const host = document.createElement("div");
    host.setAttribute("data-localvault-ui", "banner");
    host.style.cssText = "position: fixed; top: 16px; right: 16px; z-index: 2147483647; width: 330px;";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .card {
        background: #0f172a; color: #f8fafc; border: 1px solid #3b82f6;
        border-radius: 12px; padding: 14px; box-shadow: 0 14px 36px rgba(0,0,0,0.5);
        font-size: 13px;
      }
      .hdr { font-weight: 700; font-size: 14px; color: #93c5fd; margin-bottom: 6px; display: flex; justify-content: space-between; }
      .sub { color: #cbd5e1; margin-bottom: 10px; line-height: 1.4; word-break: break-word; }
      .input {
        width: 100%; box-sizing: border-box; background: #1e293b; color: #f8fafc;
        border: 1px solid #334155; border-radius: 6px; padding: 6px 8px;
        margin-bottom: 10px; font-size: 12px;
      }
      .row { display: flex; gap: 8px; justify-content: flex-end; }
      button {
        border: none; border-radius: 7px; padding: 7px 11px; font-size: 12px;
        font-weight: 600; cursor: pointer; font-family: inherit;
      }
      .primary { background: #2563eb; color: #fff; }
      .primary:hover { background: #1d4ed8; }
      .ghost { background: #1e293b; color: #cbd5e1; }
      .ghost:hover { background: #334155; }
      .close { background: transparent; color: #94a3b8; padding: 0 4px; font-size: 16px; }
    `;
    shadow.appendChild(style);

    const card = document.createElement("div");
    card.className = "card";
    card.innerHTML = `
      <div class="hdr">
        <span>${isUpdate ? "Update password in LocalVault?" : "Save login to LocalVault?"}</span>
        <button type="button" class="close" aria-label="Dismiss">&times;</button>
      </div>
      <div class="sub">${escapeHtml(candidate.title || location.hostname)}</div>
      <input class="input" type="text" value="${escapeHtml(username)}" placeholder="Username or email" />
      <div class="row">
        <button type="button" class="ghost" data-act="never">Never</button>
        <button type="button" class="primary" data-act="save">${isUpdate ? "Update" : "Save"}</button>
      </div>
    `;
    shadow.appendChild(card);

    const userField = card.querySelector("input");
    card.querySelector(".close").addEventListener("click", () => closeBanner(true));
    card.querySelector('[data-act="never"]').addEventListener("click", async () => {
      await sendToBackground({ action: "cs_never_save_origin" });
      closeBanner(false);
    });
    card.querySelector('[data-act="save"]').addEventListener("click", async () => {
      await sendToBackground({
        action: "cs_save_captured_credential",
        existingId: isUpdate ? candidate.existing_id : null,
        title: candidate.title || location.hostname,
        username: userField.value.trim(),
        password,
      });
      closeBanner(false);
    });

    document.documentElement.appendChild(host);
    activeBannerHost = host;
  }

  async function inspectGroupForSubmission(group) {
    if (!group) return;
    const username = group.usernameInput ? group.usernameInput.value.trim() : "";
    const pwEl =
      (group.newPasswordFields && group.newPasswordFields[0]) || group.passwordInput;
    const password = pwEl ? pwEl.value : "";

    // Multi-step step 1: cache username in service worker RAM
    if (username && !password) {
      await sendToBackground({ action: "cs_cache_username", username });
      return;
    }

    if (!password) return;
    const sig = `${location.origin}|${username}|${password.length}`;
    if (sig === lastSubmittedSignature) return;
    lastSubmittedSignature = sig;
    setTimeout(() => {
      lastSubmittedSignature = "";
    }, 4000);

    const resp = await sendToBackground({
      action: "cs_credential_submitted",
      username,
      password,
    });
    if (resp.ok && resp.candidate && ["save", "update"].includes(resp.candidate.action)) {
      showSaveBanner(resp.candidate, resp.candidate.username || username, password);
    }
  }

  function wireSubmissionListeners(group) {
    const container = group.container;
    if (container && !container.__lvWired) {
      container.__lvWired = true;
      if (container.tagName === "FORM") {
        container.addEventListener("submit", () => inspectGroupForSubmission(group), true);
      }
      container.addEventListener(
        "click",
        (e) => {
          const btn = e.target?.closest?.('button, input[type="submit"], [role="button"]');
          if (btn) {
            setTimeout(() => inspectGroupForSubmission(group), 120);
          }
        },
        true
      );
    }

    const keyTarget = group.passwordInput || group.usernameInput;
    if (keyTarget && !keyTarget.__lvKeyWired) {
      keyTarget.__lvKeyWired = true;
      keyTarget.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          setTimeout(() => inspectGroupForSubmission(group), 120);
        }
      });
      keyTarget.addEventListener("blur", () => {
        if (group.usernameInput && !group.passwordInput && group.usernameInput.value.trim()) {
          sendToBackground({
            action: "cs_cache_username",
            username: group.usernameInput.value.trim(),
          });
        }
      });
    }
  }

  // --- Scanning & Filtered MutationObserver ---
  function scanPage() {
    cleanupOrphanedIcons();
    detectedGroups = detector.detectFormGroups(document, window);
    for (const group of detectedGroups) {
      if (group.usernameInput) {
        attachIconToInput(group.usernameInput, group, "username");
      }
      if (group.passwordInput) {
        const role = group.kind === "signup" ? "new-password" : "password";
        attachIconToInput(group.passwordInput, group, role);
      }
      for (const np of group.newPasswordFields || []) {
        if (np !== group.passwordInput) {
          attachIconToInput(np, group, "new-password");
        }
      }
      if (group.otpInput) {
        attachIconToInput(group.otpInput, group, "otp");
      }
      wireSubmissionListeners(group);
    }
    scheduleReposition();
  }

  function scheduleScan() {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(scanPage, 250);
  }

  // Listen for messages from service worker / popup
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.action === "perform_autofill" && msg.credential) {
      scanPage();
      const target =
        detectedGroups.find((g) => (msg.fillTotpOnly ? g.otpInput : g.passwordInput || g.usernameInput)) ||
        detectedGroups[0];
      const ok = fillGroup(target, msg.credential, Boolean(msg.fillTotpOnly));
      sendResponse({ ok });
      return false;
    }

    if (msg?.action === "vault_state_changed") {
      vaultLocked = Boolean(msg.locked);
      updateAllIconStyles();
      if (vaultLocked) {
        closeDropdown();
        closeBanner(false);
      }
      sendResponse({ ok: true });
      return false;
    }

    if (msg?.action === "show_pending_save_banner" && msg.candidate && window === window.top) {
      showSaveBanner(msg.candidate, msg.username || "", "");
      sendResponse({ ok: true });
      return false;
    }

    if (msg?.action === "find_otpauth_links" && window === window.top) {
      const links = Array.from(document.querySelectorAll('a[href^="otpauth://"]'))
        .map((a) => a.getAttribute("href"))
        .filter(Boolean);
      sendResponse({ ok: true, links });
      return false;
    }

    if (msg?.action === "start_qr_region_select" && window === window.top) {
      startQrRegionOverlay();
      sendResponse({ ok: true });
      return false;
    }

    return false;
  });

  // --- 1Password-style QR Region Selector & Save 2FA Banner (closed Shadow DOM) ---
  let activeQrOverlayHost = null;

  function closeQrOverlay() {
    if (activeQrOverlayHost) {
      activeQrOverlayHost.remove();
      activeQrOverlayHost = null;
    }
  }

  function showSave2faBanner(otp, totp, matches) {
    closeBanner(false);
    const host = document.createElement("div");
    host.setAttribute("data-localvault-ui", "banner");
    host.style.cssText = "position: fixed; top: 16px; right: 16px; z-index: 2147483647; width: 350px;";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .card {
        background: #0f172a; color: #f8fafc; border: 1px solid #3b82f6;
        border-radius: 12px; padding: 14px; box-shadow: 0 14px 36px rgba(0,0,0,0.55);
        font-size: 13px;
      }
      .hdr { font-weight: 700; font-size: 14px; color: #34d399; margin-bottom: 6px; display: flex; justify-content: space-between; }
      .sub { color: #cbd5e1; margin-bottom: 10px; font-size: 12px; }
      .code-box {
        display: flex; align-items: center; justify-content: space-between;
        background: #1e293b; border: 1px solid #1d4ed8; border-radius: 8px;
        padding: 8px 10px; margin-bottom: 10px;
      }
      .code { font-family: ui-monospace, monospace; font-size: 20px; font-weight: 700; letter-spacing: 0.14em; color: #60a5fa; }
      select {
        width: 100%; box-sizing: border-box; background: #1e293b; color: #f8fafc;
        border: 1px solid #334155; border-radius: 6px; padding: 7px 8px;
        margin-bottom: 10px; font-size: 12px;
      }
      .row { display: flex; gap: 8px; justify-content: flex-end; }
      button {
        border: none; border-radius: 7px; padding: 7px 11px; font-size: 12px;
        font-weight: 600; cursor: pointer; font-family: inherit;
      }
      .primary { background: #2563eb; color: #fff; }
      .primary:hover { background: #1d4ed8; }
      .ghost { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }
      .close { background: transparent; color: #94a3b8; padding: 0 4px; font-size: 16px; border: none; }
      .msg { font-size: 11.5px; color: #34d399; margin-top: 6px; }
    `;
    shadow.appendChild(style);

    const optionsHtml = [
      ...(matches || []).map(
        (m) =>
          `<option value="${escapeHtml(m.id)}">Attach to: ${escapeHtml(m.title)} (${escapeHtml(m.username || "no user")})</option>`
      ),
      `<option value="">+ Create new login (${escapeHtml(otp.issuer || location.hostname)})</option>`,
    ].join("");

    const card = document.createElement("div");
    card.className = "card";
    card.innerHTML = `
      <div class="hdr">
        <span>2FA QR Code Scanned!</span>
        <button type="button" class="close" aria-label="Dismiss">&times;</button>
      </div>
      <div class="sub">${escapeHtml(otp.issuer || location.hostname)}${otp.account ? " — " + escapeHtml(otp.account) : ""}</div>
      <div class="code-box">
        <span class="code">${escapeHtml(totp.code)}</span>
        <button type="button" class="ghost" data-act="copy">Copy Code</button>
      </div>
      <select data-el="target">${optionsHtml}</select>
      <div class="row">
        <button type="button" class="ghost" data-act="cancel">Cancel</button>
        <button type="button" class="primary" data-act="save">Save 2FA to Vault</button>
      </div>
      <div class="msg" data-el="status"></div>
    `;
    shadow.appendChild(card);

    const statusEl = card.querySelector('[data-el="status"]');
    const selectEl = card.querySelector('[data-el="target"]');

    card.querySelector(".close").addEventListener("click", () => closeBanner(false));
    card.querySelector('[data-act="cancel"]').addEventListener("click", () => closeBanner(false));
    card.querySelector('[data-act="copy"]').addEventListener("click", async () => {
      await sendToBackground({ action: "cs_copy_totp", code: totp.code });
      statusEl.textContent = `Copied ${totp.code} (auto-clears in 30s)`;
    });
    card.querySelector('[data-act="save"]').addEventListener("click", async () => {
      const resp = await sendToBackground({
        action: "cs_save_2fa_secret",
        entryId: selectEl.value || null,
        title: otp.issuer || location.hostname,
        username: otp.account || "",
        totpUri: otp.uri,
      });
      if (resp?.ok) {
        await sendToBackground({ action: "cs_copy_totp", code: totp.code });
        statusEl.textContent = "Saved 2FA to LocalVault & copied verification code!";
        setTimeout(() => closeBanner(false), 1800);
      } else {
        statusEl.style.color = "#f87171";
        statusEl.textContent = resp?.error || "Failed to save 2FA";
      }
    });

    document.documentElement.appendChild(host);
    activeBannerHost = host;
  }

  function startQrRegionOverlay() {
    closeQrOverlay();
    closeDropdown();

    const host = document.createElement("div");
    host.setAttribute("data-localvault-ui", "qr-overlay");
    host.style.cssText = "position: fixed; inset: 0; z-index: 2147483647; cursor: crosshair;";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .backdrop {
        position: fixed; inset: 0; background: rgba(2, 6, 23, 0.45);
        user-select: none; cursor: crosshair;
      }
      .tip {
        position: fixed; top: 18px; left: 50%; transform: translateX(-50%);
        background: #0f172a; color: #f8fafc; border: 1px solid #3b82f6;
        border-radius: 999px; padding: 8px 16px; font-size: 13px; font-weight: 600;
        box-shadow: 0 8px 24px rgba(0,0,0,0.45); pointer-events: none;
      }
      .box {
        position: fixed; border: 2px solid #60a5fa; background: rgba(59, 130, 246, 0.14);
        border-radius: 4px; pointer-events: none; display: none;
      }
    `;
    shadow.appendChild(style);

    const backdrop = document.createElement("div");
    backdrop.className = "backdrop";
    const tip = document.createElement("div");
    tip.className = "tip";
    tip.textContent = "Drag a box around the 2FA QR code • Press Esc to cancel";
    const box = document.createElement("div");
    box.className = "box";

    backdrop.appendChild(tip);
    backdrop.appendChild(box);
    shadow.appendChild(backdrop);

    let startX = 0;
    let startY = 0;
    let dragging = false;

    const onEsc = (e) => {
      if (e.key === "Escape") {
        document.removeEventListener("keydown", onEsc, true);
        closeQrOverlay();
        sendToBackground({ action: "cs_qr_region_cancel" });
      }
    };
    document.addEventListener("keydown", onEsc, true);

    backdrop.addEventListener("mousedown", (e) => {
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      box.style.display = "block";
      box.style.left = `${startX}px`;
      box.style.top = `${startY}px`;
      box.style.width = "0px";
      box.style.height = "0px";
    });

    backdrop.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      const x = Math.min(startX, e.clientX);
      const y = Math.min(startY, e.clientY);
      const w = Math.abs(e.clientX - startX);
      const h = Math.abs(e.clientY - startY);
      box.style.left = `${x}px`;
      box.style.top = `${y}px`;
      box.style.width = `${w}px`;
      box.style.height = `${h}px`;
    });

    backdrop.addEventListener("mouseup", async (e) => {
      if (!dragging) return;
      dragging = false;
      document.removeEventListener("keydown", onEsc, true);
      const x = Math.min(startX, e.clientX);
      const y = Math.min(startY, e.clientY);
      const w = Math.abs(e.clientX - startX);
      const h = Math.abs(e.clientY - startY);
      closeQrOverlay();

      if (w < 20 || h < 20) {
        sendToBackground({ action: "cs_qr_region_cancel" });
        return;
      }

      const cropNorm = {
        x: x / window.innerWidth,
        y: y / window.innerHeight,
        w: w / window.innerWidth,
        h: h / window.innerHeight,
      };
      const resp = await sendToBackground({ action: "cs_qr_region_selected", cropNorm });
      if (resp?.ok && resp.otp) {
        showSave2faBanner(resp.otp, resp.totp, resp.matches);
      } else {
        window.alert(`LocalVault QR Scan: ${resp?.error || "Could not decode QR code in that region."}`);
      }
    });

    document.documentElement.appendChild(host);
    activeQrOverlayHost = host;
  }

  // Dismiss dropdown on outside click or Escape
  document.addEventListener("mousedown", (e) => {
    if (activeDropdownHost && e.target !== activeDropdownHost) {
      closeDropdown();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDropdown();
      closeBanner(true);
    }
  });

  window.addEventListener("scroll", scheduleReposition, { passive: true, capture: true });
  window.addEventListener("resize", scheduleReposition, { passive: true });
  window.addEventListener("popstate", scheduleScan);

  const observer = new MutationObserver((records) => {
    if (detector.isRelevantMutation(records)) {
      scheduleScan();
    }
  });
  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  // Sync initial lock state & check for post-redirect pending Save/Update prompt
  sendToBackground({ action: "cs_get_lock_state" }).then((st) => {
    if (st && typeof st.locked === "boolean") {
      vaultLocked = st.locked;
      updateAllIconStyles();
    }
  });

  if (window === window.top) {
    sendToBackground({ action: "cs_check_pending_save" }).then((resp) => {
      if (resp?.ok && resp.pending?.candidate) {
        showSaveBanner(resp.pending.candidate, resp.pending.username || "", "");
      }
    });
  }

  scanPage();
})();
