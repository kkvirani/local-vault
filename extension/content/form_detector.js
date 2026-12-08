/**
 * LocalVault Universal Form Detection Engine
 * Recognizes:
 *  - Standard <form> login pages
 *  - Form-less React / Vue / Angular / Svelte SPAs
 *  - Multi-step logins (step 1 email/username, step 2 password)
 *  - Shadow DOM web components
 *  - Signup / Change-password forms (current-password vs new-password)
 *  - OTP / 2FA code inputs
 * Excludes hidden honeypots, invisible elements, and search boxes.
 */
(function initFormDetector(globalScope) {
  "use strict";

  const USER_HINT_RE =
    /(user|usr|email|e-mail|mail|login|logon|signin|sign-in|account|acct|handle|member|identifier|id_login|phone|mobile)/i;
  const SEARCH_HINT_RE = /(search|query|filter|keyword|find|lookup|q$)/i;
  const NEW_PW_HINT_RE = /(new[-_ ]?pass|confirm|repeat|retype|verify[-_ ]?pass|create[-_ ]?pass|signup|register)/i;
  const CUR_PW_HINT_RE = /(current[-_ ]?pass|old[-_ ]?pass|existing[-_ ]?pass)/i;
  const STRONG_OTP_RE =
    /(otp|totp|2fa|mfa|two[-_ ]?factor|multi[-_ ]?factor|authenticator|one[-_ ]?time|passcode|security[-_ ]?code|verif(?:y|ication)[-_ ]?code|auth(?:entication)?[-_ ]?code|confirm(?:ation)?[-_ ]?code|6[-_ ]?digit|six[-_ ]?digit|8[-_ ]?digit|app[-_ ]?code|totp[-_ ]?pin)/i;
  const WEAK_OTP_RE = /(\bcode\b|\bpin\b|\btoken\b|enter[-_ ]?code|digits?)/i;
  const OTP_PLACEHOLDER_RE = /^(?:0{6,8}|x{6,8}|•{6,8}|\*{6,8}|123[\s-]?456|000[\s-]?000)$/i;
  const NON_OTP_NUMERIC_RE = /(zip|postal|postcode|cvv|cvc|card|credit|expir|phone|mobile|tel|year|month|day|dob|birth|ssn|amount|price|qty|quantity)/i;
  const LOGIN_BTN_RE = /(log\s*in|sign\s*in|next|continue|submit|enter|unlock|authenticate|verify)/i;

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "SVG", "PATH", "LINK", "META", "HEAD"]);

  function collectInputs(root, out = []) {
    if (!root) return out;

    // Fast browser path: zero-allocation TreeWalker skips non-form subtrees & LocalVault UI
    const doc = root.ownerDocument || (root.nodeType === 9 ? root : null);
    if (doc && typeof doc.createTreeWalker === "function" && typeof NodeFilter !== "undefined") {
      const startNode = root.nodeType === 9 ? root.body || root.documentElement : root;
      if (!startNode) return out;
      const walker = doc.createTreeWalker(startNode, NodeFilter.SHOW_ELEMENT, {
        acceptNode(node) {
          if (SKIP_TAGS.has(node.tagName)) return NodeFilter.FILTER_REJECT;
          if (node.getAttribute && node.getAttribute("data-localvault-ui")) {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_ACCEPT;
        },
      });
      let current = walker.currentNode;
      while (current) {
        if (current.tagName === "INPUT") {
          out.push(current);
        }
        if (current.shadowRoot) {
          collectInputs(current.shadowRoot, out);
        }
        current = walker.nextNode();
      }
      return out;
    }

    // Fallback for lightweight DOM mocks in unit tests
    const elements = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of elements) {
      if (el.tagName === "INPUT") {
        out.push(el);
      }
      if (el.shadowRoot) {
        collectInputs(el.shadowRoot, out);
      }
    }
    return out;
  }

  function isRelevantMutation(records) {
    for (const rec of records) {
      const nodes = [...(rec.addedNodes || []), ...(rec.removedNodes || [])];
      for (const node of nodes) {
        if (!node || node.nodeType !== 1) continue;
        if (node.getAttribute && node.getAttribute("data-localvault-ui")) continue;
        const tag = node.tagName;
        if (tag === "INPUT" || tag === "FORM" || tag === "DIALOG" || (tag && tag.includes("-"))) {
          return true;
        }
        if (node.shadowRoot) return true;
        if (node.querySelector && node.querySelector("input, form")) return true;
      }
    }
    return false;
  }

  function isElementVisible(el, win) {
    if (!el || el.disabled || el.readOnly) return false;
    const type = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (type === "hidden") return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    if (el.hasAttribute("hidden")) return false;

    // Fast layout check first: display:none / collapsed elements short-circuit before getComputedStyle
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect && (rect.width < 8 || rect.height < 8)) return false;
      // Reject off-screen honeypot inputs positioned far outside viewport
      if (rect && (rect.right < -500 || rect.bottom < -500)) return false;
    }

    const view = win || (typeof window !== "undefined" ? window : null);
    if (view && typeof view.getComputedStyle === "function") {
      const style = view.getComputedStyle(el);
      if (style) {
        if (style.display === "none" || style.visibility === "hidden") return false;
        if (parseFloat(style.opacity || "1") <= 0.05) return false;
      }
    }
    return true;
  }

  function getFieldSignals(el) {
    const parts = [
      el.getAttribute("name") || "",
      el.getAttribute("id") || "",
      el.getAttribute("placeholder") || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("autocomplete") || "",
      el.getAttribute("data-testid") || "",
      el.getAttribute("data-test") || "",
    ];

    // Check associated <label> and aria-describedby helper text
    const id = el.getAttribute("id");
    const root = el.getRootNode ? el.getRootNode() : null;
    if (id && root && typeof root.querySelector === "function") {
      try {
        const lbl = root.querySelector(`label[for="${id.replace(/"/g, '\\"')}"]`);
        if (lbl && lbl.textContent) parts.push(lbl.textContent.trim());
      } catch {
        // Ignore invalid selector characters
      }
    }
    const describedBy = el.getAttribute("aria-describedby") || "";
    if (describedBy && root && typeof root.getElementById === "function") {
      for (const descId of describedBy.trim().split(/\s+/)) {
        const descEl = root.getElementById(descId);
        if (descEl && descEl.textContent) parts.push(descEl.textContent.trim().slice(0, 140));
      }
    }
    if (el.closest) {
      const parentLabel = el.closest("label");
      if (parentLabel && parentLabel.textContent) {
        parts.push(parentLabel.textContent.trim());
      }
    }
    return parts.join(" ");
  }

  function getContainerContextText(container) {
    if (!container || typeof container.querySelectorAll !== "function") return "";
    const snippets = [];
    const nodes = container.querySelectorAll("h1, h2, h3, h4, label, p, legend");
    let count = 0;
    for (const n of nodes) {
      const txt = (n.textContent || "").trim();
      if (txt) {
        snippets.push(txt.slice(0, 120));
        count++;
        if (count >= 6) break;
      }
    }
    return snippets.join(" ");
  }

  function getInputType(el) {
    return (el.getAttribute("type") || el.type || "text").toLowerCase();
  }

  function isSearchInput(el, signals) {
    const type = getInputType(el);
    if (type === "search") return true;
    if ((el.getAttribute("role") || "").toLowerCase() === "searchbox") return true;
    if (el.closest && el.closest('[role="search"]')) return true;
    const name = el.getAttribute("name") || "";
    const id = el.getAttribute("id") || "";
    const placeholder = el.getAttribute("placeholder") || "";
    if (SEARCH_HINT_RE.test(`${name} ${id} ${placeholder}`) && !USER_HINT_RE.test(signals)) {
      return true;
    }
    return false;
  }

  function isPasswordField(el, signals) {
    const type = getInputType(el);
    if (type === "password") return true;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "current-password" || ac === "new-password") return true;
    // Some sites toggle password visibility by switching type="text"
    if (el.dataset && el.dataset.lvWasPassword === "1") return true;
    if (type === "text" && /\bpassword\b/i.test(signals) && !SEARCH_HINT_RE.test(signals)) {
      return false; // Conservative unless explicitly autocomplete/password
    }
    return false;
  }

  function isOtpField(el, signals, contextText = "") {
    const type = getInputType(el);
    if (!["text", "tel", "number", "password"].includes(type)) return false;

    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "one-time-code") return true;
    // Never misclassify explicit email/username fields as OTP
    if (ac === "username" || ac === "email" || ac === "current-password" || ac === "new-password") {
      return false;
    }

    const maxLen = parseInt(el.getAttribute("maxlength") || "0", 10);
    const inputMode = (el.getAttribute("inputmode") || "").toLowerCase();
    const pattern = el.getAttribute("pattern") || "";
    const placeholder = (el.getAttribute("placeholder") || "").trim();
    const isNumericHint =
      type === "number" ||
      inputMode === "numeric" ||
      inputMode === "decimal" ||
      /^\[0-9\]|\\d/.test(pattern);

    if (NON_OTP_NUMERIC_RE.test(signals) && !STRONG_OTP_RE.test(signals)) {
      return false;
    }

    if (STRONG_OTP_RE.test(signals)) {
      if (type !== "password" || (maxLen >= 4 && maxLen <= 8) || isNumericHint) return true;
    }

    if (placeholder && OTP_PLACEHOLDER_RE.test(placeholder) && type !== "password") {
      return true;
    }

    if (type !== "password") {
      if (WEAK_OTP_RE.test(signals)) {
        if ((maxLen >= 4 && maxLen <= 8) || isNumericHint || STRONG_OTP_RE.test(contextText)) {
          return true;
        }
      }
      if (isNumericHint && maxLen >= 6 && maxLen <= 8) {
        return true;
      }
      // Generic single text box inside a container explicitly asking for 2FA/authenticator code
      if (maxLen >= 6 && maxLen <= 8 && STRONG_OTP_RE.test(contextText)) {
        return true;
      }
    }
    return false;
  }

  function findSplitOtpGroup(inputs) {
    // Detect 6 or 8 consecutive single-character inputs (common in Discord/Stripe/Auth0/Clerk)
    const run = [];
    for (const el of inputs) {
      const type = getInputType(el);
      const maxLen = parseInt(el.getAttribute("maxlength") || "0", 10);
      if (["text", "tel", "number"].includes(type) && maxLen === 1) {
        run.push(el);
      } else if (run.length >= 6) {
        break;
      } else {
        run.length = 0;
      }
    }
    return run.length === 6 || run.length === 8 ? run : [];
  }

  function scoreUsernameCandidate(el) {
    const type = getInputType(el);
    if (!["text", "email", "tel", "username"].includes(type)) return -1;
    const signals = getFieldSignals(el);
    if (isSearchInput(el, signals)) return -1;
    if (isOtpField(el, signals)) return -1;

    let score = 0;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac.includes("username")) score += 60;
    if (ac.includes("email")) score += 50;
    if (type === "email") score += 45;
    if (USER_HINT_RE.test(signals)) score += 35;
    if (type === "text") score += 10;
    if (type === "tel") score += 5;
    return score;
  }

  function getLogicalContainer(el) {
    if (el.form) return el.form;
    if (el.closest) {
      const form = el.closest("form");
      if (form) return form;
      const dialog = el.closest('[role="dialog"], dialog, main, section, article');
      if (dialog) return dialog;
    }
    return el.getRootNode ? el.getRootNode() : null;
  }

  function hasLoginActionButton(container) {
    if (!container || typeof container.querySelectorAll !== "function") return false;
    const buttons = container.querySelectorAll('button, input[type="submit"], [role="button"]');
    for (const btn of buttons) {
      const text = (btn.textContent || btn.value || btn.getAttribute("aria-label") || "").trim();
      if (LOGIN_BTN_RE.test(text)) return true;
    }
    return false;
  }

  function classifyPasswordRole(pwEl, allGroupPasswords) {
    const ac = (pwEl.getAttribute("autocomplete") || "").toLowerCase();
    const signals = getFieldSignals(pwEl);
    if (ac === "new-password" || NEW_PW_HINT_RE.test(signals)) return "new-password";
    if (ac === "current-password" || CUR_PW_HINT_RE.test(signals)) return "current-password";
    if (allGroupPasswords.length >= 2) {
      // If 3 passwords: [current, new, confirm]; if 2 passwords: usually [new, confirm] on signup
      if (allGroupPasswords.length >= 3 && pwEl === allGroupPasswords[0]) {
        return "current-password";
      }
      return "new-password";
    }
    return "current-password";
  }

  /**
   * Scan document (and open Shadow DOMs) for login, signup/change-password,
   * multi-step username, and OTP field groups.
   */
  function detectFormGroups(doc, win) {
    const allInputs = collectInputs(doc);
    const visibleInputs = allInputs.filter((el) => isElementVisible(el, win));

    // Mark password inputs so visibility toggle (type="password" -> "text") retains tracking
    for (const el of visibleInputs) {
      if (getInputType(el) === "password" && el.dataset) {
        el.dataset.lvWasPassword = "1";
      }
    }

    const groups = [];
    const claimedUsers = new Set();
    const claimedPasswords = new Set();

    // Group visible inputs by logical container
    const byContainer = new Map();
    for (const el of visibleInputs) {
      const container = getLogicalContainer(el) || doc;
      if (!byContainer.has(container)) byContainer.set(container, []);
      byContainer.get(container).push(el);
    }

    for (const [container, inputs] of byContainer.entries()) {
      const contextText = getContainerContextText(container);
      const splitOtp = findSplitOtpGroup(inputs);
      const splitOtpSet = new Set(splitOtp);
      const otpInputs = inputs.filter(
        (el) => splitOtpSet.has(el) || isOtpField(el, getFieldSignals(el), contextText)
      );
      const otpSet = new Set(otpInputs);
      const pwInputs = inputs.filter(
        (el) => !otpSet.has(el) && isPasswordField(el, getFieldSignals(el))
      );

      if (pwInputs.length > 0) {
        // Find best preceding username candidate in this container
        const firstPwIdx = inputs.indexOf(pwInputs[0]);
        let bestUser = null;
        let bestScore = 0;

        for (let i = firstPwIdx - 1; i >= 0; i--) {
          const cand = inputs[i];
          if (pwInputs.includes(cand) || otpSet.has(cand)) continue;
          const score = scoreUsernameCandidate(cand);
          // Closer preceding text/email field gets proximity bonus
          const proximity = Math.max(0, 15 - (firstPwIdx - i) * 3);
          if (score > 0 && score + proximity > bestScore) {
            bestScore = score + proximity;
            bestUser = cand;
          }
        }

        const passwordFields = pwInputs.map((el) => ({
          element: el,
          role: classifyPasswordRole(el, pwInputs),
        }));

        const hasCurrent = passwordFields.some((p) => p.role === "current-password");
        const hasNew = passwordFields.some((p) => p.role === "new-password");
        let kind = "login";
        if (hasNew && hasCurrent) kind = "change-password";
        else if (hasNew) kind = "signup";

        const primaryPassword =
          (passwordFields.find((p) => p.role === "current-password") || passwordFields[0]).element;
        const newPasswordFields = passwordFields
          .filter((p) => p.role === "new-password")
          .map((p) => p.element);

        if (bestUser) claimedUsers.add(bestUser);
        for (const p of pwInputs) claimedPasswords.add(p);

        groups.push({
          kind,
          container,
          usernameInput: bestUser,
          passwordInput: primaryPassword,
          passwordFields,
          newPasswordFields,
          otpInput: otpInputs[0] || null,
          otpInputs: splitOtp.length > 0 ? splitOtp : otpInputs.slice(0, 1),
        });
      } else {
        // Multi-step step-1 login (username/email only) or standalone OTP step
        if (otpInputs.length > 0) {
          groups.push({
            kind: "otp",
            container,
            usernameInput: null,
            passwordInput: null,
            passwordFields: [],
            newPasswordFields: [],
            otpInput: otpInputs[0],
            otpInputs: splitOtp.length > 0 ? splitOtp : otpInputs.slice(0, 1),
          });
        }

        // Only detect password-less username field if strong login signal is present
        let bestStep1 = null;
        let bestScore = 0;
        const hasLoginBtn = hasLoginActionButton(container);
        for (const el of inputs) {
          if (otpSet.has(el) || claimedUsers.has(el)) continue;
          const score = scoreUsernameCandidate(el);
          // Require high confidence (autocomplete username/email or type=email + login button)
          const minThreshold = hasLoginBtn ? 45 : 60;
          if (score >= minThreshold && score > bestScore) {
            bestScore = score;
            bestStep1 = el;
          }
        }
        if (bestStep1) {
          claimedUsers.add(bestStep1);
          groups.push({
            kind: "username-step",
            container,
            usernameInput: bestStep1,
            passwordInput: null,
            passwordFields: [],
            newPasswordFields: [],
            otpInput: null,
            otpInputs: [],
          });
        }
      }
    }

    return groups;
  }

  const api = {
    collectInputs,
    isRelevantMutation,
    isElementVisible,
    scoreUsernameCandidate,
    isPasswordField,
    isOtpField,
    detectFormGroups,
  };

  globalScope.__LocalVaultDetector = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
