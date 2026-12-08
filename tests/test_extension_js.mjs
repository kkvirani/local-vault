import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const domainSrc = fs.readFileSync(path.join(__dirname, "../extension/lib/domain.js"), "utf8");
const { getRegistrableDomain, matchUrlScore } = await import(
  `data:text/javascript;base64,${Buffer.from(domainSrc).toString("base64")}`
);

const require = createRequire(import.meta.url);
const detector = require("../extension/content/form_detector.js");

// Minimal DOM mock helper for testing form heuristics without external packages
function makeEl(tag, attrs = {}, opts = {}) {
  const attrMap = new Map(Object.entries(attrs).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const el = {
    tagName: tag.toUpperCase(),
    type: (attrs.type || "text").toLowerCase(),
    disabled: Boolean(opts.disabled),
    readOnly: Boolean(opts.readOnly),
    dataset: {},
    textContent: opts.textContent || "",
    value: opts.value || "",
    form: opts.form || null,
    shadowRoot: opts.shadowRoot || null,
    _style: {
      display: opts.display || "block",
      visibility: opts.visibility || "visible",
      opacity: opts.opacity ?? "1",
    },
    _rect: opts.rect || { width: 220, height: 34, top: 20, left: 20, right: 240, bottom: 54 },
    _children: opts.children || [],
    _parent: opts.parent || null,
    getAttribute(name) {
      const v = attrMap.get(name.toLowerCase());
      return v === undefined ? null : v;
    },
    hasAttribute(name) {
      return attrMap.has(name.toLowerCase());
    },
    getBoundingClientRect() {
      return this._rect;
    },
    closest(selector) {
      let cur = this._parent;
      while (cur) {
        if (selector.includes("form") && cur.tagName === "FORM") return cur;
        if (selector.includes("section") && cur.tagName === "SECTION") return cur;
        if (selector.includes('role="search"') && cur.getAttribute("role") === "search") return cur;
        cur = cur._parent;
      }
      return null;
    },
    getRootNode() {
      return opts.rootNode || null;
    },
    querySelectorAll(sel) {
      const results = [];
      const walk = (node) => {
        for (const child of node._children || []) {
          if (
            sel === "*" ||
            (sel.includes("button") &&
              (child.tagName === "BUTTON" ||
                (child.tagName === "INPUT" && child.type === "submit") ||
                child.getAttribute("role") === "button"))
          ) {
            results.push(child);
          }
          walk(child);
        }
      };
      walk(this);
      return results;
    },
  };
  for (const ch of el._children) {
    ch._parent = el;
    if (el.tagName === "FORM") ch.form = el;
  }
  return el;
}

const mockWin = {
  getComputedStyle(el) {
    return el._style;
  },
};

test("JS offline domain matcher parity & anti-phishing", () => {
  assert.equal(getRegistrableDomain("accounts.google.com"), "google.com");
  assert.equal(getRegistrableDomain("signin.aws.co.uk"), "aws.co.uk");

  assert.equal(matchUrlScore("https://github.com/login", "https://github.com/session").score, 100);
  assert.equal(matchUrlScore("https://google.com", "https://accounts.google.com").score, 60);
  assert.equal(matchUrlScore("https://google.com", "https://evil-google.com").score, 0);
  assert.equal(matchUrlScore("https://google.com", "https://google.com.evil.net").score, 0);
  assert.equal(matchUrlScore("https://app.vercel.app", "https://other.vercel.app").score, 0);

  const downgrade = matchUrlScore("https://bank.example.com", "http://bank.example.com");
  assert.equal(downgrade.httpDowngradeWarning, true);
  assert.ok(downgrade.score > 0);
});

test("Detects standard login form while ignoring hidden honeypot inputs", () => {
  const honeypot = makeEl("input", { type: "text", name: "fake" }, { opacity: "0" });
  const hiddenPw = makeEl("input", { type: "password", name: "trap" }, { display: "none" });
  const user = makeEl("input", { type: "email", name: "email", autocomplete: "username" });
  const pass = makeEl("input", { type: "password", name: "password", autocomplete: "current-password" });
  const form = makeEl("form", {}, { children: [honeypot, hiddenPw, user, pass] });
  const doc = makeEl("document", {}, { children: [form] });

  const groups = detector.detectFormGroups(doc, mockWin);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].kind, "login");
  assert.equal(groups[0].usernameInput, user);
  assert.equal(groups[0].passwordInput, pass);
});

test("Detects form-less React/Vue SPA login inside section/div", () => {
  const user = makeEl("input", { type: "text", placeholder: "Enter your email" });
  const pass = makeEl("input", { type: "password", placeholder: "Password" });
  const btn = makeEl("button", {}, { textContent: "Sign in" });
  const sec = makeEl("section", {}, { children: [user, pass, btn] });
  const doc = makeEl("document", {}, { children: [sec] });

  const groups = detector.detectFormGroups(doc, mockWin);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].kind, "login");
  assert.equal(groups[0].usernameInput, user);
  assert.equal(groups[0].passwordInput, pass);
});

test("Detects multi-step username-only step 1 and ignores search bar", () => {
  const search = makeEl("input", { type: "search", name: "search", placeholder: "Search site" });
  const email = makeEl("input", { type: "email", autocomplete: "username", placeholder: "Work email" });
  const nextBtn = makeEl("button", {}, { textContent: "Next" });
  const sec = makeEl("section", {}, { children: [search, email, nextBtn] });
  const doc = makeEl("document", {}, { children: [sec] });

  const groups = detector.detectFormGroups(doc, mockWin);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].kind, "username-step");
  assert.equal(groups[0].usernameInput, email);
});

test("Classifies change-password (current + new + confirm) properly", () => {
  const cur = makeEl("input", { type: "password", autocomplete: "current-password" });
  const nw = makeEl("input", { type: "password", autocomplete: "new-password" });
  const conf = makeEl("input", { type: "password", autocomplete: "new-password" });
  const form = makeEl("form", {}, { children: [cur, nw, conf] });
  const doc = makeEl("document", {}, { children: [form] });

  const groups = detector.detectFormGroups(doc, mockWin);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].kind, "change-password");
  assert.equal(groups[0].passwordInput, cur);
  assert.deepEqual(groups[0].newPasswordFields, [nw, conf]);
});

test("Detects standalone 2FA OTP input and Shadow DOM login inputs", () => {
  const otp = makeEl("input", { type: "text", autocomplete: "one-time-code", inputmode: "numeric", maxlength: "6" });
  const otpSec = makeEl("section", {}, { children: [otp] });

  const sUser = makeEl("input", { type: "email", autocomplete: "username" });
  const sPass = makeEl("input", { type: "password", autocomplete: "current-password" });
  const shadowRoot = makeEl("shadow", {}, { children: [sUser, sPass] });
  sUser.getRootNode = () => shadowRoot;
  sPass.getRootNode = () => shadowRoot;
  const shadowHost = makeEl("div", {}, { shadowRoot });

  const doc = makeEl("document", {}, { children: [otpSec, shadowHost] });
  const groups = detector.detectFormGroups(doc, mockWin);

  const otpGroup = groups.find((g) => g.kind === "otp");
  const shadowGroup = groups.find((g) => g.kind === "login");
  assert.ok(otpGroup);
  assert.equal(otpGroup.otpInput, otp);
  assert.ok(shadowGroup);
  assert.equal(shadowGroup.usernameInput, sUser);
  assert.equal(shadowGroup.passwordInput, sPass);
});

test("MutationObserver filter ignores irrelevant DOM noise and detects login inputs", () => {
  const span = { nodeType: 1, tagName: "SPAN", getAttribute: () => null, querySelector: () => null };
  const lvIcon = { nodeType: 1, tagName: "DIV", getAttribute: (k) => (k === "data-localvault-ui" ? "icon" : null) };
  const inputNode = { nodeType: 1, tagName: "INPUT", getAttribute: () => null };
  const modalDiv = { nodeType: 1, tagName: "DIV", getAttribute: () => null, querySelector: (s) => (s.includes("input") ? inputNode : null) };

  assert.equal(detector.isRelevantMutation([{ addedNodes: [span, lvIcon], removedNodes: [] }]), false);
  assert.equal(detector.isRelevantMutation([{ addedNodes: [inputNode], removedNodes: [] }]), true);
  assert.equal(detector.isRelevantMutation([{ addedNodes: [modalDiv], removedNodes: [] }]), true);
});

test("Real-world 2FA/OTP inputs are classified as OTP, never username", () => {
  // Case 1: Placeholder "XXXXXX" with Sign in button (no autocomplete="one-time-code")
  const otp1 = makeEl("input", { type: "text", name: "login_code", placeholder: "XXXXXX", maxlength: "6" });
  const btn1 = makeEl("button", {}, { textContent: "Verify" });
  const form1 = makeEl("form", {}, { children: [otp1, btn1] });
  const g1 = detector.detectFormGroups(makeEl("document", {}, { children: [form1] }), mockWin);
  assert.equal(g1.length, 1);
  assert.equal(g1[0].kind, "otp");
  assert.equal(g1[0].otpInput, otp1);
  assert.equal(g1[0].usernameInput, null);

  // Case 2: Generic "Verification code" input with "Sign in" label/heading
  const heading = makeEl("h2", {}, { textContent: "Two-factor authentication" });
  const otp2 = makeEl("input", { type: "text", name: "code", placeholder: "Enter verification code" });
  const btn2 = makeEl("button", {}, { textContent: "Sign in" });
  const sec2 = makeEl("section", {}, { children: [heading, otp2, btn2] });
  sec2.querySelectorAll = (sel) => {
    if (sel.includes("h2")) return [heading];
    if (sel.includes("button")) return [btn2];
    return [heading, otp2, btn2];
  };
  const g2 = detector.detectFormGroups(makeEl("document", {}, { children: [sec2] }), mockWin);
  assert.equal(g2.length, 1);
  assert.equal(g2[0].kind, "otp");
  assert.equal(g2[0].otpInput, otp2);

  // Case 3: Split 6-box single-character OTP inputs
  const boxes = Array.from({ length: 6 }, (_, i) =>
    makeEl("input", { type: "text", maxlength: "1", name: `digit_${i}` })
  );
  const form3 = makeEl("form", {}, { children: boxes });
  const g3 = detector.detectFormGroups(makeEl("document", {}, { children: [form3] }), mockWin);
  assert.equal(g3.length, 1);
  assert.equal(g3[0].kind, "otp");
  assert.equal(g3[0].otpInputs.length, 6);
  assert.equal(g3[0].usernameInput, null);
});
