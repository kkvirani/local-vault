/**
 * Offline domain parsing and eTLD+1 matching (parity with vault_core/domain.py).
 */

export const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "nhs.uk", "police.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in", "nic.in",
  "com.br", "net.br", "org.br", "gov.br", "edu.br",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
  "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
  "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "com.mx", "org.mx", "gob.mx", "edu.mx",
  "com.ar", "org.ar", "gob.ar", "edu.ar",
  "co.za", "org.za", "gov.za", "ac.za", "net.za",
  "co.il", "org.il", "gov.il", "ac.il",
  "co.id", "or.id", "go.id", "ac.id", "web.id",
  "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
  "com.my", "org.my", "gov.my", "edu.my", "net.my",
  "com.ph", "org.ph", "gov.ph", "edu.ph",
  "com.vn", "org.vn", "gov.vn", "edu.vn",
  "com.pk", "org.pk", "gov.pk", "edu.pk",
  "com.ng", "org.ng", "gov.ng", "edu.ng",
  "com.eg", "org.eg", "gov.eg", "edu.eg",
  "com.sa", "org.sa", "gov.sa", "edu.sa",
  "com.ua", "org.ua", "gov.ua", "edu.ua",
  "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
  "com.es", "org.es", "gob.es", "edu.es",
  "co.th", "or.th", "go.th", "ac.th",
  "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
  "herokuapp.com", "appspot.com", "firebaseapp.com", "web.app",
  "cloudfront.net", "amazonaws.com", "azurewebsites.net", "fly.dev",
]);

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DEFAULT_PORTS = { http: "80", https: "443" };

export function parseWebUrl(raw) {
  if (typeof raw !== "string") return null;
  let text = raw.trim();
  if (!text) return null;
  if (!text.includes("://")) {
    const first = text.split("/", 1)[0];
    if (first.includes(":")) {
      const [head, tail] = first.split(":", 2);
      if (["javascript", "data", "blob", "about", "chrome", "file", "mailto"].includes(head.toLowerCase())) {
        return null;
      }
      if (!/^\d+$/.test(tail)) return null;
    }
    text = "https://" + text;
  }
  try {
    const u = new URL(text);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const scheme = u.protocol.slice(0, -1);
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (!host) return null;
    return {
      scheme,
      host,
      port: u.port || "",
      origin: u.origin,
      href: u.href,
    };
  } catch {
    return null;
  }
}

export function isIpOrLocalhost(host) {
  if (!host) return false;
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.startsWith("[") && host.endsWith("]")) return true;
  return IPV4_RE.test(host);
}

export function getRegistrableDomain(host) {
  const clean = (host || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isIpOrLocalhost(clean)) return clean;
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.length >= 3 ? parts.slice(-3).join(".") : clean;
  }
  return lastTwo;
}

export function matchUrlScore(savedUrl, pageUrl) {
  const saved = parseWebUrl(savedUrl);
  const page = parseWebUrl(pageUrl);
  if (!saved || !page) return { score: 0, httpDowngradeWarning: false };

  const httpDowngradeWarning = saved.scheme === "https" && page.scheme === "http";

  if (isIpOrLocalhost(saved.host) || isIpOrLocalhost(page.host)) {
    if (saved.host !== page.host) return { score: 0, httpDowngradeWarning: false };
    const sPort = saved.port || DEFAULT_PORTS[saved.scheme];
    const pPort = page.port || DEFAULT_PORTS[page.scheme];
    if (sPort !== pPort) return { score: 0, httpDowngradeWarning: false };
    return { score: httpDowngradeWarning ? 70 : 100, httpDowngradeWarning };
  }

  if (saved.origin === page.origin) {
    return { score: 100, httpDowngradeWarning: false };
  }
  if (saved.host === page.host) {
    return { score: httpDowngradeWarning ? 65 : 85, httpDowngradeWarning };
  }

  const savedReg = getRegistrableDomain(saved.host);
  const pageReg = getRegistrableDomain(page.host);
  if (savedReg && savedReg === pageReg) {
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(savedReg) || !savedReg.includes(".")) {
      return { score: 0, httpDowngradeWarning: false };
    }
    return { score: httpDowngradeWarning ? 40 : 60, httpDowngradeWarning };
  }

  return { score: 0, httpDowngradeWarning: false };
}

export function formatOriginDisplay(url) {
  const parsed = parseWebUrl(url);
  return parsed ? parsed.host : "";
}
