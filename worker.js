const POLAR_ORG_ID = "67edfb6b-4d30-4a26-b7bb-6a05a585a9b4";
const POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate";
const POLAR_ACTIVATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/activate";
const UA = "ProofSlate-MCP/1.0 (+https://proofslate.pages.dev/mcp)";
const MAX_HTML_BYTES = 1500000;
const STAGING_RE = /(?:webflow\.io|framer\.website|myshopify\.com|localhost|127\.0\.0\.1)/i;

const licenseCache = new Map();

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-ProofSlate-Key, Mcp-Session-Id",
};

function jsonResp(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extra },
  });
}

function isBlockedHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  if (h.includes(":")) {
    return h === "::1" || h === "::" || h.startsWith("fe80") || h.startsWith("fc") || h.startsWith("fd") || h.includes("::ffff:");
  }
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function assertSafeUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error(`Invalid URL: ${raw}`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("Only http:// and https:// URLs are allowed");
  if (u.username || u.password) throw new Error("Embedded URL credentials are not allowed");
  if (isBlockedHost(u.hostname)) throw new Error(`Blocked internal/private host: ${u.hostname}`);
  return u;
}

async function safeFetch(rawUrl, opts = {}) {
  let current = assertSafeUrl(rawUrl).toString();
  const method = opts.method || "GET";
  const timeoutMs = opts.timeoutMs || 8000;
  const start = Date.now();
  for (let hop = 0; hop <= 4; hop++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(current, {
        method,
        redirect: "manual",
        headers: { "User-Agent": UA, "Accept": "text/html,application/xml,text/plain,*/*", ...(opts.headers || {}) },
        signal: ctrl.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return { res, finalUrl: current, ttfbMs: Date.now() - start, hops: hop };
      current = assertSafeUrl(new URL(loc, current).toString()).toString();
      continue;
    }
    return { res, finalUrl: current, ttfbMs: Date.now() - start, hops: hop };
  }
  throw new Error("Too many redirects (>4)");
}

async function verifyPolarKey(rawKey) {
  const key = String(rawKey || "").trim();
  if (!key) return { isPro: false, tier: "free" };
  if (!key.startsWith("PS-")) return { isPro: false, tier: "free", error: "ProofSlate key must start with PS-" };
  const cached = licenseCache.get(key);
  if (cached && cached.exp > Date.now()) return cached.val;

  const postJson = async (url, body) => {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const d = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, data: d };
  };

  let out = { isPro: false, tier: "free" };
  try {
    let resp = await postJson(POLAR_VALIDATE_URL, { key, organization_id: POLAR_ORG_ID });
    if (resp.status === 422 && JSON.stringify(resp.data).includes("activation_id")) {
      resp = await postJson(POLAR_ACTIVATE_URL, { key, organization_id: POLAR_ORG_ID, label: "ProofSlate-MCP-Remote" });
      if (resp.ok && (resp.data.license_key?.status === "granted" || resp.data.id)) {
        out = { isPro: true, tier: "pro" };
      }
    } else if (resp.ok && resp.data.status === "granted") {
      out = { isPro: true, tier: "pro" };
    }
    if (!out.isPro) out.error = "Invalid or inactive Polar license key";
  } catch (e) {
    out.error = `License check error: ${e.message}`;
  }
  licenseCache.set(key, { exp: Date.now() + 300000, val: out });
  return out;
}

function getAttr(tagStr, attrName) {
  const re = new RegExp(`(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = tagStr.match(re);
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
}

function hasAttr(tagStr, attrName) {
  return new RegExp(`(?:^|\\s)${attrName}(?:=|\\s|>|$)`, "i").test(tagStr);
}

function stripTags(html) {
  return html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function stripNonDomBlocks(html) {
  return String(html || "").replace(/<(script|style|textarea|noscript|template)\b[\s\S]*?<\/\1>/gi, " ");
}

function runHtmlAudit(rawHtml, pageUrl = "", metaExtra = {}) {
  const html = String(rawHtml || "");
  const cleanHtml = html.replace(/<!--[\s\S]*?-->/g, "");
  const headM = cleanHtml.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const head = headM ? headM[1] : cleanHtml.slice(0, 20000);
  const ldScripts = [...cleanHtml.matchAll(/<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  const blockingHeadScripts = [...head.matchAll(/<script\b([^>]*)>/gi)].filter((m) => {
    const type = (getAttr(m[0], "type") || "").toLowerCase();
    return hasAttr(m[0], "src") && !hasAttr(m[0], "async") && !hasAttr(m[0], "defer") && type !== "module" && type !== "application/ld+json";
  }).length;
  const domHtml = stripNonDomBlocks(cleanHtml);
  const visibleText = stripTags(domHtml);

  const issues = [];
  const passed = [];
  const addIssue = (pillar, id, severity, title, detail, fix) => issues.push({ pillar, id, severity, title, detail, fix });
  const addPass = (pillar, id, title, detail = "") => passed.push({ pillar, id, title, detail });

  // 1. SEO & AI Discoverability
  const htmlTag = (domHtml.match(/<html\b[^>]*>/i) || [""])[0];
  const titleM = domHtml.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleM ? stripTags(titleM[1]) : "";
  if (!titleText) {
    addIssue("seo", "missing-title", "critical", "Missing <title> tag", "No <title> found.", "Add a unique 30-65 character <title> tag in <head>.");
  } else if (titleText.length < 25 || titleText.length > 68) {
    addIssue("seo", "title-length", "warning", `Suboptimal title length (${titleText.length} chars)`, titleText, "Target 30-65 characters for search snippet clarity.");
  } else {
    addPass("seo", "title-ok", "Title tag verified", `${titleText.length} chars`);
  }

  let metaDesc = "", robotsContent = "", ogTitle = "", ogDesc = "", ogImage = "", viewport = "";
  for (const m of domHtml.matchAll(/<meta\b[^>]*>/gi)) {
    const t = m[0];
    const name = (getAttr(t, "name") || "").toLowerCase();
    const prop = (getAttr(t, "property") || "").toLowerCase();
    const content = getAttr(t, "content") || "";
    if (name === "description" && !metaDesc) metaDesc = content.trim();
    if (name === "robots") robotsContent += " " + content.toLowerCase();
    if (name === "viewport") viewport = content.toLowerCase();
    if (prop === "og:title") ogTitle = content.trim();
    if (prop === "og:description") ogDesc = content.trim();
    if (prop === "og:image") ogImage = content.trim();
  }

  if (robotsContent.includes("noindex")) {
    addIssue("seo", "noindex-trap", "critical", "Accidental 'noindex' directive detected", `robots="${robotsContent.trim()}"`, "Remove 'noindex' from meta robots before launch so search engines can index this page.");
  } else {
    addPass("seo", "indexable", "Search engine indexing allowed");
  }

  if (!metaDesc) {
    addIssue("seo", "missing-meta-desc", "critical", "Missing meta description", "No <meta name=\"description\"> found.", "Add a 110-160 character <meta name=\"description\"> summarizing the page.");
  } else if (metaDesc.length < 70 || metaDesc.length > 165) {
    addIssue("seo", "meta-desc-len", "warning", `Meta description length (${metaDesc.length} chars)`, metaDesc.slice(0, 120), "Aim for 110-160 characters.");
  } else {
    addPass("seo", "meta-desc-ok", "Meta description verified", `${metaDesc.length} chars`);
  }

  let canonical = "";
  for (const m of domHtml.matchAll(/<link\b[^>]*>/gi)) {
    const rel = (getAttr(m[0], "rel") || "").toLowerCase();
    if (rel.split(/\s+/).includes("canonical")) canonical = (getAttr(m[0], "href") || "").trim();
  }
  if (!canonical) {
    addIssue("seo", "missing-canonical", "warning", "Missing rel=\"canonical\" link", "No canonical tag found.", "Add <link rel=\"canonical\" href=\"...\" /> pointing to the preferred URL.");
  } else {
    addPass("seo", "canonical-ok", "Canonical link configured", canonical);
  }

  const headings = [...domHtml.matchAll(/<(h[1-6])\b[^>]*>([\s\S]*?)<\/\1>/gi)].map((m) => ({
    level: Number(m[1][1]),
    text: stripTags(m[2]).slice(0, 80),
  }));
  const h1Count = headings.filter((h) => h.level === 1).length;
  if (h1Count === 0) addIssue("seo", "missing-h1", "critical", "Missing primary <h1> heading", "0 <h1> elements found.", "Add one clear <h1> primary headline summarizing the page.");
  else if (h1Count > 1) addIssue("seo", "multiple-h1", "warning", `Multiple <h1> tags (${h1Count})`, "More than one <h1> found.", "Keep a single primary <h1> and use <h2>-<h6> for subsections.");
  else addPass("seo", "h1-ok", "Single primary <h1> verified");

  let skippedHeading = null;
  for (let i = 1; i < headings.length; i++) {
    if (headings[i].level - headings[i - 1].level > 1) {
      skippedHeading = `H${headings[i - 1].level} -> H${headings[i].level} ("${headings[i].text}")`;
      break;
    }
  }
  if (skippedHeading) addIssue("a11y", "heading-skip", "warning", "Skipped heading hierarchy", skippedHeading, "Maintain sequential heading levels (H1 -> H2 -> H3).");

  const missingOg = [!ogTitle && "og:title", !ogDesc && "og:description", !ogImage && "og:image"].filter(Boolean);
  if (missingOg.length) addIssue("seo", "incomplete-og", "warning", `Incomplete OpenGraph tags (${missingOg.join(", ")})`, "Social cards may render blank previews.", "Add og:title, og:description, and og:image meta tags.");
  else addPass("seo", "og-ok", "OpenGraph metadata complete");

  let invalidLd = 0;
  for (const s of ldScripts) {
    try { JSON.parse(s[1].trim()); } catch { invalidLd++; }
  }
  if (invalidLd > 0) addIssue("seo", "invalid-jsonld", "critical", `Malformed JSON-LD structured data (${invalidLd})`, "Invalid JSON inside application/ld+json block.", "Fix JSON syntax inside <script type=\"application/ld+json\">.");
  else if (ldScripts.length === 0) addIssue("seo", "missing-jsonld", "warning", "No JSON-LD structured data", "0 schema.org blocks found.", "Add SoftwareApplication, FAQPage, or Organization JSON-LD for AI/search visibility.");
  else addPass("seo", "jsonld-ok", `Valid JSON-LD verified (${ldScripts.length} block(s))`);

  // 2. Staging & Link Hygiene
  const links = [...domHtml.matchAll(/<a\b([^>]*)>/gi)].map((m) => m[0]);
  const stagingLeaks = [];
  const emptyLinks = [];
  const unsafeBlank = [];
  let pageOrigin = "";
  try { if (pageUrl) pageOrigin = new URL(pageUrl).origin; } catch {}

  for (const tag of links) {
    const href = (getAttr(tag, "href") || "").trim();
    const target = (getAttr(tag, "target") || "").toLowerCase();
    const rel = (getAttr(tag, "rel") || "").toLowerCase();
    if (!href || href === "#" || href.toLowerCase().startsWith("javascript:")) {
      emptyLinks.push(href || "(empty)");
    } else if (STAGING_RE.test(href) && (!pageUrl || !href.startsWith(pageOrigin))) {
      stagingLeaks.push(href);
    }
    if (target === "_blank" && /^https?:/i.test(href) && (!pageOrigin || !href.startsWith(pageOrigin))) {
      if (!rel.includes("noopener") && !rel.includes("noreferrer")) unsafeBlank.push(href);
    }
  }
  if (stagingLeaks.length) addIssue("hygiene", "staging-leaks", "critical", `Staging domain link leaks (${stagingLeaks.length})`, stagingLeaks.slice(0, 5).join(", "), "Replace .webflow.io / .framer.website / .myshopify.com / localhost links with production URLs.");
  else addPass("hygiene", "no-staging-leaks", "Zero staging domain leaks");

  if (emptyLinks.length > 0) addIssue("hygiene", "empty-links", "warning", `Placeholder/empty links (${emptyLinks.length})`, `${emptyLinks.length} <a> tags use "#" or empty href.`, "Wire placeholder links to valid targets or use <button type=\"button\">.");
  if (unsafeBlank.length > 0) addIssue("hygiene", "unsafe-blank", "warning", `External target="_blank" missing rel="noopener" (${unsafeBlank.length})`, unsafeBlank.slice(0, 4).join(", "), "Add rel=\"noopener noreferrer\" to external target=\"_blank\" links.");

  if (/lorem ipsum\s+dolor\s+sit\s+amet|consectetur\s+adipiscing\s+elit/i.test(visibleText)) addIssue("hygiene", "lorem-ipsum", "critical", "Placeholder 'Lorem ipsum' copy detected", "Dummy template text left in body.", "Replace placeholder copy with final production text.");
  else addPass("hygiene", "no-lorem", "Zero placeholder Lorem ipsum text");

  if (pageUrl.startsWith("https://")) {
    const mixed = [...domHtml.matchAll(/<(?:img|script|iframe|link)\b[^>]+(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]);
    if (mixed.length) addIssue("hygiene", "mixed-content", "critical", `Mixed insecure http:// assets (${mixed.length})`, mixed.slice(0, 4).join(", "), "Upgrade asset URLs from http:// to https://.");
    else addPass("hygiene", "https-clean", "Zero mixed http:// asset URLs");
  }

  // 3. Accessibility
  const lang = getAttr(htmlTag, "lang");
  if (!lang) addIssue("a11y", "missing-lang", "warning", "Missing lang attribute on <html>", "<html> lacks lang=\"...\" for screen readers.", "Add lang=\"en\" (or appropriate language code) to <html>.");
  else addPass("a11y", "lang-ok", `HTML lang declared (${lang})`);

  if (viewport.includes("user-scalable=no") || viewport.includes("maximum-scale=1")) {
    addIssue("a11y", "zoom-disabled", "warning", "Pinch-zoom restricted in viewport meta", viewport, "Remove user-scalable=no / maximum-scale=1 so users can zoom cleanly.");
  }

  const imgs = [...domHtml.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const missingAlt = imgs.filter((t) => getAttr(t, "alt") === null).length;
  const missingDims = imgs.filter((t) => !hasAttr(t, "width") || !hasAttr(t, "height")).length;
  if (missingAlt > 0) addIssue("a11y", "missing-alt", "critical", `${missingAlt} image(s) missing alt attribute`, `${missingAlt} of ${imgs.length} <img> tags lack alt.`, "Add descriptive alt=\"...\" attributes (or alt=\"\" for decorative images).");
  else addPass("a11y", "alt-ok", `All ${imgs.length} images include alt attribute`);
  if (missingDims > 0) addIssue("a11y", "cls-img-dims", "warning", `${missingDims} image(s) lack width/height attributes`, "Can trigger Cumulative Layout Shift (CLS) on load.", "Add explicit width and height attributes to <img> tags.");

  // 4. Security & Performance Headers
  if (blockingHeadScripts > 0) addIssue("perf", "blocking-scripts", "warning", `${blockingHeadScripts} render-blocking <script> in <head>`, "Synchronous scripts pause HTML parsing.", "Add defer or async to non-critical head scripts.");
  else addPass("perf", "no-blocking-scripts", "Zero render-blocking head scripts");

  if (metaExtra.headers) {
    const h = metaExtra.headers;
    const missingSec = [
      pageUrl.startsWith("https://") && !h.get("strict-transport-security") && "Strict-Transport-Security",
      !h.get("x-content-type-options") && "X-Content-Type-Options",
      !h.get("content-security-policy") && !h.get("x-frame-options") && "Content-Security-Policy / X-Frame-Options",
    ].filter(Boolean);
    if (missingSec.length) addIssue("security", "sec-headers", "warning", `Missing security header(s): ${missingSec.join(", ")}`, "Baseline HTTP hardening headers not sent.", "Configure HSTS, X-Content-Type-Options: nosniff, and CSP/X-Frame-Options.");
    else addPass("security", "sec-headers-ok", "Baseline HTTP security headers present");
  }
  if (metaExtra.robotsTxtMissing) addIssue("seo", "missing-robots", "warning", "Missing /robots.txt", "GET /robots.txt did not return HTTP 200.", "Serve /robots.txt allowing crawlers and referencing Sitemap.");
  if (metaExtra.sitemapMissing) addIssue("seo", "missing-sitemap", "warning", "Missing /sitemap.xml", "GET /sitemap.xml did not return HTTP 200.", "Serve a valid /sitemap.xml listing indexable pages.");

  const crits = issues.filter((i) => i.severity === "critical").length;
  const warns = issues.filter((i) => i.severity === "warning").length;
  const score = Math.max(0, Math.min(100, 100 - crits * 14 - warns * 4));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 45 ? "D" : "F";
  const fixPlan = issues
    .slice()
    .sort((a, b) => (a.severity === b.severity ? 0 : a.severity === "critical" ? -1 : 1))
    .map((i, idx) => `${idx + 1}. [${i.severity.toUpperCase()}] ${i.title} -> ${i.fix}`);

  return {
    url: pageUrl || null,
    finalUrl: metaExtra.finalUrl || pageUrl || null,
    statusCode: metaExtra.statusCode ?? null,
    ttfbMs: metaExtra.ttfbMs ?? null,
    htmlBytes: html.length,
    score,
    grade,
    summary: { critical: crits, warning: warns, passed: passed.length, totalLinks: links.length, totalImages: imgs.length },
    issues,
    passed,
    fixPlan,
  };
}

async function auditLiveUrl(url) {
  const { res, finalUrl, ttfbMs } = await safeFetch(url);
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("html") && !ct.includes("xml") && !ct.includes("text")) {
    throw new Error(`Target did not return HTML/text (Content-Type: ${ct || "unknown"}, HTTP ${res.status})`);
  }
  const text = (await res.text()).slice(0, MAX_HTML_BYTES);
  const origin = new URL(finalUrl).origin;
  const [robRes, smRes] = await Promise.allSettled([
    safeFetch(`${origin}/robots.txt`, { timeoutMs: 3500 }),
    safeFetch(`${origin}/sitemap.xml`, { timeoutMs: 3500 }),
  ]);
  const robotsTxtMissing = robRes.status !== "fulfilled" || robRes.value.res.status !== 200;
  const sitemapMissing = smRes.status !== "fulfilled" || smRes.value.res.status !== 200;
  return runHtmlAudit(text, finalUrl, {
    finalUrl,
    statusCode: res.status,
    ttfbMs,
    headers: res.headers,
    robotsTxtMissing,
    sitemapMissing,
  });
}

async function checkPageLinks(url, maxLinks, isPro) {
  const cap = Math.max(1, Math.min(Number(maxLinks) || (isPro ? 25 : 10), isPro ? 40 : 10));
  const { res, finalUrl } = await safeFetch(url);
  const html = (await res.text()).slice(0, MAX_HTML_BYTES);
  const unique = [];
  const seen = new Set();
  for (const m of html.matchAll(/<a\b[^>]*>/gi)) {
    const href = (getAttr(m[0], "href") || "").trim();
    if (!href || href.startsWith("#") || /^(?:mailto:|tel:|javascript:)/i.test(href)) continue;
    try {
      const resolved = assertSafeUrl(new URL(href, finalUrl).toString()).toString();
      if (!seen.has(resolved)) { seen.add(resolved); unique.push(resolved); }
    } catch {}
    if (unique.length >= cap) break;
  }
  const results = await Promise.all(unique.map(async (target) => {
    try {
      let r = await safeFetch(target, { method: "HEAD", timeoutMs: 5000 });
      if (r.res.status === 405 || r.res.status === 403) r = await safeFetch(target, { method: "GET", timeoutMs: 5000 });
      return { url: target, finalUrl: r.finalUrl, status: r.res.status, ok: r.res.status >= 200 && r.res.status < 400, hops: r.hops, ms: r.ttfbMs };
    } catch (e) {
      return { url: target, ok: false, error: e.message };
    }
  }));
  const broken = results.filter((r) => !r.ok);
  const redirected = results.filter((r) => r.hops > 0);
  return { sourceUrl: finalUrl, checkedCount: results.length, capApplied: cap, tier: isPro ? "pro" : "free", brokenCount: broken.length, redirectedCount: redirected.length, results };
}

async function auditMultiPageSite(url, maxPages, isPro) {
  const cap = Math.max(1, Math.min(Number(maxPages) || (isPro ? 8 : 3), isPro ? 12 : 3));
  const rootUrl = assertSafeUrl(url).toString();
  const origin = new URL(rootUrl).origin;
  const targets = [rootUrl];
  const seen = new Set([rootUrl]);

  try {
    const sm = await safeFetch(`${origin}/sitemap.xml`, { timeoutMs: 4500 });
    if (sm.res.status === 200) {
      const xml = await sm.res.text();
      for (const m of xml.matchAll(/<loc>\s*(https?:\/\/[^<\s]+)\s*<\/loc>/gi)) {
        const candidate = m[1].trim();
        if (candidate.startsWith(origin) && !seen.has(candidate)) {
          seen.add(candidate); targets.push(candidate);
          if (targets.length >= cap) break;
        }
      }
    }
  } catch {}

  if (targets.length < cap) {
    try {
      const home = await safeFetch(rootUrl, { timeoutMs: 6000 });
      const html = (await home.res.text()).slice(0, MAX_HTML_BYTES);
      for (const m of html.matchAll(/<a\b[^>]*>/gi)) {
        const href = (getAttr(m[0], "href") || "").trim();
        if (!href || href.startsWith("#")) continue;
        try {
          const u = new URL(href, home.finalUrl);
          u.hash = "";
          if (u.origin === origin && !seen.has(u.toString())) {
            seen.add(u.toString()); targets.push(u.toString());
            if (targets.length >= cap) break;
          }
        } catch {}
      }
    } catch {}
  }

  const pages = await Promise.all(targets.slice(0, cap).map(async (u) => {
    try {
      const r = await auditLiveUrl(u);
      return { url: r.finalUrl, statusCode: r.statusCode, score: r.score, grade: r.grade, critical: r.summary.critical, warning: r.summary.warning, topFixes: r.fixPlan.slice(0, 4) };
    } catch (e) {
      return { url: u, error: e.message, score: 0 };
    }
  }));
  const avgScore = Math.round(pages.reduce((s, p) => s + (p.score || 0), 0) / pages.length);
  return { origin, auditedPages: pages.length, capApplied: cap, tier: isPro ? "pro" : "free", averageScore: avgScore, pages };
}

const TOOLS = [
  {
    name: "audit_url",
    description: "Audit a live public https:// or http:// webpage for SEO, AI discoverability, staging leaks (.webflow.io/.framer.website/.myshopify.com), WCAG baseline accessibility, security headers, and TTFB performance. Returns score, issues, and prioritized fixPlan.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http:// or https:// URL to audit." },
        license_key: { type: "string", description: "Optional Polar Pro key (PS-...) for higher limits." },
      },
      required: ["url"],
    },
  },
  {
    name: "audit_html",
    description: "Audit raw HTML markup directly (ideal for checking generated pages before deployment or localhost HTML drafts) across SEO, link hygiene, staging leaks, and accessibility.",
    inputSchema: {
      type: "object",
      properties: {
        html: { type: "string", description: "Full or partial HTML document string." },
        url: { type: "string", description: "Optional base URL context (for HTTPS mixed-content checks)." },
      },
      required: ["html"],
    },
  },
  {
    name: "check_links",
    description: "Extract hyperlinks from a live webpage and concurrently verify HTTP status codes and redirect chains. Free tier checks up to 10 links; Polar PS- Pro key unlocks up to 40 links.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public webpage URL whose links will be tested." },
        max_links: { type: "integer", description: "Max unique links to check (up to 10 free, 40 Pro)." },
        license_key: { type: "string", description: "Optional Polar Pro key (PS-...)." },
      },
      required: ["url"],
    },
  },
  {
    name: "audit_site",
    description: "Discover pages from /sitemap.xml or homepage links on the same origin and audit multiple pages in one call. Free tier audits up to 3 pages; Polar PS- Pro key unlocks up to 12 pages.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Root URL of the site to audit." },
        max_pages: { type: "integer", description: "Max pages to audit (up to 3 free, 12 Pro)." },
        license_key: { type: "string", description: "Optional Polar Pro key (PS-...)." },
      },
      required: ["url"],
    },
  },
];

async function handleToolCall(name, args, headerKey) {
  const key = args?.license_key || headerKey || "";
  const lic = await verifyPolarKey(key);
  if (name === "audit_html") {
    if (!args?.html) throw new Error("Missing required parameter: html");
    return { tier: lic.tier, ...runHtmlAudit(args.html, args.url || "") };
  }
  if (name === "audit_url") {
    if (!args?.url) throw new Error("Missing required parameter: url");
    return { tier: lic.tier, ...(await auditLiveUrl(args.url)) };
  }
  if (name === "check_links") {
    if (!args?.url) throw new Error("Missing required parameter: url");
    return await checkPageLinks(args.url, args.max_links, lic.isPro);
  }
  if (name === "audit_site") {
    if (!args?.url) throw new Error("Missing required parameter: url");
    return await auditMultiPageSite(args.url, args.max_pages, lic.isPro);
  }
  throw new Error(`Unknown tool: ${name}`);
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);
    const headerKey = request.headers.get("X-ProofSlate-Key") || "";

    if (request.method === "GET" && url.pathname === "/") {
      return jsonResp({
        name: "proofslate-mcp",
        description: "AI-agent Web QA, SEO, WCAG & Staging Leak Audit MCP Server & REST API",
        mcpEndpoint: `${url.origin}/mcp`,
        restEndpoint: `${url.origin}/v1/audit`,
        docs: "https://proofslate.pages.dev/mcp",
        tools: TOOLS.map((t) => t.name),
      });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResp({ ok: true, service: "proofslate-mcp", version: "1.0.0", protocol: "2025-03-26" });
    }
    if (request.method === "GET" && url.pathname === "/.well-known/mcp.json") {
      return jsonResp({
        name: "proofslate-mcp",
        version: "1.0.0",
        description: "Web QA, SEO, WCAG accessibility, security header, and staging-leak audit MCP server for AI agents.",
        homepage: "https://proofslate.pages.dev/mcp",
        transport: { type: "streamable-http", url: `${url.origin}/mcp` },
        authentication: { optionalHeader: "X-ProofSlate-Key", prefix: "PS-", checkoutUrl: "https://buy.polar.sh/polar_cl_7zUrcmu75D4EozCJTZH39lBfWR9v8D6JaF7T71c7AMm" },
        tools: TOOLS,
      });
    }

    if (url.pathname === "/v1/audit") {
      try {
        if (request.method === "GET") {
          const target = url.searchParams.get("url");
          if (!target) return jsonResp({ error: "Missing ?url= parameter" }, 400);
          return jsonResp(await handleToolCall("audit_url", { url: target, license_key: url.searchParams.get("key") || "" }, headerKey));
        }
        if (request.method === "POST") {
          const body = await request.json();
          if (body.html) return jsonResp(await handleToolCall("audit_html", body, headerKey));
          if (body.url) return jsonResp(await handleToolCall("audit_url", body, headerKey));
          return jsonResp({ error: "Provide 'url' or 'html' in JSON body" }, 400);
        }
      } catch (e) {
        return jsonResp({ error: e.message }, 400);
      }
    }

    if (url.pathname === "/mcp") {
      if (request.method === "GET") {
        return jsonResp({ service: "proofslate-mcp", transport: "streamable-http", message: "Send JSON-RPC 2.0 POST requests to this endpoint." });
      }
      if (request.method !== "POST") return jsonResp({ error: "Method not allowed" }, 405);
      let rpc;
      try { rpc = await request.json(); } catch { return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400); }
      const id = rpc.id ?? null;
      const method = rpc.method;
      if (method === "notifications/initialized" || (id === null && typeof method === "string" && method.startsWith("notifications/"))) {
        return new Response(null, { status: 202, headers: CORS_HEADERS });
      }
      if (method === "initialize") {
        return jsonResp({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "proofslate-mcp", version: "1.0.0" },
          },
        });
      }
      if (method === "ping") return jsonResp({ jsonrpc: "2.0", id, result: {} });
      if (method === "tools/list") return jsonResp({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      if (method === "tools/call") {
        const toolName = rpc.params?.name;
        const toolArgs = rpc.params?.arguments || {};
        try {
          const out = await handleToolCall(toolName, toolArgs, headerKey);
          return jsonResp({
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
              structuredContent: out,
            },
          });
        } catch (e) {
          return jsonResp({
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: `ProofSlate MCP Error: ${e.message}` }],
            },
          });
        }
      }
      return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
    }

    return jsonResp({ error: "Not found" }, 404);
  },
};
