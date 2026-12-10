#!/usr/bin/env python3
"""ProofSlate Local Stdio MCP Server (zero third-party dependencies, Python 3.9+).

Supports auditing localhost dev servers (http://localhost:*) and raw HTML drafts
over Model Context Protocol (JSON-RPC 2.0 stdin/stdout).
"""

import concurrent.futures
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

UA = "ProofSlate-Local-MCP/1.0 (+https://proofslate.pages.dev/mcp)"
STAGING_RE = re.compile(r"(?:webflow\.io|framer\.website|myshopify\.com|localhost|127\.0\.0\.1)", re.I)


class _AuditHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.html_lang = None
        self.in_title = False
        self.title_parts = []
        self.meta_desc = ""
        self.robots = ""
        self.viewport = ""
        self.og = {}
        self.canonical = ""
        self.headings = []
        self._cur_heading = None
        self._cur_heading_text = []
        self.links = []
        self.imgs = []
        self.in_head = False
        self.blocking_head_scripts = 0
        self.in_ldjson = False
        self._cur_ld = []
        self.ld_blocks = []
        self.in_script_or_style = False
        self.ignored_tag = None
        self.visible_text = []

    def handle_starttag(self, tag, attrs_list):
        t = tag.lower()
        if self.ignored_tag:
            return
        attrs = {k.lower(): (v if v is not None else "") for k, v in attrs_list}
        if t in ("textarea", "noscript", "template"):
            self.ignored_tag = t
            return
        if t == "html":
            self.html_lang = attrs.get("lang") or None
        elif t == "head":
            self.in_head = True
        elif t == "title":
            self.in_title = True
        elif t == "meta":
            name = attrs.get("name", "").lower()
            prop = attrs.get("property", "").lower()
            content = attrs.get("content", "")
            if name == "description" and not self.meta_desc:
                self.meta_desc = content.strip()
            elif name == "robots":
                self.robots += " " + content.lower()
            elif name == "viewport":
                self.viewport = content.lower()
            if prop in ("og:title", "og:description", "og:image"):
                self.og[prop] = content.strip()
        elif t == "link":
            rels = attrs.get("rel", "").lower().split()
            if "canonical" in rels and not self.canonical:
                self.canonical = attrs.get("href", "").strip()
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._cur_heading = int(t[1])
            self._cur_heading_text = []
        elif t == "a":
            self.links.append({
                "href": attrs.get("href", "").strip(),
                "target": attrs.get("target", "").lower(),
                "rel": attrs.get("rel", "").lower(),
            })
        elif t == "img":
            self.imgs.append({
                "has_alt": "alt" in attrs,
                "has_dims": ("width" in attrs and "height" in attrs),
            })
        elif t == "script":
            stype = attrs.get("type", "").lower()
            if stype == "application/ld+json":
                self.in_ldjson = True
                self._cur_ld = []
            elif self.in_head and "src" in attrs and "async" not in attrs and "defer" not in attrs and stype != "module":
                self.blocking_head_scripts += 1
            self.in_script_or_style = True
        elif t == "style":
            self.in_script_or_style = True

    def handle_endtag(self, tag):
        t = tag.lower()
        if self.ignored_tag:
            if t == self.ignored_tag:
                self.ignored_tag = None
            return
        if t == "head":
            self.in_head = False
        elif t == "title":
            self.in_title = False
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._cur_heading is not None:
            self.headings.append((self._cur_heading, " ".join(self._cur_heading_text).strip()))
            self._cur_heading = None
        elif t == "script":
            if self.in_ldjson:
                self.ld_blocks.append("".join(self._cur_ld).strip())
                self.in_ldjson = False
            self.in_script_or_style = False
        elif t == "style":
            self.in_script_or_style = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if self._cur_heading is not None:
            self._cur_heading_text.append(data)
        if self.in_ldjson:
            self._cur_ld.append(data)
        if not self.in_script_or_style and not self.ignored_tag and not self.in_head:
            s = data.strip()
            if s:
                self.visible_text.append(s)


def _fetch_http(url, method="GET", timeout=8):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {parsed.scheme}")
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, "Accept": "text/html,application/xml,text/plain,*/*"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(1500000) if method == "GET" else b""
        ms = int((time.monotonic() - t0) * 1000)
        return resp.status, resp.geturl(), dict(resp.headers), raw.decode("utf-8", errors="replace"), ms


def audit_html(html, url="", extra=None):
    extra = extra or {}
    p = _AuditHTMLParser()
    p.feed(html or "")
    p.close()

    issues = []
    passed = []

    def add_issue(pillar, cid, severity, title, detail, fix):
        issues.append({"pillar": pillar, "id": cid, "severity": severity, "title": title, "detail": detail, "fix": fix})

    def add_pass(pillar, cid, title, detail=""):
        passed.append({"pillar": pillar, "id": cid, "title": title, "detail": detail})

    title = " ".join(p.title_parts).strip()
    if not title:
        add_issue("seo", "missing-title", "critical", "Missing <title> tag", "No <title> found.", "Add a unique 30-65 char <title>.")
    elif len(title) < 25 or len(title) > 68:
        add_issue("seo", "title-length", "warning", f"Suboptimal title length ({len(title)} chars)", title, "Target 30-65 chars.")
    else:
        add_pass("seo", "title-ok", "Title tag verified", f"{len(title)} chars")

    if "noindex" in p.robots:
        add_issue("seo", "noindex-trap", "critical", "Accidental 'noindex' directive detected", p.robots.strip(), "Remove 'noindex' before launch.")
    else:
        add_pass("seo", "indexable", "Search engine indexing allowed")

    if not p.meta_desc:
        add_issue("seo", "missing-meta-desc", "critical", "Missing meta description", "No meta description.", "Add 110-160 char meta description.")
    elif len(p.meta_desc) < 70 or len(p.meta_desc) > 165:
        add_issue("seo", "meta-desc-len", "warning", f"Meta description length ({len(p.meta_desc)} chars)", p.meta_desc[:120], "Target 110-160 chars.")
    else:
        add_pass("seo", "meta-desc-ok", "Meta description verified", f"{len(p.meta_desc)} chars")

    if not p.canonical:
        add_issue("seo", "missing-canonical", "warning", "Missing rel=\"canonical\" link", "No canonical tag.", "Add rel=\"canonical\".")
    else:
        add_pass("seo", "canonical-ok", "Canonical link configured", p.canonical)

    h1s = [h for h in p.headings if h[0] == 1]
    if not h1s:
        add_issue("seo", "missing-h1", "critical", "Missing primary <h1> heading", "0 <h1> elements found.", "Add one <h1> headline.")
    elif len(h1s) > 1:
        add_issue("seo", "multiple-h1", "warning", f"Multiple <h1> tags ({len(h1s)})", "More than one <h1>.", "Keep one primary <h1>.")
    else:
        add_pass("seo", "h1-ok", "Single primary <h1> verified")

    for i in range(1, len(p.headings)):
        if p.headings[i][0] - p.headings[i - 1][0] > 1:
            add_issue("a11y", "heading-skip", "warning", "Skipped heading hierarchy", f"H{p.headings[i-1][0]} -> H{p.headings[i][0]}", "Keep sequential heading hierarchy.")
            break

    missing_og = [k for k in ("og:title", "og:description", "og:image") if not p.og.get(k)]
    if missing_og:
        add_issue("seo", "incomplete-og", "warning", f"Incomplete OpenGraph tags ({', '.join(missing_og)})", "Missing social card tags.", "Add og:title, og:description, og:image.")
    else:
        add_pass("seo", "og-ok", "OpenGraph metadata complete")

    invalid_ld = 0
    for block in p.ld_blocks:
        try:
            json.loads(block)
        except Exception:
            invalid_ld += 1
    if invalid_ld:
        add_issue("seo", "invalid-jsonld", "critical", f"Malformed JSON-LD ({invalid_ld})", "Invalid JSON-LD block.", "Fix JSON syntax.")
    elif not p.ld_blocks:
        add_issue("seo", "missing-jsonld", "warning", "No JSON-LD structured data", "0 schema blocks.", "Add JSON-LD structured data.")
    else:
        add_pass("seo", "jsonld-ok", f"Valid JSON-LD verified ({len(p.ld_blocks)} block(s))")

    origin = ""
    if url:
        up = urllib.parse.urlparse(url)
        origin = f"{up.scheme}://{up.netloc}"

    staging, empty, unsafe = [], [], []
    for lk in p.links:
        href = lk["href"]
        if not href or href == "#" or href.lower().startswith("javascript:"):
            empty.append(href or "(empty)")
        elif STAGING_RE.search(href) and (not origin or not href.startswith(origin)):
            staging.append(href)
        if lk["target"] == "_blank" and re.match(r"^https?:", href, re.I) and (not origin or not href.startswith(origin)):
            if "noopener" not in lk["rel"] and "noreferrer" not in lk["rel"]:
                unsafe.append(href)

    if staging:
        add_issue("hygiene", "staging-leaks", "critical", f"Staging domain link leaks ({len(staging)})", ", ".join(staging[:5]), "Replace staging URLs with production URLs.")
    else:
        add_pass("hygiene", "no-staging-leaks", "Zero staging domain leaks")

    if empty:
        add_issue("hygiene", "empty-links", "warning", f"Placeholder/empty links ({len(empty)})", f"{len(empty)} empty/# links.", "Use valid hrefs or <button type=\"button\">.")
    if unsafe:
        add_issue("hygiene", "unsafe-blank", "warning", f"External target=\"_blank\" missing rel=\"noopener\" ({len(unsafe)})", ", ".join(unsafe[:4]), "Add rel=\"noopener noreferrer\".")

    if re.search(r"lorem ipsum\s+dolor\s+sit\s+amet|consectetur\s+adipiscing\s+elit", " ".join(p.visible_text), re.I):
        add_issue("hygiene", "lorem-ipsum", "critical", "Placeholder 'Lorem ipsum' detected", "Dummy copy in body.", "Replace Lorem ipsum copy.")
    else:
        add_pass("hygiene", "no-lorem", "Zero placeholder Lorem ipsum text")

    if not p.html_lang:
        add_issue("a11y", "missing-lang", "warning", "Missing lang attribute on <html>", "No lang attr.", "Add lang=\"en\" to <html>.")
    else:
        add_pass("a11y", "lang-ok", f"HTML lang declared ({p.html_lang})")

    missing_alt = sum(1 for im in p.imgs if not im["has_alt"])
    missing_dims = sum(1 for im in p.imgs if not im["has_dims"])
    if missing_alt:
        add_issue("a11y", "missing-alt", "critical", f"{missing_alt} image(s) missing alt attribute", f"{missing_alt}/{len(p.imgs)} lack alt.", "Add alt attributes to all <img> tags.")
    else:
        add_pass("a11y", "alt-ok", f"All {len(p.imgs)} images include alt attribute")
    if missing_dims:
        add_issue("a11y", "cls-img-dims", "warning", f"{missing_dims} image(s) lack width/height", "CLS risk.", "Add width and height attributes.")

    if p.blocking_head_scripts:
        add_issue("perf", "blocking-scripts", "warning", f"{p.blocking_head_scripts} render-blocking <script> in <head>", "Synchronous head scripts.", "Add defer or async.")
    else:
        add_pass("perf", "no-blocking-scripts", "Zero render-blocking head scripts")

    crits = sum(1 for i in issues if i["severity"] == "critical")
    warns = sum(1 for i in issues if i["severity"] == "warning")
    score = max(0, min(100, 100 - crits * 14 - warns * 4))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 45 else "F"
    ordered = sorted(issues, key=lambda x: 0 if x["severity"] == "critical" else 1)
    fix_plan = [f"{idx+1}. [{it['severity'].upper()}] {it['title']} -> {it['fix']}" for idx, it in enumerate(ordered)]

    return {
        "url": url or None,
        "finalUrl": extra.get("finalUrl") or url or None,
        "statusCode": extra.get("statusCode"),
        "ttfbMs": extra.get("ttfbMs"),
        "score": score,
        "grade": grade,
        "summary": {"critical": crits, "warning": warns, "passed": len(passed), "totalLinks": len(p.links), "totalImages": len(p.imgs)},
        "issues": issues,
        "passed": passed,
        "fixPlan": fix_plan,
    }


def audit_url(url):
    status, final_url, _, html, ms = _fetch_http(url)
    return audit_html(html, final_url, {"finalUrl": final_url, "statusCode": status, "ttfbMs": ms})


def check_links(url, max_links=20):
    _, final_url, _, html, _ = _fetch_http(url)
    p = _AuditHTMLParser()
    p.feed(html)
    cap = max(1, min(int(max_links or 20), 40))
    targets = []
    seen = set()
    for lk in p.links:
        href = lk["href"]
        if not href or href.startswith("#") or re.match(r"^(?:mailto:|tel:|javascript:)", href, re.I):
            continue
        res_url = urllib.parse.urljoin(final_url, href)
        if urllib.parse.urlparse(res_url).scheme in ("http", "https") and res_url not in seen:
            seen.add(res_url)
            targets.append(res_url)
            if len(targets) >= cap:
                break

    def _probe(u):
        try:
            st, fu, _, _, ms = _fetch_http(u, method="HEAD", timeout=5)
            return {"url": u, "finalUrl": fu, "status": st, "ok": 200 <= st < 400, "ms": ms}
        except urllib.error.HTTPError as he:
            return {"url": u, "status": he.code, "ok": False}
        except Exception as exc:
            return {"url": u, "ok": False, "error": str(exc)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(_probe, targets))
    return {"sourceUrl": final_url, "checkedCount": len(results), "brokenCount": sum(1 for r in results if not r["ok"]), "results": results}


def audit_site(url, max_pages=5):
    cap = max(1, min(int(max_pages or 5), 12))
    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    targets = [url]
    seen = {url}
    try:
        st, _, _, sm_xml, _ = _fetch_http(f"{origin}/sitemap.xml", timeout=4)
        if st == 200:
            for m in re.finditer(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", sm_xml, re.I):
                u = m.group(1).strip()
                if u.startswith(origin) and u not in seen:
                    seen.add(u)
                    targets.append(u)
                    if len(targets) >= cap:
                        break
    except Exception:
        pass
    pages = []
    for u in targets[:cap]:
        try:
            r = audit_url(u)
            pages.append({"url": r["finalUrl"], "statusCode": r["statusCode"], "score": r["score"], "grade": r["grade"], "topFixes": r["fixPlan"][:4]})
        except Exception as exc:
            pages.append({"url": u, "error": str(exc), "score": 0})
    avg = round(sum(p.get("score", 0) for p in pages) / max(1, len(pages)))
    return {"origin": origin, "auditedPages": len(pages), "averageScore": avg, "pages": pages}


TOOLS = [
    {"name": "audit_url", "description": "Audit any URL including http://localhost dev servers for SEO, staging leaks, and accessibility.", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "audit_html", "description": "Audit raw HTML markup before deployment.", "inputSchema": {"type": "object", "properties": {"html": {"type": "string"}, "url": {"type": "string"}}, "required": ["html"]}},
    {"name": "check_links", "description": "Check HTTP status of up to 40 links extracted from a webpage.", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "max_links": {"type": "integer"}}, "required": ["url"]}},
    {"name": "audit_site", "description": "Audit multiple pages discovered via /sitemap.xml on the target origin.", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "max_pages": {"type": "integer"}}, "required": ["url"]}},
]


def _send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")

    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1].strip())
            while True:
                sep = sys.stdin.readline()
                if not sep or sep.strip() == "":
                    break
            line = sys.stdin.read(length)
        try:
            rpc = json.loads(line)
        except Exception:
            continue

        req_id = rpc.get("id")
        method = rpc.get("method", "")
        if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
            continue
        if method == "initialize":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "proofslate-local-mcp", "version": "1.0.0"}}})
        elif method == "ping":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            name = rpc.get("params", {}).get("name")
            args = rpc.get("params", {}).get("arguments") or {}
            try:
                if name == "audit_html":
                    res = audit_html(args["html"], args.get("url", ""))
                elif name == "audit_url":
                    res = audit_url(args["url"])
                elif name == "check_links":
                    res = check_links(args["url"], args.get("max_links", 20))
                elif name == "audit_site":
                    res = audit_site(args["url"], args.get("max_pages", 5))
                else:
                    raise ValueError(f"Unknown tool: {name}")
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}], "structuredContent": res}})
            except Exception as exc:
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"ProofSlate Local MCP Error: {exc}"}]}})
        else:
            _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


if __name__ == "__main__":
    main()
