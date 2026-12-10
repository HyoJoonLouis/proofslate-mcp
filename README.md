# ProofSlate MCP — AI-Agent Web QA, SEO, WCAG & Staging Audit Server

Give coding agents (Cursor, Claude Code, Antigravity, Windsurf) and automation workflows structured JSON audits before deploying or shipping client sites.

## Live Endpoints
- **Remote Streamable HTTP MCP:** `https://proofslate-mcp.monami000821.workers.dev/mcp`
- **Discovery Manifest:** `https://proofslate-mcp.monami000821.workers.dev/.well-known/mcp.json`
- **REST JSON API:** `https://proofslate-mcp.monami000821.workers.dev/v1/audit`
- **Docs & Live Playground:** https://proofslate.pages.dev/mcp
- **AI Agent Discovery (`llms.txt`):** https://proofslate.pages.dev/llms.txt

## Available Tools
1. `audit_url` — Audits any public URL across SEO, AI discoverability, staging leaks (`.webflow.io`, `.framer.website`, `.myshopify.com`), WCAG accessibility, security headers, and TTFB performance.
2. `audit_html` — Audits raw HTML drafts before deployment.
3. `check_links` — Extracts hyperlinks and verifies HTTP status codes & redirect hops (`10` free, up to `40` with Polar `PS-` Pro key).
4. `audit_site` — Discovers pages from `/sitemap.xml` or homepage links and audits multiple pages in one call (`3` free, up to `12` with Polar `PS-` Pro key).

## Option 1: Remote Streamable HTTP MCP (No Local Install)
```json
{
  "mcpServers": {
    "proofslate": {
      "url": "https://proofslate-mcp.monami000821.workers.dev/mcp",
      "headers": {
        "X-ProofSlate-Key": "OPTIONAL_PS_PRO_KEY"
      }
    }
  }
}
```

## Option 2: Zero-Dependency Local Python Stdio MCP (Supports `http://localhost`)
Clone this repository once, then point your MCP client to `server.py`:
```bash
git clone https://github.com/HyoJoonLouis/proofslate-mcp.git
```
```json
{
  "mcpServers": {
    "proofslate-local": {
      "command": "python",
      "args": ["/path/to/proofslate-mcp/server.py"]
    }
  }
}
```

## Polar Pro License ($29 Once)
Buy once and use your `PS-...` key across the Chrome Extension, Edge Add-on, Remote MCP, and REST API:
https://buy.polar.sh/polar_cl_7zUrcmu75D4EozCJTZH39lBfWR9v8D6JaF7T71c7AMm
