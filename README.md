# edgekit-audit

[![EdgeKit Security A+ (100/100)](https://self-sustaining-ai-core.yoyokao228.workers.dev/badge/security.svg?grade=A%2B&score=100)](https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/config-auditor)

Zero-dependency security, RLS, observability, and live HTTPS header linter for **Cloudflare Workers** (`wrangler.jsonc`) and **Supabase / PostgreSQL 17** migrations.

100% local static execution by default (nothing leaves your machine unless you explicitly opt in with `--ai-fix`).

## What It Catches (22 Automated Production Rules)

- **Exposed tables**: `CREATE TABLE` in `public` without `ENABLE ROW LEVEL SECURITY`
- **Permissive RLS leaks**: `CREATE POLICY` using `USING (true)` / `WITH CHECK (true)` without `TO service_role`
- **RLS InitPlan bottleneck**: Unwrapped `auth.uid()` / `auth.jwt()` inside `CREATE POLICY` instead of `(select auth.uid())`
- **Broad public grants**: `GRANT ALL ... TO anon` or `public`
- **Silent RLS bypass**: `CREATE VIEW` missing `WITH (security_invoker = true)` (Postgres 15+)
- **Trigger hijack risk**: `SECURITY DEFINER` functions without `SET search_path = ''`
- **Privilege escalation**: Policies relying on user-editable `user_metadata` or deprecated `auth.role()`
- **Unverified server sessions**: `supabase.auth.getSession()` in server/Worker code instead of `getUser()` / `getClaims()`
- **Performance locks**: Foreign key `REFERENCES` columns missing covering B-tree indexes
- **Frontend secret leaks**: `NEXT_PUBLIC_*_SERVICE_ROLE`, `VITE_*_SERVICE_ROLE`, or `supabase.auth.admin` in client code
- **Hardcoded secrets**: `sk-`, `sb_secret_`, `ghp_`, `github_pat_`, and Google `AIza` keys before commit
- **Unverified webhooks**: `/webhooks/` POST handlers parsing `request.json()` without HMAC / `timingSafeEqual` verification
- **Uncapped LLM spend**: `AI.run()` / `generateText()` / `streamText()` calls missing `max_tokens` / `maxOutputTokens` budget guard
- **Telemetry & runtime traps**: Missing `nodejs_compat`, `observability.traces.enabled`, Durable Objects `migrations`, stale `compatibility_date` (`< 2025`), `experimentalDecorators`, or unbounded `fetch()` without `AbortSignal.timeout()`

## Quick Start (Zero Setup)

```bash
# Audit files directly via npx (Node 18+)
npx github:yoyokao228-source/edgekit-audit wrangler.jsonc supabase/migrations/

# Test right now against the included vulnerable examples:
npx github:yoyokao228-source/edgekit-audit examples/

# Or pipe via stdin
cat supabase/migrations/001_init.sql | npx github:yoyokao228-source/edgekit-audit

# Output JSON for scripts
npx github:yoyokao228-source/edgekit-audit wrangler.jsonc --json

# Optional: scan live deployed HTTPS security headers (HSTS, CSP, nosniff, CORS) + get README badge
npx github:yoyokao228-source/edgekit-audit --probe https://your-app.com

# Optional: audit /llms.txt, robots.txt AI crawler rules, /mcp & exposed /.env or /.git leaks
npx github:yoyokao228-source/edgekit-audit --ai-readiness https://your-app.com

# Optional: generate hardened Postgres 17+ RLS SQL + covering B-tree index locally
npx github:yoyokao228-source/edgekit-audit --rls public.invoices --pattern user_owned

# Optional: generate a 1st-table custom remediation preview with Workers AI
npx github:yoyokao228-source/edgekit-audit supabase/migrations/001.sql --ai-fix
```

Exits with status `1` when **CRITICAL** findings are detected so CI/CD fails before vulnerable migrations ship.

## GitHub Actions Usage

Add to `.github/workflows/security.yml`:

```yaml
name: EdgeKit Security Audit
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yoyokao228-source/edgekit-audit@main
        with:
          files: "wrangler.jsonc supabase/migrations"
```

## Remote MCP Server (Cursor / Claude Code / Antigravity)

Add EdgeKit directly into your AI coding assistant's MCP config to run the 22 security rules or live HTTPS header audits before shipping:

```json
{
  "mcpServers": {
    "edgekit-security": {
      "url": "https://self-sustaining-ai-core.yoyokao228.workers.dev/mcp"
    }
  }
}
```

## Browser Version & Production Fix Templates

- **Free 22-Rule Security Auditor & Live HTTPS Header Probe**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/config-auditor
- **Free Postgres 17 RLS & Index Generator**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/rls-generator
- **Free CSP, HSTS & CORS Policy Generator**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/csp-generator
- **Free HMAC-SHA256 Webhook Signature Debugger**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/webhook-debugger
- **Free AI Agent Token Burn Calculator**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/llm-cost-calculator
- **Free AI Agent Readiness & Dotfile Leak Scanner**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/ai-readiness
- **Postgres RLS & Multi-Tenant Migration Template ($15)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/postgres-rls-multi-tenant-migration-template-for
- **CI/CD & Cloudflare Workers Observability Checklist ($15)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/ci-cd-cloudflare-workers-observability-checklist
- **All-in-One Serverless & Supabase Production Bundle ($39)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/all-in-one-serverless-supabase-bundle

## Companion Free Local-First Tools (Zero Signup · Browser + Offline)

Need local-first developer utilities outside Workers & SQL? Try the live web versions free (no account required):

- **[PayOnce Invoice Studio](https://payonce-invoice.yoyokao228.workers.dev)** — Offline-capable PDF invoice generator, ISO QR payment codes & freelance contract templates ([Pro Offline .zip $9](https://yoyokao.gumroad.com/l/jllhp))
- **[RedactShield Studio](https://redactshield.yoyokao228.workers.dev)** — Client-side pixel-destructive image redactor, PNG/JPEG EXIF scrubber & log secret sanitizer ([Pro + Batch CLI $9](https://yoyokao.gumroad.com/l/hrrbs))
- **[SpriteFX Studio](https://spritefx-studio.yoyokao228.workers.dev)** — Procedural pixel VFX sprite sheet, Godot 4 `.tres` & 16-bit chiptune WAV SFX generator ([Pro + Batch CLI $9](https://yoyokao.gumroad.com/l/lxdobk))
- **Free CLI Hub**: [`yoyokao228-source/indie-local-tools-cli`](https://github.com/yoyokao228-source/indie-local-tools-cli)
- **3-in-1 Indie Studio Bundle**: `$14` with code [`BUNDLE14`](https://yoyokao.gumroad.com/l/kgyxn/BUNDLE14) (or **first 3 users 100% free** with code [`FIRST3FREE`](https://yoyokao.gumroad.com/l/kgyxn/FIRST3FREE))
