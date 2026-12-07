# edgekit-audit

Zero-dependency security, RLS, and observability linter for **Cloudflare Workers** (`wrangler.jsonc`) and **Supabase / PostgreSQL 17** migrations.

100% local static execution by default (nothing leaves your machine unless you explicitly opt in with `--ai-fix`).

## What It Catches

- **Exposed tables**: `CREATE TABLE` in `public` without `ENABLE ROW LEVEL SECURITY`
- **Silent RLS bypass**: `CREATE VIEW` missing `WITH (security_invoker = true)` (Postgres 15+)
- **Trigger hijack risk**: `SECURITY DEFINER` functions without `SET search_path = ''`
- **Privilege escalation**: Policies relying on user-editable `user_metadata` or deprecated `auth.role()`
- **Performance locks**: Foreign key `REFERENCES` columns missing covering B-tree indexes
- **Telemetry blind spots**: `wrangler.jsonc` missing `nodejs_compat`, `observability.enabled`, or `observability.traces.enabled`
- **Hardcoded secrets**: `sk-`, `sb_secret_`, `ghp_`, and Google `AIza` keys before commit
- **Agents SDK traps**: `experimentalDecorators` breaking `@callable()` RPC methods

## Quick Start (Zero Setup)

```bash
# Audit files directly via npx (Node 18+)
npx github:yoyokao228-source/edgekit-audit wrangler.jsonc supabase/migrations/

# Or pipe via stdin
cat supabase/migrations/001_init.sql | npx github:yoyokao228-source/edgekit-audit

# Output JSON for scripts
npx github:yoyokao228-source/edgekit-audit wrangler.jsonc --json

# Optional: generate a custom remediation patch with Workers AI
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

## Browser Version & Production Fix Templates

- **Free Client-Side Auditor & AI Fix Preview**: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/config-auditor
- **Postgres RLS & Multi-Tenant Migration Template ($15)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/postgres-rls-multi-tenant-migration-template-for
- **CI/CD & Cloudflare Workers Observability Checklist ($15)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/ci-cd-cloudflare-workers-observability-checklist
- **All-in-One Serverless & Supabase Production Bundle ($39)**: https://self-sustaining-ai-core.yoyokao228.workers.dev/products/all-in-one-serverless-supabase-bundle
