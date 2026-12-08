export function runLocalSecurityAudit(rawInput) {
  const raw = String(rawInput || "").trim();
  if (!raw) {
    return {
      score: 100,
      riskLevel: "pass",
      sqlHits: 0,
      workerHits: 0,
      findings: [],
      starterPatch: "",
    };
  }

  const findings = [];
  const patches = [];
  const lower = raw.toLowerCase();
  let sqlHits = 0;
  let workerHits = 0;

  // 1. Secret & credential exposure rules
  if (
    /(sk-[a-z0-9]{16,}|sb_secret_[a-z0-9_-]{12,}|ghp_[a-z0-9]{16,}|github_pat_[a-z0-9_]{20,}|aiza[0-9a-z_-]{20,})/i.test(
      raw,
    )
  ) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "HARDCODED_SECRET",
      title: "Possible hardcoded secret detected",
      fix: "Move credentials to Wrangler secrets (wrangler secret put) and never commit them to config files.",
    });
  }

  if (
    /(next_public|vite|public)_[a-z0-9_]*(service_role|secret_key)/i.test(raw) ||
    lower.includes("supabase.auth.admin")
  ) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "CLIENT_EXPOSED_SERVICE_ROLE",
      title: "Admin/service_role credential risk in frontend or public prefix",
      fix: "Never expose service_role or auth.admin calls under NEXT_PUBLIC_/VITE_ prefixes; keep them strictly server-side.",
    });
  }

  // 2. Cloudflare Workers & Wrangler rules
  if (lower.includes("compatibility_date") || lower.includes("durable_objects") || lower.includes("main")) {
    if (!lower.includes("nodejs_compat")) {
      workerHits++;
      findings.push({
        severity: "warn",
        code: "MISSING_NODEJS_COMPAT",
        title: "Missing nodejs_compat compatibility flag",
        fix: 'Add "compatibility_flags": ["nodejs_compat"] in wrangler.jsonc.',
      });
      patches.push('"compatibility_flags": ["nodejs_compat"]');
    }
    const compatMatch = /compatibility_date["']?\s*[:=]\s*["'](\d{4})-\d{2}-\d{2}["']/i.exec(raw);
    if (compatMatch && Number(compatMatch[1]) < 2025) {
      workerHits++;
      findings.push({
        severity: "warn",
        code: "STALE_COMPATIBILITY_DATE",
        title: "Outdated wrangler compatibility_date (< 2025)",
        fix: 'Bump compatibility_date to a recent 2025/2026 date (e.g. "2026-01-15") after running runtime tests.',
      });
    }
    if (!lower.includes("observability")) {
      workerHits++;
      findings.push({
        severity: "warn",
        code: "OBSERVABILITY_DISABLED",
        title: "Workers Logs & Traces not enabled",
        fix: "Enable observability.enabled = true and observability.traces.enabled = true.",
      });
      patches.push(
        '"observability": { "enabled": true, "head_sampling_rate": 1, "traces": { "enabled": true, "head_sampling_rate": 0.1 } }',
      );
    } else if (!lower.includes("traces")) {
      workerHits++;
      findings.push({
        severity: "warn",
        code: "TRACES_DISABLED",
        title: "observability.traces.enabled is missing",
        fix: "Top-level observability.enabled alone does not enable distributed tracing.",
      });
    }
    if (lower.includes("durable_objects") && !lower.includes("migrations")) {
      workerHits++;
      findings.push({
        severity: "crit",
        code: "DO_MISSING_MIGRATION",
        title: "Durable Object binding missing migrations block",
        fix: 'Add a "migrations": [{ "tag": "v1", "new_sqlite_classes": ["YourDO"] }] block in wrangler.jsonc.',
      });
    }
    if (lower.includes("experimentaldecorators")) {
      workerHits++;
      findings.push({
        severity: "crit",
        code: "EXPERIMENTAL_DECORATORS",
        title: "experimentalDecorators breaks Agents SDK @callable()",
        fix: "Remove experimentalDecorators from tsconfig.json and use TC39 stage-3 decorators.",
      });
    }
  }

  if (/\bfetch\s*\(/.test(raw) && !lower.includes("abortsignal") && !lower.includes("signal:")) {
    workerHits++;
    findings.push({
      severity: "warn",
      code: "UNBOUNDED_FETCH_NO_TIMEOUT",
      title: "Outbound fetch() without AbortSignal.timeout()",
      fix: "Pass { signal: AbortSignal.timeout(5000) } so stalled upstreams cannot exhaust isolate concurrency.",
    });
  }

  // 3. Supabase / PostgreSQL RLS & performance rules
  if (
    lower.includes("create table") ||
    lower.includes("create policy") ||
    lower.includes("create view") ||
    lower.includes("grant all")
  ) {
    if (lower.includes("create table") && !lower.includes("enable row level security")) {
      sqlHits++;
      const tMatch = /create\s+table\s+(?:if\s+not\s+exists\s+)?([a-z0-9_.]+)/i.exec(raw);
      const tbl = tMatch ? tMatch[1] : "public.your_table";
      findings.push({
        severity: "crit",
        code: "MISSING_RLS",
        title: "Table created without ENABLE ROW LEVEL SECURITY",
        fix: "Add ALTER TABLE ... ENABLE ROW LEVEL SECURITY immediately on exposed public tables.",
      });
      patches.push(
        `ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "owner_select" ON ${tbl} FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`,
      );
    }
    if (
      lower.includes("create policy") &&
      /(using|with\s+check)\s*\(\s*true\s*\)/i.test(raw) &&
      !/to\s+service_role/i.test(raw)
    ) {
      sqlHits++;
      findings.push({
        severity: "crit",
        code: "PERMISSIVE_RLS_USING_TRUE",
        title: "Overly permissive RLS policy with USING (true) / WITH CHECK (true)",
        fix: "Scope policies to (select auth.uid()) = owner_id or restrict service-only policies explicitly TO service_role.",
      });
    }
    if (/grant\s+all\s+.*\s+to\s+(anon|public)\b/i.test(raw)) {
      sqlHits++;
      findings.push({
        severity: "crit",
        code: "ANON_BROAD_GRANT",
        title: "Broad GRANT ALL assigned to anon/public role",
        fix: "REVOKE ALL privileges from anon/public and grant only minimum required access via authenticated RLS policies.",
      });
    }
    if (lower.includes("create view") && !lower.includes("security_invoker")) {
      sqlHits++;
      findings.push({
        severity: "crit",
        code: "VIEW_BYPASSES_RLS",
        title: "View bypasses RLS by default",
        fix: "Use CREATE VIEW ... WITH (security_invoker = true) on Postgres 15+.",
      });
      patches.push(
        "-- Recreate view with RLS enforcement:\nCREATE OR REPLACE VIEW public.your_view WITH (security_invoker = true) AS ...;",
      );
    }
    if (lower.includes("user_metadata")) {
      sqlHits++;
      findings.push({
        severity: "crit",
        code: "UNSAFE_USER_METADATA",
        title: "Unsafe user_metadata used in authorization",
        fix: "raw_user_meta_data is user-editable. Use app_metadata or database role tables.",
      });
    }
    if (lower.includes("auth.role()")) {
      sqlHits++;
      findings.push({
        severity: "warn",
        code: "DEPRECATED_AUTH_ROLE",
        title: "Deprecated auth.role() helper detected",
        fix: "Replace with policy target roles (TO authenticated / TO anon).",
      });
    }
    if (
      lower.includes("create policy") &&
      /\bauth\.(?:uid|jwt)\s*\(/i.test(raw) &&
      !/\(\s*select\s+auth\.(?:uid|jwt)\s*\(/i.test(raw)
    ) {
      sqlHits++;
      findings.push({
        severity: "warn",
        code: "UNWRAP_AUTH_UID_INITPLAN",
        title: "Unwrapped auth.uid() / auth.jwt() inside RLS policy hurts Postgres InitPlan caching",
        fix: "Wrap auth.uid() inside (select auth.uid()) so Postgres evaluates it once per statement instead of per-row.",
      });
      patches.push(
        "-- Cache RLS auth context once per query via Postgres InitPlan:\n-- USING ((select auth.uid()) = user_id)",
      );
    }
    if (lower.includes("references") && !lower.includes("create index")) {
      sqlHits++;
      findings.push({
        severity: "warn",
        code: "UNINDEXED_FOREIGN_KEY",
        title: "Foreign key without covering CREATE INDEX",
        fix: "Add a covering B-tree index on foreign key columns to avoid sequential scans.",
      });
      patches.push(
        "-- Add covering B-tree index for foreign keys:\nCREATE INDEX IF NOT EXISTS idx_table_fk_col ON public.your_table (user_id);",
      );
    }
    if (lower.includes("security definer") && !lower.includes("search_path")) {
      sqlHits++;
      findings.push({
        severity: "crit",
        code: "UNPINNED_SEARCH_PATH",
        title: "SECURITY DEFINER without pinned search_path",
        fix: 'Add SET search_path = "" to prevent search_path hijacking.',
      });
    }
  }

  if (
    lower.includes("access-control-allow-origin") &&
    lower.includes("*") &&
    (lower.includes("allow-credentials") || /credentials\s*:\s*true/.test(lower))
  ) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "CORS_WILDCARD_CREDENTIALS",
      title: "Wildcard CORS (*) combined with credentials",
      fix: "Replace Access-Control-Allow-Origin: * with an explicit origin allowlist.",
    });
  }

  if (
    (lower.includes("/webhook") || lower.includes("webhooks")) &&
    lower.includes("request.json") &&
    !lower.includes("timingsafe") &&
    !lower.includes("hmac") &&
    !lower.includes("stripe-signature") &&
    !lower.includes("x-signature") &&
    !lower.includes("x-hub-signature")
  ) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "UNVERIFIED_WEBHOOK_HANDLER",
      title: "Webhook handler parses JSON without HMAC signature verification",
      fix: "Read raw request.text() first and verify HMAC-SHA256 with constant-time comparison.",
    });
  }

  if (
    (/\bai\.run\s*\(/i.test(raw) || /\b(?:generateText|streamText)\s*\(/i.test(raw)) &&
    !lower.includes("max_tokens") &&
    !lower.includes("maxoutputtokens")
  ) {
    workerHits++;
    findings.push({
      severity: "warn",
      code: "AI_CALL_MISSING_MAX_TOKENS",
      title: "LLM invocation missing max_tokens / maxOutputTokens budget guard",
      fix: "Set an explicit max_tokens / maxOutputTokens cap plus daily spend circuit breakers.",
    });
  }

  if (
    lower.includes("auth.getsession(") &&
    !lower.includes("getuser(") &&
    !lower.includes("getclaims(") &&
    (lower.includes("createserverclient") ||
      lower.includes("cookies") ||
      lower.includes("request") ||
      lower.includes("export default"))
  ) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "UNSAFE_AUTH_GET_SESSION_SERVER",
      title: "Server code trusts supabase.auth.getSession() without getUser() / getClaims()",
      fix: "getSession() reads unverified storage cookies on the server; validate sessions with supabase.auth.getUser() or getClaims().",
    });
  }

  let penalty = 0;
  for (const f of findings) {
    penalty += f.severity === "crit" ? 25 : f.severity === "warn" ? 10 : 0;
  }

  if (findings.length === 0) {
    findings.push({
      severity: "ok",
      code: "PASS",
      title: "No common misconfigurations detected",
      fix: "Your snippet passed all 22 automated static rules.",
    });
  }

  const hasCrit = findings.some((f) => f.severity === "crit");
  const hasWarn = findings.some((f) => f.severity === "warn");

  return {
    score: Math.max(0, 100 - penalty),
    riskLevel: hasCrit ? "critical" : hasWarn ? "warning" : "pass",
    sqlHits,
    workerHits,
    findings,
    starterPatch: patches.join("\n\n"),
  };
}

export function generatePostgresRlsSql({
  tableName = "public.invoices",
  ownerColumn = "user_id",
  pattern = "user_owned",
} = {}) {
  const safeTable =
    String(tableName)
      .trim()
      .replace(/[^a-zA-Z0-9_.]/g, "") || "public.invoices";
  const qualified = safeTable.includes(".") ? safeTable : `public.${safeTable}`;
  const shortTable = qualified.split(".").pop() || "records";
  const safeOwner =
    String(ownerColumn)
      .trim()
      .replace(/[^a-zA-Z0-9_]/g, "") || "user_id";

  const header = [
    `-- Generated by edgekit-audit (Postgres 17+ / Supabase Hardened RLS)`,
    `-- Tool: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/rls-generator`,
    `ALTER TABLE ${qualified} ENABLE ROW LEVEL SECURITY;`,
    `REVOKE ALL ON ${qualified} FROM anon, PUBLIC;`,
    "",
  ];

  if (pattern === "immutable_service_only") {
    return [
      ...header,
      `-- Server-only append ledger (service_role bypasses RLS by default; authenticated users blocked)`,
      `CREATE POLICY "${shortTable}_deny_direct_client_access"`,
      `  ON ${qualified}`,
      `  FOR ALL`,
      `  TO authenticated`,
      `  USING (false)`,
      `  WITH CHECK (false);`,
    ].join("\n");
  }

  if (pattern === "public_read_auth_write") {
    return [
      ...header,
      `CREATE INDEX IF NOT EXISTS idx_${shortTable}_${safeOwner} ON ${qualified} (${safeOwner});`,
      `GRANT SELECT ON ${qualified} TO anon, authenticated;`,
      `GRANT INSERT, UPDATE, DELETE ON ${qualified} TO authenticated;`,
      "",
      `CREATE POLICY "${shortTable}_public_read" ON ${qualified} FOR SELECT TO anon, authenticated USING (true);`,
      `CREATE POLICY "${shortTable}_owner_insert" ON ${qualified} FOR INSERT TO authenticated WITH CHECK ((SELECT auth.uid()) = ${safeOwner});`,
      `CREATE POLICY "${shortTable}_owner_update" ON ${qualified} FOR UPDATE TO authenticated USING ((SELECT auth.uid()) = ${safeOwner}) WITH CHECK ((SELECT auth.uid()) = ${safeOwner});`,
      `CREATE POLICY "${shortTable}_owner_delete" ON ${qualified} FOR DELETE TO authenticated USING ((SELECT auth.uid()) = ${safeOwner});`,
    ].join("\n");
  }

  if (pattern === "multi_tenant_org") {
    return [
      ...header,
      `CREATE INDEX IF NOT EXISTS idx_${shortTable}_org_id ON ${qualified} (org_id);`,
      `GRANT SELECT, INSERT, UPDATE, DELETE ON ${qualified} TO authenticated;`,
      "",
      `CREATE POLICY "${shortTable}_org_member_read"`,
      `  ON ${qualified} FOR SELECT TO authenticated`,
      `  USING (org_id IN (SELECT m.org_id FROM public.organization_members m WHERE m.user_id = (SELECT auth.uid())));`,
      `CREATE POLICY "${shortTable}_org_member_write"`,
      `  ON ${qualified} FOR INSERT TO authenticated`,
      `  WITH CHECK (org_id IN (SELECT m.org_id FROM public.organization_members m WHERE m.user_id = (SELECT auth.uid())));`,
    ].join("\n");
  }

  return [
    ...header,
    `CREATE INDEX IF NOT EXISTS idx_${shortTable}_${safeOwner} ON ${qualified} (${safeOwner});`,
    `GRANT SELECT, INSERT, UPDATE, DELETE ON ${qualified} TO authenticated;`,
    "",
    `-- Wrapped (SELECT auth.uid()) triggers Postgres InitPlan caching instead of per-row eval`,
    `CREATE POLICY "${shortTable}_owner_select" ON ${qualified} FOR SELECT TO authenticated USING ((SELECT auth.uid()) = ${safeOwner});`,
    `CREATE POLICY "${shortTable}_owner_insert" ON ${qualified} FOR INSERT TO authenticated WITH CHECK ((SELECT auth.uid()) = ${safeOwner});`,
    `CREATE POLICY "${shortTable}_owner_update" ON ${qualified} FOR UPDATE TO authenticated USING ((SELECT auth.uid()) = ${safeOwner}) WITH CHECK ((SELECT auth.uid()) = ${safeOwner});`,
    `CREATE POLICY "${shortTable}_owner_delete" ON ${qualified} FOR DELETE TO authenticated USING ((SELECT auth.uid()) = ${safeOwner});`,
  ].join("\n");
}
