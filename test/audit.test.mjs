import assert from "node:assert/strict";
import test from "node:test";
import { generatePostgresRlsSql, runLocalSecurityAudit } from "../src/audit.mjs";

test("flags missing RLS, permissive USING (true) policy, security_invoker views, and FK index gaps", () => {
  const result = runLocalSecurityAudit(`
    create table public.invoices (id uuid primary key, user_id uuid references auth.users(id));
    create view public.v_invoices as select * from public.invoices;
    create policy "open_all" on public.invoices for all to authenticated using (true);
  `);

  assert.equal(result.riskLevel, "critical");
  assert.ok(result.score < 50);
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("MISSING_RLS"));
  assert.ok(codes.includes("PERMISSIVE_RLS_USING_TRUE"));
  assert.ok(codes.includes("VIEW_BYPASSES_RLS"));
  assert.ok(codes.includes("UNINDEXED_FOREIGN_KEY"));
  assert.ok(result.starterPatch.includes("ENABLE ROW LEVEL SECURITY"));
});

test("flags missing nodejs_compat, stale compatibility_date, DO missing migration, and observability gaps", () => {
  const result = runLocalSecurityAudit(`{
    "name": "edge-api",
    "main": "src/index.ts",
    "compatibility_date": "2024-01-15",
    "durable_objects": { "bindings": [{ "name": "AGENT", "class_name": "MyAgent" }] }
  }`);

  assert.equal(result.riskLevel, "critical");
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("MISSING_NODEJS_COMPAT"));
  assert.ok(codes.includes("STALE_COMPATIBILITY_DATE"));
  assert.ok(codes.includes("DO_MISSING_MIGRATION"));
  assert.ok(codes.includes("OBSERVABILITY_DISABLED"));
});

test("flags NEXT_PUBLIC service role leak, unbounded fetch, wildcard CORS, and unverified webhook", () => {
    const result = runLocalSecurityAudit(`
    const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE;
    await fetch("https://api.example.com/data");
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    if (url.pathname === "/webhooks/stripe") { const body = await request.json(); }
    await env.AI.run("@cf/meta/llama", { prompt: "hello" });
  `);

  assert.equal(result.riskLevel, "critical");
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("CLIENT_EXPOSED_SERVICE_ROLE"));
  assert.ok(codes.includes("UNBOUNDED_FETCH_NO_TIMEOUT"));
  assert.ok(codes.includes("CORS_WILDCARD_CREDENTIALS"));
  assert.ok(codes.includes("UNVERIFIED_WEBHOOK_HANDLER"));
  assert.ok(codes.includes("AI_CALL_MISSING_MAX_TOKENS"));
});

test("flags unwrapped auth.uid() InitPlan in RLS policies and server-side getSession()", () => {
  const result = runLocalSecurityAudit(`
    create policy "slow_rls" on public.notes for select to authenticated using (auth.uid() = user_id);
    export default async function handler(request) {
      const { data } = await supabase.auth.getSession();
      return data;
    }
  `);

  assert.equal(result.riskLevel, "critical");
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("UNWRAP_AUTH_UID_INITPLAN"));
  assert.ok(codes.includes("UNSAFE_AUTH_GET_SESSION_SERVER"));
  assert.ok(result.starterPatch.includes("(select auth.uid())"));
});

test("passes hardened SQL & wrangler configuration", () => {
  const result = runLocalSecurityAudit(`
    {
      "main": "src/index.ts",
      "compatibility_date": "2026-01-15",
      "compatibility_flags": ["nodejs_compat"],
      "observability": { "enabled": true, "traces": { "enabled": true } }
    }
    create table public.items (id uuid primary key, owner_id uuid references auth.users(id));
    create index idx_items_owner on public.items (owner_id);
    alter table public.items enable row level security;
    create view public.v_items with (security_invoker = true) as select id from public.items;
  `);

  assert.equal(result.riskLevel, "pass");
  assert.equal(result.score, 100);
});

test("generates Postgres 17 InitPlan RLS SQL and index for multi_tenant_org and user_owned", () => {
  const userSql = generatePostgresRlsSql({
    tableName: "public.invoices",
    ownerColumn: "account_id",
    pattern: "user_owned",
  });
  assert.ok(userSql.includes("ENABLE ROW LEVEL SECURITY"));
  assert.ok(userSql.includes("(SELECT auth.uid()) = account_id"));
  assert.ok(userSql.includes("idx_invoices_account_id"));

  const orgSql = generatePostgresRlsSql({
    tableName: "projects",
    pattern: "multi_tenant_org",
  });
  assert.ok(orgSql.includes("ON public.projects"));
  assert.ok(orgSql.includes("organization_members"));
});
