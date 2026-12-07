import assert from "node:assert/strict";
import test from "node:test";
import { runLocalSecurityAudit } from "../src/audit.mjs";

test("flags missing RLS, security_invoker views, and FK index gaps", () => {
  const result = runLocalSecurityAudit(`
    create table public.invoices (id uuid primary key, user_id uuid references auth.users(id));
    create view public.v_invoices as select * from public.invoices;
  `);

  assert.equal(result.riskLevel, "critical");
  assert.ok(result.score < 50);
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("MISSING_RLS"));
  assert.ok(codes.includes("VIEW_BYPASSES_RLS"));
  assert.ok(codes.includes("UNINDEXED_FOREIGN_KEY"));
  assert.ok(result.starterPatch.includes("ENABLE ROW LEVEL SECURITY"));
});

test("flags missing nodejs_compat and observability.traces in wrangler.jsonc", () => {
  const result = runLocalSecurityAudit(`{
    "name": "edge-api",
    "main": "src/index.ts",
    "compatibility_date": "2026-01-15"
  }`);

  assert.equal(result.riskLevel, "warning");
  const codes = result.findings.map((f) => f.code);
  assert.ok(codes.includes("MISSING_NODEJS_COMPAT"));
  assert.ok(codes.includes("OBSERVABILITY_DISABLED"));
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
