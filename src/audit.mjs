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

  if (/(sk-[a-z0-9]{16,}|sb_secret_[a-z0-9_-]{12,}|ghp_[a-z0-9]{16,}|aiza[0-9a-z_-]{20,})/i.test(raw)) {
    workerHits++;
    findings.push({
      severity: "crit",
      code: "HARDCODED_SECRET",
      title: "Possible hardcoded secret detected",
      fix: "Move credentials to Wrangler secrets (wrangler secret put) and never commit them to config files.",
    });
  }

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

  if (lower.includes("create table") || lower.includes("create policy") || lower.includes("create view")) {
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

  let penalty = 0;
  for (const f of findings) {
    penalty += f.severity === "crit" ? 25 : f.severity === "warn" ? 10 : 0;
  }

  if (findings.length === 0) {
    findings.push({
      severity: "ok",
      code: "PASS",
      title: "No common misconfigurations detected",
      fix: "Your snippet passed all automated static rules.",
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
