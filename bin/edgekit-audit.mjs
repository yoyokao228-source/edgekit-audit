#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { generatePostgresRlsSql, runLocalSecurityAudit } from "../src/audit.mjs";

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
function readFlagValue(flagName) {
  const idx = args.indexOf(flagName);
  return idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--") ? args[idx + 1] : null;
}

const probeUrl = readFlagValue("--probe");
const aiReadinessUrl = readFlagValue("--ai-readiness");
const rlsTable = readFlagValue("--rls");
const rlsPattern = readFlagValue("--pattern") || "user_owned";
const rlsOwner = readFlagValue("--owner") || "user_id";

const consumedIndices = new Set();
for (const flagName of ["--probe", "--ai-readiness", "--rls", "--pattern", "--owner"]) {
  const idx = args.indexOf(flagName);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) {
    consumedIndices.add(idx + 1);
  }
}
const targets = args.filter((a, idx) => !a.startsWith("--") && !consumedIndices.has(idx));

const jsonMode = flags.has("--json");
const aiFixMode = flags.has("--ai-fix");

if (flags.has("--help") || flags.has("-h")) {
  console.log(`edgekit-audit — Local Security & Telemetry Linter for Cloudflare Workers + Supabase

Usage:
  npx github:yoyokao228-source/edgekit-audit <fileOrDir...> [--json] [--ai-fix]
  npx github:yoyokao228-source/edgekit-audit --probe <https://your-site.com> [--json]
  npx github:yoyokao228-source/edgekit-audit --ai-readiness <https://your-site.com> [--json]
  npx github:yoyokao228-source/edgekit-audit --rls public.invoices [--pattern user_owned|multi_tenant_org|public_read_auth_write|immutable_service_only]
  cat supabase/migrations/001.sql | npx github:yoyokao228-source/edgekit-audit

Options:
  --probe <url>         Audit live HTTPS security headers (HSTS, CSP, nosniff, CORS) & print README badge
  --ai-readiness <url>  Scan /llms.txt, robots.txt AI crawler rules, /mcp & exposed /.env or /.git leaks
  --rls <table>         Generate Postgres 17+ RLS SQL migration + covering index locally
  --pattern <name>      RLS template: user_owned (default), multi_tenant_org, public_read_auth_write, immutable_service_only
  --owner <col>         Owner UUID column name for --rls (default: user_id)
  --json                Output machine-readable JSON report
  --ai-fix              Opt-in: send findings to EdgeKit Workers AI for a 1st-table fix preview
`);
  process.exit(0);
}

if (aiReadinessUrl) {
  const res = await fetch("https://self-sustaining-ai-core.yoyokao228.workers.dev/api/v1/probe-ai-readiness", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: aiReadinessUrl }),
  });
  const data = await res.json();
  if (jsonMode) {
    console.log(JSON.stringify(data, null, 2));
  } else if (!data.ok) {
    console.error("AI Readiness Probe Error:", data.error || res.status);
    process.exit(2);
  } else {
    console.log(`\n${data.targetHost} — AI Readiness Grade: ${data.grade} (${data.score}/100)\n`);
    for (const c of data.checks || []) {
      console.log(`[${c.passed ? "PASS" : "ISSUE"}] ${c.path} (${c.status}): ${c.detail}`);
    }
    if (data.badgeMarkdown) {
      console.log("\nREADME Badge Markdown:\n" + data.badgeMarkdown + "\n");
    }
  }
  process.exit(data.score < 50 ? 1 : 0);
}

if (rlsTable) {
  const sql = generatePostgresRlsSql({
    tableName: rlsTable,
    ownerColumn: rlsOwner,
    pattern: rlsPattern,
  });
  if (jsonMode) {
    console.log(JSON.stringify({ ok: true, tableName: rlsTable, pattern: rlsPattern, sql }, null, 2));
  } else {
    console.log(sql);
  }
  process.exit(0);
}

if (probeUrl) {
  const res = await fetch("https://self-sustaining-ai-core.yoyokao228.workers.dev/api/v1/probe-url", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: probeUrl }),
  });
  const data = await res.json();
  if (jsonMode) {
    console.log(JSON.stringify(data, null, 2));
  } else if (!data.ok) {
    console.error("Live Header Probe Error:", data.error || res.status);
    process.exit(2);
  } else {
    console.log(`\n${data.targetHost} — Security Grade: ${data.grade} (${data.score}/100 · HTTP ${data.statusCode})\n`);
    for (const f of data.findings) {
      console.log(`[${f.severity.toUpperCase()}] ${f.header}: ${f.detail}\n  -> ${f.recommendation}`);
    }
    if (data.badgeMarkdown) {
      console.log("\nREADME Badge Markdown:\n" + data.badgeMarkdown + "\n");
    }
  }
  process.exit(data.score < 60 ? 1 : 0);
}

function collectFiles(entryPath) {
  if (!fs.existsSync(entryPath)) return [];
  const stat = fs.statSync(entryPath);
  if (stat.isFile()) return [entryPath];
  if (!stat.isDirectory()) return [];
  const out = [];
  for (const name of fs.readdirSync(entryPath)) {
    if (name === "node_modules" || name === ".git") continue;
    const full = path.join(entryPath, name);
    const childStat = fs.statSync(full);
    if (childStat.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (/\.(sql|jsonc|toml|ts)$/i.test(name)) {
      out.push(full);
    }
  }
  return out;
}

let content = "";
if (targets.length > 0) {
  const files = targets.flatMap(collectFiles);
  if (files.length === 0) {
    console.error("No matching files found for:", targets.join(", "));
    process.exit(2);
  }
  content = files.map((f) => fs.readFileSync(f, "utf8")).join("\n\n");
} else if (!process.stdin.isTTY) {
  content = fs.readFileSync(0, "utf8");
} else {
  console.error("Pass files/directories, --probe <https-url>, or pipe stdin. Try --help.");
  process.exit(2);
}

const report = runLocalSecurityAudit(content);
let aiFixPlan = null;

if (aiFixMode && content.trim()) {
  try {
    const res = await fetch("https://self-sustaining-ai-core.yoyokao228.workers.dev/api/v1/ai-fix", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: content.slice(0, 5000) }),
    });
    const data = await res.json();
    if (res.ok && data.ok) {
      aiFixPlan = data.aiFixPlan;
    }
  } catch {
    // Non-fatal if offline
  }
}

if (jsonMode) {
  console.log(JSON.stringify({ ...report, aiFixPlan }, null, 2));
} else {
  console.log(`\nEdgeKit Security Score: ${report.score}/100 (${report.riskLevel.toUpperCase()})\n`);
  for (const f of report.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.title}\n  -> ${f.fix}`);
  }
  if (report.starterPatch) {
    console.log("\n--- Starter Quick-Fix Patch ---\n" + report.starterPatch);
  }
  if (aiFixPlan) {
    console.log("\n--- AI Tailored Fix Plan ---\n" + aiFixPlan);
  }
  console.log(
    "\nBrowser AI Fixer, Live Header Probe & .zip Production Kits: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/config-auditor\n",
  );
}

process.exit(report.riskLevel === "critical" ? 1 : 0);
