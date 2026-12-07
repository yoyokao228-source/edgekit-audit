#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runLocalSecurityAudit } from "../src/audit.mjs";

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
const targets = args.filter((a) => !a.startsWith("--"));

const jsonMode = flags.has("--json");
const aiFixMode = flags.has("--ai-fix");

if (flags.has("--help") || flags.has("-h")) {
  console.log(`edgekit-audit — Local Security & Telemetry Linter for Cloudflare Workers + Supabase

Usage:
  npx github:yoyokao228-source/edgekit-audit <fileOrDir...> [--json] [--ai-fix]
  cat supabase/migrations/001.sql | npx github:yoyokao228-source/edgekit-audit

Options:
  --json     Output machine-readable JSON report
  --ai-fix   Opt-in: send findings to EdgeKit Workers AI for a tailored SQL/JSONC fix plan
`);
  process.exit(0);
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
  console.error("Pass one or more files/directories, or pipe input via stdin. Try --help.");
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
    "\nBrowser AI Fixer & Production Kits: https://self-sustaining-ai-core.yoyokao228.workers.dev/tools/config-auditor\n",
  );
}

process.exit(report.riskLevel === "critical" ? 1 : 0);
