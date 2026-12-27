#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { DEMO_TF_PLAN, auditTerraformPlan, formatTerraformReport, toSarif } from "../src/index.mjs";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`terraform-plan-cost-cli — Offline Terraform plan.json blast-radius, IAM & cost auditor

Usage:
  node bin/cli.mjs --demo
  node bin/cli.mjs --demo --json
  node bin/cli.mjs --demo --sarif
  node bin/cli.mjs --in examples/tfplan-sample.json

Options:
  --demo                 Audit bundled Terraform plan.json sample
  --in <file>            Path to Terraform plan JSON file
  --json                 Emit structured JSON audit output
  --sarif                Emit SARIF 2.1.0 JSON output
  --help                 Show this help text
`);
}

function readVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

if (args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let plan;
if (args.includes("--demo")) {
  plan = DEMO_TF_PLAN;
} else {
  const inFile = readVal("--in");
  if (!inFile) {
    printHelp();
    process.exit(1);
  }
  plan = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), inFile), "utf8"));
}

const audit = auditTerraformPlan(plan);
if (args.includes("--sarif")) {
  console.log(JSON.stringify(toSarif(audit), null, 2));
} else if (args.includes("--json")) {
  console.log(JSON.stringify(audit, null, 2));
} else {
  console.log(formatTerraformReport(audit));
}
