import test from "node:test";
import assert from "node:assert/strict";
import { DEMO_TF_PLAN, auditTerraformPlan, toSarif } from "../src/index.mjs";

test("detects stateful RDS replacement and unencrypted storage", () => {
  const res = auditTerraformPlan(DEMO_TF_PLAN);
  const rules = new Set(res.findings.map((f) => f.rule));
  assert.ok(rules.has("TF_STATEFUL_DESTROY"));
  assert.ok(rules.has("TF_UNENCRYPTED_RDS"));
  assert.equal(res.counts.replace, 1);
});

test("flags IAM admin wildcard policy and public SSH security group", () => {
  const res = auditTerraformPlan(DEMO_TF_PLAN);
  const rules = new Set(res.findings.map((f) => f.rule));
  assert.ok(rules.has("TF_IAM_ADMIN_WILDCARD"));
  assert.ok(rules.has("TF_PUBLIC_SENSITIVE_PORT"));
  assert.equal(res.verdict, "BLOCK");
});

test("computes transparent monthly USD cost delta across planned resources", () => {
  const res = auditTerraformPlan(DEMO_TF_PLAN);
  assert.equal(res.cost.beforeMonthlyUsd, 30.57);
  assert.equal(res.cost.afterMonthlyUsd, 231.23);
  assert.equal(res.cost.monthlyDeltaUsd, 200.66);
});

test("generates valid SARIF 2.1.0 report matching findings count", () => {
  const res = auditTerraformPlan(DEMO_TF_PLAN);
  const sarif = toSarif(res);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, res.findingsCount);
});

test("returns PASS verdict for low-risk additive plan", () => {
  const res = auditTerraformPlan({
    terraform_version: "1.9.8",
    resource_changes: [
      { address: "aws_instance.app", type: "aws_instance", change: { actions: ["create"], before: null, after: { instance_type: "t3.small" } } },
    ],
  });
  assert.equal(res.verdict, "PASS");
  assert.equal(res.findingsCount, 0);
  assert.equal(res.cost.monthlyDeltaUsd, 15.18);
});
