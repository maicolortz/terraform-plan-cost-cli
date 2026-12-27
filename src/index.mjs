function round2(n) {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

const STATEFUL_TYPES = new Set([
  "aws_db_instance",
  "aws_rds_cluster",
  "aws_s3_bucket",
  "aws_dynamodb_table",
  "aws_ebs_volume",
  "aws_kms_key",
]);

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 6379]);

// Transparent embedded monthly reference rates (on-demand US-East baseline estimates)
const INSTANCE_MONTHLY_USD = {
  "t3.micro": 7.59,
  "t3.small": 15.18,
  "t3.medium": 30.37,
  "m6i.large": 70.08,
  "m6i.xlarge": 140.16,
  "c6i.large": 62.05,
};

const RDS_MONTHLY_USD = {
  "db.t4g.micro": 12.41,
  "db.t4g.small": 24.82,
  "db.m6g.large": 116.8,
  "db.r6g.large": 175.2,
};

export const DEMO_TF_PLAN = {
  format_version: "1.2",
  terraform_version: "1.9.8",
  resource_changes: [
    {
      address: "aws_db_instance.orders",
      type: "aws_db_instance",
      change: {
        actions: ["delete", "create"],
        before: { instance_class: "db.t4g.small", allocated_storage: 50, storage_encrypted: true },
        after: { instance_class: "db.m6g.large", allocated_storage: 100, storage_encrypted: false },
      },
    },
    {
      address: "aws_instance.worker",
      type: "aws_instance",
      change: {
        actions: ["create"],
        before: null,
        after: { instance_type: "m6i.large" },
      },
    },
    {
      address: "aws_nat_gateway.egress_b",
      type: "aws_nat_gateway",
      change: {
        actions: ["create"],
        before: null,
        after: { subnet_id: "subnet-demo-b" },
      },
    },
    {
      address: "aws_iam_policy.deployer",
      type: "aws_iam_policy",
      change: {
        actions: ["update"],
        before: { policy: JSON.stringify({ Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "arn:aws:s3:::demo-app/*" }] }) },
        after: { policy: JSON.stringify({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }) },
      },
    },
    {
      address: "aws_security_group.bastion",
      type: "aws_security_group",
      change: {
        actions: ["create"],
        before: null,
        after: {
          ingress: [{ from_port: 22, to_port: 22, protocol: "tcp", cidr_blocks: ["0.0.0.0/0"] }],
        },
      },
    },
  ],
};

function estimateMonthlyCostUsd(type, state) {
  if (!state || typeof state !== "object") return 0;
  if (type === "aws_instance") {
    return INSTANCE_MONTHLY_USD[state.instance_type] || 0;
  }
  if (type === "aws_db_instance") {
    const compute = RDS_MONTHLY_USD[state.instance_class] || 0;
    const storage = Number(state.allocated_storage || 0) * 0.115;
    return compute + storage;
  }
  if (type === "aws_ebs_volume") {
    return Number(state.size || 0) * 0.08;
  }
  if (type === "aws_nat_gateway") {
    return 32.85;
  }
  if (type === "aws_lb" || type === "aws_alb") {
    return 16.43;
  }
  return 0;
}

export function auditTerraformPlan(plan) {
  const changes = Array.isArray(plan?.resource_changes) ? plan.resource_changes : [];
  const findings = [];
  const counts = { create: 0, update: 0, delete: 0, replace: 0, noop: 0 };
  let beforeMonthlyUsd = 0;
  let afterMonthlyUsd = 0;

  for (const rc of changes) {
    const actions = rc?.change?.actions || [];
    const before = rc?.change?.before || null;
    const after = rc?.change?.after || null;
    const type = rc.type || "unknown";
    const address = rc.address || type;

    const isCreate = actions.includes("create") && !actions.includes("delete");
    const isDelete = actions.includes("delete") && !actions.includes("create");
    const isReplace = actions.includes("delete") && actions.includes("create");
    const isUpdate = actions.includes("update") && !isReplace;

    if (isReplace) counts.replace += 1;
    else if (isCreate) counts.create += 1;
    else if (isDelete) counts.delete += 1;
    else if (isUpdate) counts.update += 1;
    else counts.noop += 1;

    const costBefore = before ? estimateMonthlyCostUsd(type, before) : 0;
    const costAfter = after && !isDelete ? estimateMonthlyCostUsd(type, after) : 0;
    beforeMonthlyUsd += costBefore;
    afterMonthlyUsd += costAfter;

    if (STATEFUL_TYPES.has(type) && (isDelete || isReplace)) {
      findings.push({
        severity: "critical",
        rule: "TF_STATEFUL_DESTROY",
        address,
        detail: `${isReplace ? "Replacement" : "Deletion"} planned on stateful resource ${type}`,
      });
    }

    if (type === "aws_db_instance" && after && after.storage_encrypted === false) {
      findings.push({
        severity: "high",
        rule: "TF_UNENCRYPTED_RDS",
        address,
        detail: "RDS instance has storage_encrypted set to false",
      });
    }

    if (type === "aws_iam_policy" && after && typeof after.policy === "string") {
      try {
        const doc = JSON.parse(after.policy);
        const stmts = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement].filter(Boolean);
        for (const st of stmts) {
          const actionsList = Array.isArray(st.Action) ? st.Action : [st.Action];
          const resList = Array.isArray(st.Resource) ? st.Resource : [st.Resource];
          if (st.Effect === "Allow" && actionsList.includes("*") && resList.includes("*")) {
            findings.push({
              severity: "critical",
              rule: "TF_IAM_ADMIN_WILDCARD",
              address,
              detail: "IAM policy grants Allow Action='*' on Resource='*'",
            });
          }
        }
      } catch {
        // Skip unparseable JSON policy expression
      }
    }

    if (type === "aws_security_group" && after && Array.isArray(after.ingress)) {
      for (const rule of after.ingress) {
        const cidrs = Array.isArray(rule.cidr_blocks) ? rule.cidr_blocks : [];
        const fromP = Number(rule.from_port);
        const toP = Number(rule.to_port);
        if (cidrs.includes("0.0.0.0/0")) {
          for (const port of SENSITIVE_PORTS) {
            if (port >= fromP && port <= toP) {
              findings.push({
                severity: "high",
                rule: "TF_PUBLIC_SENSITIVE_PORT",
                address,
                detail: `Security group exposes port ${port} to 0.0.0.0/0`,
              });
            }
          }
        }
      }
    }
  }

  const monthlyDeltaUsd = round2(afterMonthlyUsd - beforeMonthlyUsd);
  const verdict = findings.some((f) => f.severity === "critical")
    ? "BLOCK"
    : findings.length > 0
      ? "WARN"
      : "PASS";

  return {
    terraformVersion: plan?.terraform_version || "unknown",
    verdict,
    counts,
    cost: {
      beforeMonthlyUsd: round2(beforeMonthlyUsd),
      afterMonthlyUsd: round2(afterMonthlyUsd),
      monthlyDeltaUsd,
    },
    findingsCount: findings.length,
    findings,
  };
}

export function toSarif(audit) {
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "terraform-plan-cost-cli",
            version: "1.0.0",
            informationUri: "https://tools.universomaoai.com/tools/terraform-plan-auditor/",
          },
        },
        results: audit.findings.map((f) => ({
          ruleId: f.rule,
          level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
          message: { text: `${f.address}: ${f.detail}` },
        })),
      },
    ],
  };
}

export function formatTerraformReport(audit) {
  const c = audit.counts;
  return [
    `Terraform Plan Blast-Radius & Cost Audit (${audit.verdict})`,
    "=========================================================",
    `Actions         : +${c.create} create, ~${c.update} update, -/+${c.replace} replace, -${c.delete} delete`,
    `Est. monthly    : $${audit.cost.beforeMonthlyUsd.toFixed(2)} USD -> $${audit.cost.afterMonthlyUsd.toFixed(2)} USD (delta ${audit.cost.monthlyDeltaUsd >= 0 ? "+" : ""}$${audit.cost.monthlyDeltaUsd.toFixed(2)} USD)`,
    `Findings        : ${audit.findingsCount}`,
    "",
    ...audit.findings.map((f) => `  [${f.severity.toUpperCase()}] ${f.rule} (${f.address}): ${f.detail}`),
  ].join("\n");
}
