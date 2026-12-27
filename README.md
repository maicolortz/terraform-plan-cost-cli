# terraform-plan-cost-cli

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js (ESM) CLI for offline auditing of Terraform `plan.json` files. Flags stateful resource destruction/replacement, unencrypted RDS storage, AWS IAM `Allow *` wildcards, public `0.0.0.0/0` sensitive security-group ports, estimates monthly USD cost deltas using transparent reference rates, and exports SARIF 2.1.0 for code scanning.

- **Interactive Browser Tool (`$0.00 USD`):** [Terraform Plan & AWS IAM Auditor](https://tools.universomaoai.com/tools/terraform-plan-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/terraform-plan-cost-cli.git
cd terraform-plan-cost-cli
node --test

# Audit bundled Terraform plan.json sample
node bin/cli.mjs --demo

# JSON or SARIF 2.1.0 output
node bin/cli.mjs --demo --json
node bin/cli.mjs --demo --sarif

# Audit a local plan.json export
node bin/cli.mjs --in examples/tfplan-sample.json
```

## Worked Output (`node bin/cli.mjs --demo`)

| Metric | Result | Details |
| :--- | ---: | :--- |
| Verdict | `BLOCK` | Critical stateful and IAM findings detected |
| Actions | `+3 / ~1 / -/+1 / -0` | Create / update / replace / delete |
| Monthly baseline -> after | `$30.57 USD -> $231.23 USD` | Estimated delta: `+$200.66 USD` |
| Findings raised | `4` | `TF_STATEFUL_DESTROY`, `TF_UNENCRYPTED_RDS`, `TF_IAM_ADMIN_WILDCARD`, `TF_PUBLIC_SENSITIVE_PORT` |

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Plan blast-radius checks, IAM/SG security rules, monthly cost delta, SARIF 2.1.0 |
| **Local Browser Tool** | `$0.00 USD` | Client-side Terraform plan inspector and IAM policy checker |
| **Terraform Auditor Offline Pack** | `$39.00 USD` | Standalone HTML auditor, CI policy packs, and AWS PR review runbook |

- Open the browser tool or review the Offline Pack: [https://tools.universomaoai.com/tools/terraform-plan-auditor/](https://tools.universomaoai.com/tools/terraform-plan-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
