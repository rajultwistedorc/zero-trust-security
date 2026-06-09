# Zero Trust Security

Production-ready zero-trust security toolkit covering AWS infrastructure hardening, Kubernetes policy enforcement, runtime threat detection, and automated compliance auditing.

## Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                     Identity & Access (AWS IAM)                   │
│  Least-privilege roles · MFA break-glass · SCP guardrails       │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────┐
│                   Infrastructure Security (Terraform)             │
│  CloudTrail · Config rules · GuardDuty · Security Hub · WAF     │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────┐
│                  Workload Security (Kubernetes)                   │
│  Network policies · OPA Gatekeeper · Kyverno · Pod Security       │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────┐
│                   Runtime Security (Falco)                        │
│  Shell detection · Privilege escalation · Exfiltration alerts     │
└─────────────────────────────────────────────────────────────────┘
```

## Security Layers

| Layer | Components | Purpose |
|-------|-----------|---------|
| **Identity** | IAM policies, SCPs, MFA | Verify every principal before access |
| **Network** | WAF, security groups, K8s NetworkPolicy | Default deny, explicit allow |
| **Workload** | Pod Security Standards, OPA, Kyverno | Enforce secure container posture |
| **Data** | Encryption (EBS, S3, SNS), CloudTrail | Protect data at rest and in transit |
| **Detection** | GuardDuty, Security Hub, Falco | Continuous threat monitoring |
| **Compliance** | AWS Config, CIS checks | Automated benchmark validation |

## Prerequisites

- AWS CLI v2 with appropriate IAM permissions
- Terraform >= 1.5
- kubectl >= 1.28
- Optional: Gatekeeper, Kyverno, Falco installed in cluster

## Quick Start

### 1. Deploy AWS security foundation

```bash
cd terraform
terraform init
terraform plan -var="cloudtrail_bucket_name=your-org-cloudtrail-logs"
terraform apply -var="cloudtrail_bucket_name=your-org-cloudtrail-logs"
```

### 2. Apply Kubernetes policies

```bash
make apply
# Or individually:
kubectl apply -f policies/pod-security.yml
kubectl apply -f kubernetes/network-policies.yml
```

### 3. Run audits

```bash
make audit          # IAM permissions audit
make compliance     # CIS benchmark checks
make report         # Combined security report
```

## Makefile Targets

| Target | Description |
|--------|-------------|
| `audit` | Scan IAM for overprivileged users, stale keys, missing MFA |
| `compliance` | Run CIS AWS Foundations benchmark checks |
| `rotate` | Rotate IAM keys older than 90 days (`DRY_RUN=true` to preview) |
| `scan` | Validate Terraform and Kubernetes manifests |
| `report` | Generate combined markdown security report |

## Credential Rotation

```bash
# Preview rotation for all users
make rotate DRY_RUN=true

# Rotate specific user
make rotate USER=deploy-bot

# Custom age threshold
bash scripts/rotate-credentials.sh --max-age 60 --grace 48
```

## Compliance

The `check-compliance.sh` script validates key CIS AWS Foundations controls:

- Root access key absence (CIS 1.4)
- CloudTrail multi-region + log validation (CIS 2.1, 2.2)
- S3 public access block on trail bucket (CIS 2.3)
- SSH restricted from 0.0.0.0/0 (CIS 4.1)
- GuardDuty, Security Hub, and Config enabled

## CI Pipeline

GitHub Actions validates on every push:

- `terraform fmt`, `validate`, and Checkov IaC scan
- kubectl client dry-run on all manifests
- ShellCheck and bash syntax on scripts
- Makefile `scan` and `report` targets

## Project Structure

```text
terraform/          AWS IAM, CloudTrail, Config, WAF, GuardDuty, Security Hub
kubernetes/         Network policies, OPA Gatekeeper, Falco rules
policies/           Pod Security Standards, Kyverno image policies
scripts/            audit-iam.sh, check-compliance.sh, rotate-credentials.sh
.github/workflows/  CI pipeline
```

## License

MIT
