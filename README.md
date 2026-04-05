# interact-azure-platform-poc

Azure DevOps Platform Engineering POC: Terraform module library for AKS/VNet/Key Vault, Azure DevOps CI/CD with DevSecOps security gates, Prometheus/Grafana observability stack configuration, and SRE-grade incident runbooks for health tech platform operations.

## What This Demonstrates

- **Terraform Module Library**: Reusable AKS, VNet, Key Vault, and Azure Monitor modules with remote state
- **DevSecOps Pipeline**: Azure DevOps CI/CD with Trivy scanning, Azure Policy checks, and security gates
- **Observability Stack**: Prometheus scrape configs, Grafana dashboard JSON, AlertManager routing rules
- **SRE Runbooks**: Incident response procedures for common platform failure scenarios
- **Platform Security**: Key Vault integration, RBAC policies, network segmentation patterns

## Architecture

```
┌─────────────── Azure DevOps Pipelines ──────────────────┐
│  Validate → Plan → Security Gate → Apply → Smoke Test   │
└───────────────────────┬─────────────────────────────────┘
                        │ Terraform
┌───────────────────────▼─────────────────────────────────┐
│                  Azure Platform                          │
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │  AKS Cluster│  │  Key Vault   │  │  Azure Monitor │  │
│  │  (Platform) │  │  (Secrets)   │  │  (Alerts)     │  │
│  └──────┬──────┘  └──────────────┘  └───────────────┘  │
└─────────┼───────────────────────────────────────────────┘
          │
┌─────────▼───────────────────────────────────────────────┐
│            Observability Stack (on AKS)                 │
│  Prometheus → Grafana → AlertManager → PagerDuty        │
└─────────────────────────────────────────────────────────┘
```

## Files

- `terraform_modules/` — Reusable Terraform modules (AKS, VNet, Key Vault, Monitor)
- `platform_validator.py` — Platform health validation: connectivity, RBAC, policy compliance
- `observability_config.py` — Prometheus/Grafana/AlertManager configuration generator
- `sre_runbooks.py` — SRE incident runbook automation and escalation logic
- `tests/` — Unit tests for all components

## Terraform Module Pattern

```hcl
module "aks_platform" {
  source = "./terraform_modules/aks"

  cluster_name        = "healthtech-platform-prod"
  kubernetes_version  = "1.29"
  node_count         = 3
  vm_size            = "Standard_D4s_v3"
  enable_monitoring  = true
  key_vault_id       = module.key_vault.id
}
```

## DevSecOps Gate

```yaml
- stage: SecurityGate
  jobs:
  - job: TrivyScan
    steps:
    - script: trivy image $(IMAGE) --exit-code 1 --severity HIGH,CRITICAL
  - job: PolicyCheck
    steps:
    - script: az policy state list --query "[?complianceState=='NonCompliant']"
```

## Test Coverage

```bash
pytest tests/ -v
# 30+ tests: platform validation, observability config, SRE runbooks
```
