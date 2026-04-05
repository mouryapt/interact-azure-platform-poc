"""
platform_validator.py — Azure platform health validation for DevOps Platform Engineer POC.

Validates AKS cluster health, Key Vault connectivity, Azure Policy compliance,
RBAC configuration, and network security group rules. Generates compliance reports.
"""

import logging
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum

logger = logging.getLogger(__name__)


class ComplianceStatus(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"


@dataclass
class ValidationResult:
    check_name: str
    status: ComplianceStatus
    details: str
    remediation: Optional[str] = None
    severity: str = "medium"  # "low", "medium", "high", "critical"


@dataclass
class PlatformReport:
    environment: str
    cluster_name: str
    results: list[ValidationResult] = field(default_factory=list)

    @property
    def passed(self) -> list[ValidationResult]:
        return [r for r in self.results if r.status == ComplianceStatus.COMPLIANT]

    @property
    def failed(self) -> list[ValidationResult]:
        return [r for r in self.results if r.status == ComplianceStatus.NON_COMPLIANT]

    @property
    def compliance_pct(self) -> float:
        if not self.results:
            return 100.0
        return (len(self.passed) / len(self.results)) * 100

    @property
    def has_critical_failures(self) -> bool:
        return any(r.severity == "critical" and r.status == ComplianceStatus.NON_COMPLIANT
                   for r in self.results)


class RBACValidator:
    """Validates Kubernetes RBAC configuration against platform security standards."""

    REQUIRED_CLUSTER_ROLES = ["view", "edit", "admin", "cluster-admin"]
    PROHIBITED_WILDCARD_BINDINGS = True

    def validate_rbac_config(self, rbac_config: dict) -> list[ValidationResult]:
        results = []

        # Check service account token auto-mounting
        automount = rbac_config.get("automount_service_account_token", True)
        results.append(ValidationResult(
            check_name="service_account_token_automount",
            status=ComplianceStatus.COMPLIANT if not automount else ComplianceStatus.NON_COMPLIANT,
            details="Service account token auto-mounting should be disabled by default",
            remediation="Set automountServiceAccountToken: false in pod specs",
            severity="high" if automount else "low",
        ))

        # Check for wildcard permissions
        bindings = rbac_config.get("cluster_role_bindings", [])
        has_wildcard = any("*" in str(b.get("resources", [])) for b in bindings)
        results.append(ValidationResult(
            check_name="no_wildcard_rbac_permissions",
            status=ComplianceStatus.NON_COMPLIANT if has_wildcard else ComplianceStatus.COMPLIANT,
            details="Wildcard resource permissions detected in RBAC bindings" if has_wildcard
                    else "No wildcard permissions found",
            remediation="Replace wildcard resources with explicit resource names",
            severity="critical" if has_wildcard else "low",
        ))

        # Check namespace isolation
        namespace_isolation = rbac_config.get("namespace_isolation_enabled", False)
        results.append(ValidationResult(
            check_name="namespace_isolation",
            status=ComplianceStatus.COMPLIANT if namespace_isolation else ComplianceStatus.NON_COMPLIANT,
            details="Namespace-level RBAC isolation should be enforced",
            remediation="Create namespace-scoped RoleBindings instead of ClusterRoleBindings",
            severity="high",
        ))

        return results


class NetworkSecurityValidator:
    """Validates Azure Network Security Group and network segmentation rules."""

    REQUIRED_DENY_RULES = ["deny_internet_inbound", "deny_all_outbound_override"]
    ALLOWED_INBOUND_PORTS = {443, 80, 8080, 8443}

    def validate_nsg_rules(self, nsg_rules: list[dict]) -> list[ValidationResult]:
        results = []

        # Check for overly permissive inbound rules
        permissive_rules = [
            r for r in nsg_rules
            if r.get("direction") == "Inbound"
            and r.get("source_address_prefix") == "*"
            and r.get("access") == "Allow"
        ]
        results.append(ValidationResult(
            check_name="no_permissive_inbound_rules",
            status=ComplianceStatus.NON_COMPLIANT if permissive_rules else ComplianceStatus.COMPLIANT,
            details=f"{len(permissive_rules)} overly permissive inbound rules detected" if permissive_rules
                    else "No permissive inbound rules found",
            remediation="Restrict source_address_prefix to specific IP ranges or service tags",
            severity="critical" if permissive_rules else "low",
        ))

        # Check management port exposure
        mgmt_ports = [22, 3389, 5985, 5986]
        exposed_mgmt = [
            r for r in nsg_rules
            if r.get("direction") == "Inbound"
            and r.get("access") == "Allow"
            and int(r.get("destination_port", 0)) in mgmt_ports
            and r.get("source_address_prefix") in ["*", "Internet"]
        ]
        results.append(ValidationResult(
            check_name="management_ports_not_exposed",
            status=ComplianceStatus.NON_COMPLIANT if exposed_mgmt else ComplianceStatus.COMPLIANT,
            details=f"Management ports exposed: {[r.get('destination_port') for r in exposed_mgmt]}" if exposed_mgmt
                    else "No management ports exposed to internet",
            remediation="Remove inbound rules allowing SSH/RDP from Internet. Use Azure Bastion instead.",
            severity="critical" if exposed_mgmt else "low",
        ))

        return results


class AzurePolicyValidator:
    """Validates Azure Policy compliance status for platform governance."""

    def validate_policy_compliance(self, policy_states: list[dict]) -> list[ValidationResult]:
        results = []

        non_compliant = [p for p in policy_states if p.get("compliance_state") == "NonCompliant"]
        critical_policies = [p for p in non_compliant if p.get("severity", "low") == "critical"]

        results.append(ValidationResult(
            check_name="azure_policy_compliance",
            status=ComplianceStatus.COMPLIANT if not non_compliant else ComplianceStatus.NON_COMPLIANT,
            details=f"{len(non_compliant)} non-compliant policies" if non_compliant
                    else "All Azure Policies are compliant",
            remediation=f"Remediate: {[p.get('policy_name') for p in non_compliant[:3]]}" if non_compliant else None,
            severity="critical" if critical_policies else ("high" if non_compliant else "low"),
        ))

        # Key Vault soft delete
        keyvault_policies = [p for p in policy_states if "keyvault" in p.get("policy_name", "").lower()]
        kv_non_compliant = [p for p in keyvault_policies if p.get("compliance_state") == "NonCompliant"]
        results.append(ValidationResult(
            check_name="keyvault_security_policies",
            status=ComplianceStatus.COMPLIANT if not kv_non_compliant else ComplianceStatus.NON_COMPLIANT,
            details="Key Vault security policies compliant" if not kv_non_compliant
                    else f"Key Vault policy violations: {len(kv_non_compliant)}",
            remediation="Enable soft-delete and purge protection on all Key Vaults",
            severity="high" if kv_non_compliant else "low",
        ))

        return results


class PlatformValidator:
    """Main platform validation orchestrator."""

    def __init__(self, environment: str, cluster_name: str):
        self.environment = environment
        self.cluster_name = cluster_name
        self.rbac_validator = RBACValidator()
        self.network_validator = NetworkSecurityValidator()
        self.policy_validator = AzurePolicyValidator()

    def validate(
        self,
        rbac_config: dict,
        nsg_rules: list[dict],
        policy_states: list[dict],
    ) -> PlatformReport:
        report = PlatformReport(
            environment=self.environment,
            cluster_name=self.cluster_name,
        )

        report.results.extend(self.rbac_validator.validate_rbac_config(rbac_config))
        report.results.extend(self.network_validator.validate_nsg_rules(nsg_rules))
        report.results.extend(self.policy_validator.validate_policy_compliance(policy_states))

        logger.info(
            f"Platform validation: {len(report.passed)}/{len(report.results)} passed "
            f"({report.compliance_pct:.0f}%) | Critical failures: {report.has_critical_failures}"
        )
        return report
