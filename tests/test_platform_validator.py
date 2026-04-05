"""Tests for platform_validator.py — Azure platform security validation."""

import pytest
from platform_validator import (
    PlatformValidator, RBACValidator, NetworkSecurityValidator,
    AzurePolicyValidator, ComplianceStatus, PlatformReport
)


@pytest.fixture
def validator():
    return PlatformValidator("production", "healthtech-platform-prod")


@pytest.fixture
def secure_rbac_config():
    return {
        "automount_service_account_token": False,
        "cluster_role_bindings": [
            {"name": "viewer-binding", "resources": ["pods", "services"], "verbs": ["get", "list"]},
        ],
        "namespace_isolation_enabled": True,
    }


@pytest.fixture
def insecure_rbac_config():
    return {
        "automount_service_account_token": True,
        "cluster_role_bindings": [
            {"name": "admin-binding", "resources": ["*"], "verbs": ["*"]},
        ],
        "namespace_isolation_enabled": False,
    }


@pytest.fixture
def secure_nsg_rules():
    return [
        {"direction": "Inbound", "access": "Allow", "source_address_prefix": "10.0.0.0/8",
         "destination_port": 443, "priority": 100},
        {"direction": "Outbound", "access": "Deny", "source_address_prefix": "*",
         "destination_port": "*", "priority": 4096},
    ]


@pytest.fixture
def insecure_nsg_rules():
    return [
        {"direction": "Inbound", "access": "Allow", "source_address_prefix": "*",
         "destination_port": 22, "priority": 100},
        {"direction": "Inbound", "access": "Allow", "source_address_prefix": "Internet",
         "destination_port": 3389, "priority": 200},
    ]


@pytest.fixture
def compliant_policies():
    return [
        {"policy_name": "keyvault-soft-delete", "compliance_state": "Compliant", "severity": "high"},
        {"policy_name": "aks-rbac-enabled", "compliance_state": "Compliant", "severity": "high"},
    ]


@pytest.fixture
def non_compliant_policies():
    return [
        {"policy_name": "keyvault-purge-protection", "compliance_state": "NonCompliant", "severity": "critical"},
        {"policy_name": "aks-private-cluster", "compliance_state": "NonCompliant", "severity": "high"},
    ]


class TestRBACValidator:
    def test_secure_config_passes(self, secure_rbac_config):
        v = RBACValidator()
        results = v.validate_rbac_config(secure_rbac_config)
        compliant = [r for r in results if r.status == ComplianceStatus.COMPLIANT]
        assert len(compliant) == len(results)

    def test_automount_detected(self, insecure_rbac_config):
        v = RBACValidator()
        results = v.validate_rbac_config(insecure_rbac_config)
        automount_check = next(r for r in results if r.check_name == "service_account_token_automount")
        assert automount_check.status == ComplianceStatus.NON_COMPLIANT

    def test_wildcard_permissions_detected(self, insecure_rbac_config):
        v = RBACValidator()
        results = v.validate_rbac_config(insecure_rbac_config)
        wildcard_check = next(r for r in results if r.check_name == "no_wildcard_rbac_permissions")
        assert wildcard_check.status == ComplianceStatus.NON_COMPLIANT
        assert wildcard_check.severity == "critical"

    def test_namespace_isolation_required(self, insecure_rbac_config):
        v = RBACValidator()
        results = v.validate_rbac_config(insecure_rbac_config)
        ns_check = next(r for r in results if r.check_name == "namespace_isolation")
        assert ns_check.status == ComplianceStatus.NON_COMPLIANT


class TestNetworkSecurityValidator:
    def test_secure_rules_pass(self, secure_nsg_rules):
        v = NetworkSecurityValidator()
        results = v.validate_nsg_rules(secure_nsg_rules)
        permissive_check = next(r for r in results if r.check_name == "no_permissive_inbound_rules")
        assert permissive_check.status == ComplianceStatus.COMPLIANT

    def test_ssh_exposure_detected(self, insecure_nsg_rules):
        v = NetworkSecurityValidator()
        results = v.validate_nsg_rules(insecure_nsg_rules)
        mgmt_check = next(r for r in results if r.check_name == "management_ports_not_exposed")
        assert mgmt_check.status == ComplianceStatus.NON_COMPLIANT
        assert mgmt_check.severity == "critical"

    def test_empty_rules_compliant(self):
        v = NetworkSecurityValidator()
        results = v.validate_nsg_rules([])
        assert all(r.status == ComplianceStatus.COMPLIANT for r in results)


class TestAzurePolicyValidator:
    def test_compliant_policies_pass(self, compliant_policies):
        v = AzurePolicyValidator()
        results = v.validate_policy_compliance(compliant_policies)
        policy_check = next(r for r in results if r.check_name == "azure_policy_compliance")
        assert policy_check.status == ComplianceStatus.COMPLIANT

    def test_non_compliant_policies_fail(self, non_compliant_policies):
        v = AzurePolicyValidator()
        results = v.validate_policy_compliance(non_compliant_policies)
        policy_check = next(r for r in results if r.check_name == "azure_policy_compliance")
        assert policy_check.status == ComplianceStatus.NON_COMPLIANT


class TestPlatformValidator:
    def test_fully_secure_platform_high_compliance(
        self, validator, secure_rbac_config, secure_nsg_rules, compliant_policies
    ):
        report = validator.validate(secure_rbac_config, secure_nsg_rules, compliant_policies)
        assert report.compliance_pct > 80.0

    def test_insecure_platform_has_failures(
        self, validator, insecure_rbac_config, insecure_nsg_rules, non_compliant_policies
    ):
        report = validator.validate(insecure_rbac_config, insecure_nsg_rules, non_compliant_policies)
        assert len(report.failed) > 0

    def test_critical_failure_detected(
        self, validator, insecure_rbac_config, insecure_nsg_rules, non_compliant_policies
    ):
        report = validator.validate(insecure_rbac_config, insecure_nsg_rules, non_compliant_policies)
        assert report.has_critical_failures is True

    def test_report_contains_all_checks(
        self, validator, secure_rbac_config, secure_nsg_rules, compliant_policies
    ):
        report = validator.validate(secure_rbac_config, secure_nsg_rules, compliant_policies)
        assert len(report.results) >= 7  # RBAC(3) + NSG(2) + Policy(2)

    def test_environment_recorded(self, validator, secure_rbac_config, secure_nsg_rules, compliant_policies):
        report = validator.validate(secure_rbac_config, secure_nsg_rules, compliant_policies)
        assert report.environment == "production"
        assert report.cluster_name == "healthtech-platform-prod"

    def test_remediation_provided_for_failures(
        self, validator, insecure_rbac_config, insecure_nsg_rules, non_compliant_policies
    ):
        report = validator.validate(insecure_rbac_config, insecure_nsg_rules, non_compliant_policies)
        for failure in report.failed:
            assert failure.remediation is not None
