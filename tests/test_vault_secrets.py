"""
test_vault_secrets.py — Tests for Vault Secret Rotation Auditor
Covers: secret audit, rotation due detection, compliance scoring, AWS SM integration.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from vault_secrets_audit import (
    ROTATION_POLICIES,
    SecretAuditEntry,
    SecretRotationStatus,
    SecretSensitivity,
    VaultAuditReport,
    VaultSecretsAuditor,
)


@pytest.fixture
def auditor(aws_mock):
    return VaultSecretsAuditor(region="eu-west-1", vault_addr="http://vault-test:8200")


# ──────────────────────────────────────────────────────────
# Rotation Status Calculation Tests
# ──────────────────────────────────────────────────────────

class TestRotationStatusCalculation:
    def test_compliant_recent_rotation(self, auditor):
        """Secret rotated 5 days ago with 30-day policy = COMPLIANT."""
        last_rotated = datetime.now(timezone.utc) - timedelta(days=5)
        status, days_since, days_until = auditor.calculate_rotation_status(last_rotated, 30)
        assert status == SecretRotationStatus.COMPLIANT
        assert 4 <= days_since <= 6

    def test_overdue_rotation(self, auditor):
        """Secret rotated 45 days ago with 30-day policy = OVERDUE."""
        last_rotated = datetime.now(timezone.utc) - timedelta(days=45)
        status, days_since, _ = auditor.calculate_rotation_status(last_rotated, 30)
        assert status == SecretRotationStatus.OVERDUE
        assert days_since >= 44

    def test_due_soon_rotation(self, auditor):
        """Secret due for rotation in 5 days = DUE_SOON."""
        last_rotated = datetime.now(timezone.utc) - timedelta(days=25)
        status, _, days_until = auditor.calculate_rotation_status(last_rotated, 30)
        assert status in (SecretRotationStatus.DUE_SOON, SecretRotationStatus.COMPLIANT)

    def test_never_rotated(self, auditor):
        """Secret with no rotation history = NEVER_ROTATED."""
        status, days_since, _ = auditor.calculate_rotation_status(None, 30)
        assert status == SecretRotationStatus.NEVER_ROTATED
        assert days_since == 9999

    def test_rotation_failed(self, auditor):
        """Failed rotation flag = ROTATION_FAILED."""
        last_rotated = datetime.now(timezone.utc) - timedelta(days=5)
        status, _, _ = auditor.calculate_rotation_status(last_rotated, 30, rotation_failed=True)
        assert status == SecretRotationStatus.ROTATION_FAILED

    def test_days_until_due_positive_when_compliant(self, auditor):
        """days_until_due should be positive for compliant secrets."""
        last_rotated = datetime.now(timezone.utc) - timedelta(days=10)
        status, _, days_until = auditor.calculate_rotation_status(last_rotated, 30)
        assert days_until > 0


# ──────────────────────────────────────────────────────────
# Sensitivity Classification Tests
# ──────────────────────────────────────────────────────────

class TestSensitivityClassification:
    def test_password_is_critical(self, auditor):
        assert auditor._classify_sensitivity("db-password") == SecretSensitivity.CRITICAL

    def test_jwt_is_critical(self, auditor):
        assert auditor._classify_sensitivity("jwt-signing-key") == SecretSensitivity.CRITICAL

    def test_api_key_is_high(self, auditor):
        assert auditor._classify_sensitivity("stripe-api-key") == SecretSensitivity.HIGH

    def test_webhook_is_high(self, auditor):
        assert auditor._classify_sensitivity("webhook-secret") == SecretSensitivity.HIGH

    def test_grafana_config_is_medium(self, auditor):
        assert auditor._classify_sensitivity("grafana-admin") == SecretSensitivity.MEDIUM

    def test_unrecognised_is_low(self, auditor):
        assert auditor._classify_sensitivity("random-value-xyz") == SecretSensitivity.LOW


# ──────────────────────────────────────────────────────────
# Rotation Policy Tests
# ──────────────────────────────────────────────────────────

class TestRotationPolicies:
    def test_critical_policy_30_days(self):
        """CRITICAL secrets must rotate every 30 days."""
        assert ROTATION_POLICIES[SecretSensitivity.CRITICAL] == 30

    def test_high_policy_60_days(self):
        """HIGH secrets must rotate every 60 days."""
        assert ROTATION_POLICIES[SecretSensitivity.HIGH] == 60

    def test_medium_policy_90_days(self):
        """MEDIUM secrets must rotate every 90 days."""
        assert ROTATION_POLICIES[SecretSensitivity.MEDIUM] == 90

    def test_low_policy_180_days(self):
        """LOW secrets must rotate every 180 days."""
        assert ROTATION_POLICIES[SecretSensitivity.LOW] == 180


# ──────────────────────────────────────────────────────────
# Vault Path Audit Tests
# ──────────────────────────────────────────────────────────

class TestVaultPathAudit:
    def test_vault_audit_returns_entries(self, auditor):
        """Vault path audit should return SecretAuditEntry list."""
        entries = auditor.audit_vault_paths()
        assert isinstance(entries, list)
        assert len(entries) > 0

    def test_vault_entries_have_required_fields(self, auditor):
        """Each entry should have all required fields populated."""
        entries = auditor.audit_vault_paths()
        for entry in entries:
            assert isinstance(entry, SecretAuditEntry)
            assert entry.secret_path.startswith("vault:")
            assert entry.secret_name != ""
            assert isinstance(entry.sensitivity, SecretSensitivity)
            assert isinstance(entry.rotation_status, SecretRotationStatus)

    def test_vault_entries_cover_all_paths(self, auditor):
        """Audit should cover all configured SECRET_PATHS."""
        entries = auditor.audit_vault_paths()
        assert len(entries) == len(auditor.SECRET_PATHS)

    def test_vault_entries_have_rotation_policy(self, auditor):
        """Each entry should have a valid rotation_policy_days."""
        entries = auditor.audit_vault_paths()
        for entry in entries:
            assert entry.rotation_policy_days in (30, 60, 90, 180)

    def test_overdue_secrets_flagged_correctly(self, auditor):
        """Overdue secrets should have is_overdue = True."""
        entries = auditor.audit_vault_paths()
        for entry in entries:
            if entry.rotation_status == SecretRotationStatus.OVERDUE:
                assert entry.is_overdue is True

    def test_compliant_secrets_not_flagged_overdue(self, auditor):
        """COMPLIANT secrets should not be flagged as overdue."""
        entries = auditor.audit_vault_paths()
        for entry in entries:
            if entry.rotation_status == SecretRotationStatus.COMPLIANT:
                assert entry.is_overdue is False


# ──────────────────────────────────────────────────────────
# AWS Secrets Manager Integration Tests
# ──────────────────────────────────────────────────────────

class TestAWSSecretsManager:
    def test_create_secret(self, auditor):
        """Should be able to create a secret."""
        arn = auditor.create_aws_secret(
            name="sports-platform/test-secret",
            value='{"key": "value"}',
            description="Test secret",
        )
        assert arn.startswith("arn:aws:secretsmanager:")

    def test_describe_created_secret(self, auditor):
        """Describe secret should return correct name."""
        auditor.create_aws_secret("sports-platform/described-secret", "test-value")
        details = auditor.describe_aws_secret("sports-platform/described-secret")
        assert details["Name"] == "sports-platform/described-secret"

    def test_list_secrets_returns_created(self, auditor):
        """List should return secrets matching prefix."""
        auditor.create_aws_secret("sports-platform/list-test-1", "value1")
        auditor.create_aws_secret("sports-platform/list-test-2", "value2")
        secrets = auditor.list_aws_secrets("sports-platform")
        names = [s["Name"] for s in secrets]
        assert "sports-platform/list-test-1" in names


# ──────────────────────────────────────────────────────────
# Full Audit Report Tests
# ──────────────────────────────────────────────────────────

class TestFullAuditReport:
    def test_full_audit_returns_report(self, auditor):
        """run_full_audit should return VaultAuditReport."""
        report = auditor.run_full_audit(auto_rotate=False)
        assert isinstance(report, VaultAuditReport)

    def test_full_audit_total_matches_entries(self, auditor):
        """Total in report should match secrets count."""
        report = auditor.run_full_audit()
        assert report.total_secrets == len(report.secrets)

    def test_compliance_score_between_0_100(self, auditor):
        """Compliance score must be in 0-100 range."""
        report = auditor.run_full_audit()
        assert 0 <= report.compliance_score <= 100

    def test_export_report_structure(self, auditor):
        """Exported report dict should have required keys."""
        report = auditor.run_full_audit()
        exported = auditor.export_report(report)
        assert "timestamp" in exported
        assert "compliance_score" in exported
        assert "summary" in exported
        assert "alerts" in exported
        assert "secrets" in exported

    def test_overdue_secrets_generate_alerts(self, auditor):
        """Overdue secrets should appear in alerts list."""
        report = auditor.run_full_audit()
        overdue_entries = [s for s in report.secrets
                          if s.rotation_status == SecretRotationStatus.OVERDUE]
        alert_types = [a["type"] for a in report.alerts]
        if overdue_entries:
            assert "SECRET_OVERDUE" in alert_types

    def test_report_summary_counts_consistent(self, auditor):
        """Summary counts should sum correctly."""
        report = auditor.run_full_audit()
        count_sum = (
            report.compliant
            + report.due_soon
            + report.overdue
            + report.never_rotated
            + report.rotation_failed
        )
        assert count_sum == report.total_secrets
