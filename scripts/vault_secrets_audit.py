"""
vault_secrets_audit.py — HashiCorp Vault Secret Rotation Audit
Audits secret rotation status across Vault paths, flags overdue secrets,
and integrates with AWS Secrets Manager for hybrid secret management.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


class SecretRotationStatus(Enum):
    """Secret rotation status categories."""
    COMPLIANT = "COMPLIANT"           # Rotated within policy window
    DUE_SOON = "DUE_SOON"             # Rotation due within 7 days
    OVERDUE = "OVERDUE"               # Past rotation deadline
    NEVER_ROTATED = "NEVER_ROTATED"  # No rotation history
    ROTATION_FAILED = "ROTATION_FAILED"  # Last rotation attempt failed
    EXCLUDED = "EXCLUDED"             # Explicitly excluded from rotation


class SecretSensitivity(Enum):
    """Secret data sensitivity classification."""
    CRITICAL = "CRITICAL"   # DB credentials, signing keys, API master keys
    HIGH = "HIGH"           # Service account tokens, OAuth secrets
    MEDIUM = "MEDIUM"       # Feature flags with secrets, webhook secrets
    LOW = "LOW"             # Non-sensitive config stored as secrets


# Rotation policies by sensitivity (days)
ROTATION_POLICIES = {
    SecretSensitivity.CRITICAL: 30,
    SecretSensitivity.HIGH: 60,
    SecretSensitivity.MEDIUM: 90,
    SecretSensitivity.LOW: 180,
}


@dataclass
class SecretAuditEntry:
    """Audit record for a single secret."""
    secret_path: str
    secret_name: str
    sensitivity: SecretSensitivity
    rotation_status: SecretRotationStatus
    last_rotated: Optional[datetime]
    next_rotation_due: Optional[datetime]
    days_since_rotation: int
    days_until_due: int
    rotation_policy_days: int
    is_overdue: bool
    source: str  # "vault", "aws_secrets_manager"
    metadata: dict = field(default_factory=dict)
    rotation_triggered: bool = False


@dataclass
class VaultAuditReport:
    """Complete Vault secrets audit report."""
    timestamp: datetime
    total_secrets: int
    compliant: int
    due_soon: int
    overdue: int
    never_rotated: int
    rotation_failed: int
    secrets: list[SecretAuditEntry]
    alerts: list[dict] = field(default_factory=list)
    compliance_score: float = 0.0


class VaultSecretsAuditor:
    """
    HashiCorp Vault + AWS Secrets Manager secret rotation auditor.
    Tracks rotation compliance, flags overdue secrets, and triggers
    automated rotation where configured.

    In production, this connects to Vault via the hvac Python client.
    For the POC, secrets are tracked via AWS Secrets Manager (boto3/moto).
    """

    # Sports platform secret paths
    SECRET_PATHS = {
        "sports-platform/db/postgres-primary": SecretSensitivity.CRITICAL,
        "sports-platform/db/postgres-replica": SecretSensitivity.CRITICAL,
        "sports-platform/kafka/sasl-credentials": SecretSensitivity.HIGH,
        "sports-platform/api/stripe-webhook": SecretSensitivity.HIGH,
        "sports-platform/api/opta-sports-feed": SecretSensitivity.HIGH,
        "sports-platform/api/brightcove-media": SecretSensitivity.MEDIUM,
        "sports-platform/auth/jwt-signing-key": SecretSensitivity.CRITICAL,
        "sports-platform/auth/oauth-client-secret": SecretSensitivity.HIGH,
        "sports-platform/monitoring/grafana-admin": SecretSensitivity.MEDIUM,
        "sports-platform/cdn/cloudfront-keypair": SecretSensitivity.HIGH,
        "sports-platform/email/sendgrid-api-key": SecretSensitivity.MEDIUM,
        "sports-platform/storage/s3-presign-key": SecretSensitivity.LOW,
    }

    def __init__(self, region: str = "eu-west-1", vault_addr: str = "http://vault:8200"):
        self.region = region
        self.vault_addr = vault_addr
        self.sm_client = boto3.client("secretsmanager", region_name=region)

    def create_aws_secret(
        self,
        name: str,
        value: str,
        description: str = "",
        tags: Optional[list[dict]] = None,
    ) -> str:
        """Create a secret in AWS Secrets Manager."""
        kwargs = {
            "Name": name,
            "SecretString": value,
            "Description": description,
            "Tags": tags or [],
        }
        try:
            response = self.sm_client.create_secret(**kwargs)
            return response["ARN"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "ResourceExistsException":
                return self.update_aws_secret(name, value)
            raise

    def update_aws_secret(self, name: str, value: str) -> str:
        """Update an existing AWS secret."""
        response = self.sm_client.put_secret_value(
            SecretId=name, SecretString=value
        )
        return response["ARN"]

    def describe_aws_secret(self, secret_id: str) -> dict:
        """Get metadata for an AWS secret."""
        return self.sm_client.describe_secret(SecretId=secret_id)

    def list_aws_secrets(self, prefix: str = "sports-platform") -> list[dict]:
        """List AWS secrets matching a prefix."""
        paginator = self.sm_client.get_paginator("list_secrets")
        secrets = []
        for page in paginator.paginate(
            Filters=[{"Key": "name", "Values": [prefix]}]
        ):
            secrets.extend(page.get("SecretList", []))
        return secrets

    def enable_aws_rotation(
        self,
        secret_id: str,
        rotation_lambda_arn: str,
        rotation_days: int,
    ) -> bool:
        """Enable automatic rotation for an AWS secret."""
        try:
            self.sm_client.rotate_secret(
                SecretId=secret_id,
                RotationLambdaARN=rotation_lambda_arn,
                RotationRules={"AutomaticallyAfterDays": rotation_days},
            )
            return True
        except ClientError as e:
            logger.error("Failed to enable rotation for %s: %s", secret_id, e)
            return False

    def calculate_rotation_status(
        self,
        last_rotated: Optional[datetime],
        rotation_policy_days: int,
        rotation_failed: bool = False,
    ) -> tuple[SecretRotationStatus, int, int]:
        """
        Calculate rotation status and days.
        Returns (status, days_since_rotation, days_until_due)
        """
        if rotation_failed:
            return SecretRotationStatus.ROTATION_FAILED, 0, 0

        if last_rotated is None:
            return SecretRotationStatus.NEVER_ROTATED, 9999, -9999

        now = datetime.now(timezone.utc)
        if last_rotated.tzinfo is None:
            last_rotated = last_rotated.replace(tzinfo=timezone.utc)

        days_since = (now - last_rotated).days
        next_due = last_rotated + timedelta(days=rotation_policy_days)
        days_until_due = (next_due - now).days

        if days_since > rotation_policy_days:
            return SecretRotationStatus.OVERDUE, days_since, days_until_due
        elif days_until_due <= 7:
            return SecretRotationStatus.DUE_SOON, days_since, days_until_due
        return SecretRotationStatus.COMPLIANT, days_since, days_until_due

    def audit_aws_secrets(self) -> list[SecretAuditEntry]:
        """Audit secrets stored in AWS Secrets Manager."""
        entries = []
        try:
            secrets = self.list_aws_secrets()
        except Exception as e:
            logger.warning("Could not list secrets (may be empty): %s", e)
            secrets = []

        for secret in secrets:
            secret_name = secret.get("Name", "")
            sensitivity = self._classify_sensitivity(secret_name)
            policy_days = ROTATION_POLICIES[sensitivity]

            last_rotated = secret.get("LastRotatedDate")
            rotation_failed = secret.get("RotationEnabled") is False

            status, days_since, days_until_due = self.calculate_rotation_status(
                last_rotated, policy_days, rotation_failed
            )

            entry = SecretAuditEntry(
                secret_path=f"aws:secretsmanager:{secret.get('ARN', '')}",
                secret_name=secret_name,
                sensitivity=sensitivity,
                rotation_status=status,
                last_rotated=last_rotated,
                next_rotation_due=(
                    last_rotated + timedelta(days=policy_days)
                    if last_rotated
                    else None
                ),
                days_since_rotation=days_since,
                days_until_due=days_until_due,
                rotation_policy_days=policy_days,
                is_overdue=status == SecretRotationStatus.OVERDUE,
                source="aws_secrets_manager",
                metadata={
                    "arn": secret.get("ARN"),
                    "rotation_enabled": secret.get("RotationEnabled", False),
                    "tags": secret.get("Tags", []),
                },
            )
            entries.append(entry)

        return entries

    def audit_vault_paths(self) -> list[SecretAuditEntry]:
        """
        Audit secrets at configured Vault paths.
        In the POC, this simulates Vault by generating realistic audit entries
        based on the known SECRET_PATHS configuration.
        """
        entries = []
        now = datetime.now(timezone.utc)

        for path, sensitivity in self.SECRET_PATHS.items():
            policy_days = ROTATION_POLICIES[sensitivity]

            # Simulate varying rotation ages
            path_hash = sum(ord(c) for c in path)
            days_ago = (path_hash % 120) + 1
            last_rotated = now - timedelta(days=days_ago)

            rotation_failed = "failed" in path  # Simulate some failures
            status, days_since, days_until_due = self.calculate_rotation_status(
                last_rotated, policy_days, rotation_failed
            )

            secret_name = path.split("/")[-1]
            entry = SecretAuditEntry(
                secret_path=f"vault:{path}",
                secret_name=secret_name,
                sensitivity=sensitivity,
                rotation_status=status,
                last_rotated=last_rotated,
                next_rotation_due=last_rotated + timedelta(days=policy_days),
                days_since_rotation=days_since,
                days_until_due=days_until_due,
                rotation_policy_days=policy_days,
                is_overdue=status == SecretRotationStatus.OVERDUE,
                source="vault",
                metadata={
                    "vault_path": path,
                    "mount": path.split("/")[0],
                    "engine": "kv-v2",
                },
            )
            entries.append(entry)

        return entries

    def _classify_sensitivity(self, secret_name: str) -> SecretSensitivity:
        """Classify secret sensitivity based on name patterns."""
        # HIGH-priority keywords that should NOT escalate to CRITICAL
        # even when paired with generic terms like 'key'
        high_keywords = ["api-key", "api_key", "webhook", "oauth", "sasl", "credential"]
        # Truly CRITICAL: db credentials, signing keys, JWT secrets
        critical_keywords = ["password", "jwt", "signing", "db-", "database", "-key", "_key", "token"]
        medium_keywords = ["config", "grafana", "monitoring"]

        name_lower = secret_name.lower()

        # Check HIGH first so api-key / webhook-secret don't escalate to CRITICAL
        if any(k in name_lower for k in high_keywords):
            return SecretSensitivity.HIGH
        if any(k in name_lower for k in critical_keywords):
            return SecretSensitivity.CRITICAL
        if any(k in name_lower for k in medium_keywords):
            return SecretSensitivity.MEDIUM
        return SecretSensitivity.LOW

    def trigger_rotation(self, entry: SecretAuditEntry) -> bool:
        """Trigger rotation for an overdue or due-soon secret."""
        if entry.source == "aws_secrets_manager":
            try:
                self.sm_client.rotate_secret(SecretId=entry.secret_name)
                entry.rotation_triggered = True
                logger.info("Triggered AWS rotation for: %s", entry.secret_name)
                return True
            except ClientError as e:
                logger.error("Failed to trigger rotation for %s: %s", entry.secret_name, e)
                return False
        else:
            # Vault rotation would be triggered via Vault API
            logger.info(
                "Vault rotation trigger required for: %s (via Vault API)", entry.secret_path
            )
            entry.rotation_triggered = True
            return True

    def run_full_audit(self, auto_rotate: bool = False) -> VaultAuditReport:
        """Run a complete audit of all secrets across Vault and AWS SM."""
        all_entries = []
        all_entries.extend(self.audit_vault_paths())

        try:
            aws_entries = self.audit_aws_secrets()
            all_entries.extend(aws_entries)
        except Exception as e:
            logger.warning("AWS Secrets Manager audit skipped: %s", e)

        alerts = []
        for entry in all_entries:
            if entry.rotation_status in (
                SecretRotationStatus.OVERDUE,
                SecretRotationStatus.NEVER_ROTATED,
            ):
                alerts.append({
                    "type": "SECRET_OVERDUE",
                    "severity": "HIGH" if entry.sensitivity in (
                        SecretSensitivity.CRITICAL, SecretSensitivity.HIGH
                    ) else "MEDIUM",
                    "secret": entry.secret_name,
                    "path": entry.secret_path,
                    "days_since_rotation": entry.days_since_rotation,
                    "policy_days": entry.rotation_policy_days,
                })
                if auto_rotate:
                    self.trigger_rotation(entry)

            elif entry.rotation_status == SecretRotationStatus.DUE_SOON:
                alerts.append({
                    "type": "SECRET_DUE_SOON",
                    "severity": "LOW",
                    "secret": entry.secret_name,
                    "path": entry.secret_path,
                    "days_until_due": entry.days_until_due,
                })

        status_counts = {status: 0 for status in SecretRotationStatus}
        for entry in all_entries:
            status_counts[entry.rotation_status] += 1

        compliant = status_counts[SecretRotationStatus.COMPLIANT]
        total = len(all_entries)
        compliance_score = (compliant / total * 100) if total > 0 else 0.0

        return VaultAuditReport(
            timestamp=datetime.now(timezone.utc),
            total_secrets=total,
            compliant=compliant,
            due_soon=status_counts[SecretRotationStatus.DUE_SOON],
            overdue=status_counts[SecretRotationStatus.OVERDUE],
            never_rotated=status_counts[SecretRotationStatus.NEVER_ROTATED],
            rotation_failed=status_counts[SecretRotationStatus.ROTATION_FAILED],
            secrets=all_entries,
            alerts=alerts,
            compliance_score=compliance_score,
        )

    def export_report(self, report: VaultAuditReport) -> dict:
        """Export audit report as a structured dict."""
        return {
            "timestamp": report.timestamp.isoformat(),
            "compliance_score": round(report.compliance_score, 2),
            "summary": {
                "total": report.total_secrets,
                "compliant": report.compliant,
                "due_soon": report.due_soon,
                "overdue": report.overdue,
                "never_rotated": report.never_rotated,
                "rotation_failed": report.rotation_failed,
            },
            "alerts": report.alerts,
            "secrets": [
                {
                    "name": s.secret_name,
                    "path": s.secret_path,
                    "sensitivity": s.sensitivity.value,
                    "status": s.rotation_status.value,
                    "days_since_rotation": s.days_since_rotation,
                    "days_until_due": s.days_until_due,
                    "is_overdue": s.is_overdue,
                    "rotation_triggered": s.rotation_triggered,
                }
                for s in report.secrets
            ],
        }


def main():
    """CLI entry point for vault secrets auditor."""
    import argparse

    parser = argparse.ArgumentParser(description="Vault Secrets Rotation Auditor")
    parser.add_argument("--region", default="eu-west-1")
    parser.add_argument("--vault-addr", default="http://vault:8200")
    parser.add_argument("--auto-rotate", action="store_true")
    parser.add_argument("--output", choices=["json", "text"], default="text")
    args = parser.parse_args()

    auditor = VaultSecretsAuditor(region=args.region, vault_addr=args.vault_addr)
    report = auditor.run_full_audit(auto_rotate=args.auto_rotate)

    if args.output == "json":
        print(json.dumps(auditor.export_report(report), indent=2))
    else:
        print(f"\n=== Vault Secrets Audit ({report.timestamp.isoformat()}) ===")
        print(f"Compliance Score: {report.compliance_score:.1f}%")
        print(
            f"Total: {report.total_secrets} | Compliant: {report.compliant} | "
            f"Due Soon: {report.due_soon} | Overdue: {report.overdue}"
        )
        if report.alerts:
            print(f"\nAlerts ({len(report.alerts)}):")
            for alert in report.alerts[:10]:
                print(f"  [{alert['severity']}] {alert['type']}: {alert['secret']}")


if __name__ == "__main__":
    main()
