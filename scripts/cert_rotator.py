"""
cert_rotator.py — SSL/TLS Certificate Expiry Checker and Rotation Trigger
Monitors ACM certificates for expiry, triggers rotation, and integrates
with HashiCorp Vault for PKI certificate management.
"""

from __future__ import annotations

import json
import logging
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


@dataclass
class CertificateStatus:
    """Represents the status of an SSL/TLS certificate."""
    cert_arn: str
    domain_name: str
    status: str
    expiry_date: Optional[datetime]
    days_until_expiry: int
    needs_rotation: bool
    rotation_urgency: str  # CRITICAL, HIGH, MEDIUM, LOW, OK
    cert_type: str  # ACM_PUBLIC, ACM_PRIVATE, IMPORTED
    in_use_by: list[str] = field(default_factory=list)
    sans: list[str] = field(default_factory=list)
    issuer: str = ""
    rotation_triggered: bool = False
    rotation_method: str = ""


class CertRotator:
    """
    SSL/TLS Certificate Rotation Manager.
    Monitors ACM certificates and triggers renewal before expiry.
    Integrates with Route53 for DNS validation and Vault PKI for private CAs.
    """

    # Days before expiry to trigger rotation
    ROTATION_THRESHOLDS = {
        "CRITICAL": 7,   # < 7 days — immediate action required
        "HIGH": 14,      # < 14 days — urgent
        "MEDIUM": 30,    # < 30 days — schedule rotation
        "LOW": 60,       # < 60 days — plan rotation
        "OK": 9999,      # > 60 days — no action needed
    }

    # ACM auto-renewal eligibility: DNS-validated certs renew automatically
    ACM_AUTO_RENEW_ELIGIBLE_TYPES = {"AMAZON_ISSUED"}

    def __init__(self, region: str = "eu-west-1"):
        self.region = region
        self.acm = boto3.client("acm", region_name=region)
        self.route53 = boto3.client("route53", region_name=region)
        self.ssm = boto3.client("ssm", region_name=region)

    def list_certificates(
        self,
        statuses: Optional[list[str]] = None,
        cert_types: Optional[list[str]] = None,
    ) -> list[dict]:
        """List all ACM certificates with optional filtering."""
        if statuses is None:
            statuses = ["ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT"]

        paginator = self.acm.get_paginator("list_certificates")
        paginate_kwargs: dict = {
            "CertificateStatuses": statuses,
        }
        if cert_types:
            paginate_kwargs["Includes"] = {"keyTypes": cert_types}

        certs = []
        for page in paginator.paginate(**paginate_kwargs):
            certs.extend(page.get("CertificateSummaryList", []))
        return certs

    def describe_certificate(self, cert_arn: str) -> dict:
        """Get detailed certificate information."""
        response = self.acm.describe_certificate(CertificateArn=cert_arn)
        return response["Certificate"]

    def calculate_days_until_expiry(
        self, expiry_date: Optional[datetime]
    ) -> int:
        """Calculate days until certificate expiry."""
        if expiry_date is None:
            return 9999
        now = datetime.now(timezone.utc)
        # Handle timezone-naive datetimes
        if expiry_date.tzinfo is None:
            expiry_date = expiry_date.replace(tzinfo=timezone.utc)
        delta = expiry_date - now
        return max(0, delta.days)

    def determine_rotation_urgency(self, days_until_expiry: int) -> str:
        """Determine rotation urgency based on days until expiry."""
        if days_until_expiry <= self.ROTATION_THRESHOLDS["CRITICAL"]:
            return "CRITICAL"
        elif days_until_expiry <= self.ROTATION_THRESHOLDS["HIGH"]:
            return "HIGH"
        elif days_until_expiry <= self.ROTATION_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        elif days_until_expiry <= self.ROTATION_THRESHOLDS["LOW"]:
            return "LOW"
        return "OK"

    def check_certificate_status(self, cert_arn: str) -> CertificateStatus:
        """Check the status of a single ACM certificate."""
        cert_details = self.describe_certificate(cert_arn)

        domain = cert_details.get("DomainName", "unknown")
        status = cert_details.get("Status", "UNKNOWN")
        expiry_date = cert_details.get("NotAfter")
        cert_type = cert_details.get("Type", "UNKNOWN")
        in_use_by = cert_details.get("InUseBy", [])
        sans = cert_details.get("SubjectAlternativeNames", [])
        issuer = cert_details.get("Issuer", "")

        days_until_expiry = self.calculate_days_until_expiry(expiry_date)
        urgency = self.determine_rotation_urgency(days_until_expiry)
        needs_rotation = urgency in ("CRITICAL", "HIGH", "MEDIUM")

        return CertificateStatus(
            cert_arn=cert_arn,
            domain_name=domain,
            status=status,
            expiry_date=expiry_date,
            days_until_expiry=days_until_expiry,
            needs_rotation=needs_rotation,
            rotation_urgency=urgency,
            cert_type=cert_type,
            in_use_by=in_use_by,
            sans=sans,
            issuer=issuer,
        )

    def request_certificate_renewal(
        self, domain_name: str, validation_method: str = "DNS", sans: Optional[list[str]] = None
    ) -> str:
        """Request a new ACM certificate."""
        request_kwargs = {
            "DomainName": domain_name,
            "ValidationMethod": validation_method,
            "Tags": [
                {"Key": "ManagedBy", "Value": "cert-rotator"},
                {"Key": "CreatedAt", "Value": datetime.now(timezone.utc).isoformat()},
                {"Key": "Project", "Value": "sports-platform"},
            ],
        }
        if sans:
            request_kwargs["SubjectAlternativeNames"] = sans

        response = self.acm.request_certificate(**request_kwargs)
        new_cert_arn = response["CertificateArn"]
        logger.info("Requested new certificate for %s: %s", domain_name, new_cert_arn)
        return new_cert_arn

    def trigger_acm_renewal(self, cert_status: CertificateStatus) -> bool:
        """
        Trigger ACM certificate renewal.
        For DNS-validated certs, ACM handles auto-renewal if eligible.
        For imported or expiring certs, we request a replacement.
        """
        cert_type = cert_status.cert_type

        if cert_type == "AMAZON_ISSUED" and cert_status.days_until_expiry > 7:
            # ACM should auto-renew; check if renewal is pending
            logger.info(
                "Certificate %s is ACM-issued and should auto-renew. "
                "Days until expiry: %d",
                cert_status.cert_arn,
                cert_status.days_until_expiry,
            )
            return True

        # For imported or critically expiring certs, request a new cert
        try:
            new_arn = self.request_certificate_renewal(
                domain_name=cert_status.domain_name,
                validation_method="DNS",
                sans=cert_status.sans if cert_status.sans else None,
            )
            cert_status.rotation_triggered = True
            cert_status.rotation_method = f"new_acm_cert:{new_arn}"
            logger.info(
                "Rotation triggered for %s -> new cert %s",
                cert_status.cert_arn,
                new_arn,
            )
            return True
        except ClientError as e:
            logger.error("Failed to request certificate renewal: %s", e)
            return False

    def scan_all_certificates(
        self, auto_rotate: bool = False
    ) -> list[CertificateStatus]:
        """
        Scan all ACM certificates and optionally trigger rotation for expiring ones.
        """
        certs = self.list_certificates()
        results = []

        for cert_summary in certs:
            cert_arn = cert_summary["CertificateArn"]
            try:
                status = self.check_certificate_status(cert_arn)

                if auto_rotate and status.needs_rotation:
                    self.trigger_acm_renewal(status)

                results.append(status)
                logger.info(
                    "Cert %s (%s): %d days until expiry — %s",
                    status.domain_name,
                    cert_arn[-12:],
                    status.days_until_expiry,
                    status.rotation_urgency,
                )
            except Exception as e:
                logger.error("Error processing certificate %s: %s", cert_arn, e)

        return results

    def check_endpoint_cert(self, hostname: str, port: int = 443) -> dict:
        """
        Check the TLS certificate of a live HTTPS endpoint.
        Returns expiry info and whether rotation is needed.
        """
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    not_after_str = cert.get("notAfter", "")
                    not_after = datetime.strptime(
                        not_after_str, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)
                    days_left = self.calculate_days_until_expiry(not_after)
                    return {
                        "hostname": hostname,
                        "port": port,
                        "expiry_date": not_after.isoformat(),
                        "days_until_expiry": days_left,
                        "urgency": self.determine_rotation_urgency(days_left),
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    }
        except (ssl.SSLError, socket.error, ValueError) as e:
            return {
                "hostname": hostname,
                "port": port,
                "error": str(e),
                "days_until_expiry": 0,
                "urgency": "UNKNOWN",
            }

    def generate_report(self, cert_statuses: list[CertificateStatus]) -> dict:
        """Generate a structured certificate health report."""
        by_urgency = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "OK": []}
        for cs in cert_statuses:
            by_urgency.get(cs.rotation_urgency, by_urgency["OK"]).append(
                {
                    "arn": cs.cert_arn,
                    "domain": cs.domain_name,
                    "days_until_expiry": cs.days_until_expiry,
                    "type": cs.cert_type,
                    "in_use_by_count": len(cs.in_use_by),
                    "rotation_triggered": cs.rotation_triggered,
                }
            )

        return {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total": len(cert_statuses),
                "needs_rotation": len([c for c in cert_statuses if c.needs_rotation]),
                "by_urgency": {k: len(v) for k, v in by_urgency.items()},
            },
            "certificates": by_urgency,
        }

    def import_certificate(
        self,
        certificate: bytes,
        private_key: bytes,
        certificate_chain: Optional[bytes] = None,
        cert_arn: Optional[str] = None,
    ) -> str:
        """Import or re-import an external certificate into ACM."""
        kwargs: dict = {
            "Certificate": certificate,
            "PrivateKey": private_key,
        }
        if certificate_chain:
            kwargs["CertificateChain"] = certificate_chain
        if cert_arn:
            kwargs["CertificateArn"] = cert_arn  # Re-import to existing ARN

        response = self.acm.import_certificate(**kwargs)
        return response["CertificateArn"]


def main():
    """CLI entry point for cert rotator."""
    import argparse

    parser = argparse.ArgumentParser(description="SSL/TLS Certificate Rotation Manager")
    parser.add_argument("--region", default="eu-west-1")
    parser.add_argument("--auto-rotate", action="store_true", help="Auto-trigger rotation")
    parser.add_argument("--output", choices=["json", "text"], default="text")
    args = parser.parse_args()

    rotator = CertRotator(region=args.region)
    statuses = rotator.scan_all_certificates(auto_rotate=args.auto_rotate)
    report = rotator.generate_report(statuses)

    if args.output == "json":
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"\n=== Certificate Rotation Report ({report['scan_timestamp']}) ===")
        s = report["summary"]
        print(f"Total: {s['total']}, Needs rotation: {s['needs_rotation']}")
        for urgency, certs in report["certificates"].items():
            if certs:
                print(f"\n  [{urgency}] {len(certs)} certificate(s):")
                for c in certs:
                    print(f"    - {c['domain']} — {c['days_until_expiry']}d remaining")


if __name__ == "__main__":
    main()
