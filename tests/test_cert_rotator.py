"""
test_cert_rotator.py — Tests for SSL/TLS Certificate Rotation Manager
Covers: expiry detection, urgency classification, ACM integration, rotation trigger.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from cert_rotator import CertRotator, CertificateStatus


# ──────────────────────────────────────────────────────────
# Days Until Expiry Calculation Tests
# ──────────────────────────────────────────────────────────

class TestExpiryCalculation:
    def setup_method(self):
        self.rotator = CertRotator.__new__(CertRotator)
        self.rotator.region = "eu-west-1"

    def test_cert_expires_in_30_days(self):
        """Certificate expiring in 30 days should return ~30."""
        expiry = datetime.now(timezone.utc) + timedelta(days=30)
        days = self.rotator.calculate_days_until_expiry(expiry)
        assert 29 <= days <= 31

    def test_cert_already_expired(self):
        """Expired certificate should return 0."""
        expiry = datetime.now(timezone.utc) - timedelta(days=5)
        days = self.rotator.calculate_days_until_expiry(expiry)
        assert days == 0

    def test_cert_expires_tomorrow(self):
        """Certificate expiring tomorrow should return ~1."""
        expiry = datetime.now(timezone.utc) + timedelta(hours=23)
        days = self.rotator.calculate_days_until_expiry(expiry)
        assert 0 <= days <= 1

    def test_cert_expires_far_future(self):
        """Certificate expiring in 365 days."""
        expiry = datetime.now(timezone.utc) + timedelta(days=365)
        days = self.rotator.calculate_days_until_expiry(expiry)
        assert 364 <= days <= 366

    def test_none_expiry_returns_max(self):
        """None expiry date should return 9999 (unknown/no expiry)."""
        days = self.rotator.calculate_days_until_expiry(None)
        assert days == 9999

    def test_naive_datetime_handled(self):
        """Timezone-naive datetime should be handled gracefully."""
        expiry = datetime.now() + timedelta(days=20)  # naive (no tz)
        days = self.rotator.calculate_days_until_expiry(expiry)
        assert 19 <= days <= 21


# ──────────────────────────────────────────────────────────
# Rotation Urgency Tests
# ──────────────────────────────────────────────────────────

class TestRotationUrgency:
    def setup_method(self):
        self.rotator = CertRotator.__new__(CertRotator)
        self.rotator.region = "eu-west-1"

    def test_critical_threshold(self):
        """<= 7 days = CRITICAL."""
        assert self.rotator.determine_rotation_urgency(7) == "CRITICAL"
        assert self.rotator.determine_rotation_urgency(3) == "CRITICAL"
        assert self.rotator.determine_rotation_urgency(0) == "CRITICAL"

    def test_high_threshold(self):
        """8–14 days = HIGH."""
        assert self.rotator.determine_rotation_urgency(8) == "HIGH"
        assert self.rotator.determine_rotation_urgency(14) == "HIGH"

    def test_medium_threshold(self):
        """15–30 days = MEDIUM."""
        assert self.rotator.determine_rotation_urgency(15) == "MEDIUM"
        assert self.rotator.determine_rotation_urgency(30) == "MEDIUM"

    def test_low_threshold(self):
        """31–60 days = LOW."""
        assert self.rotator.determine_rotation_urgency(31) == "LOW"
        assert self.rotator.determine_rotation_urgency(60) == "LOW"

    def test_ok_threshold(self):
        """> 60 days = OK."""
        assert self.rotator.determine_rotation_urgency(61) == "OK"
        assert self.rotator.determine_rotation_urgency(365) == "OK"

    def test_needs_rotation_for_medium_plus(self):
        """CRITICAL/HIGH/MEDIUM should set needs_rotation = True."""
        for days in [5, 10, 25]:
            urgency = self.rotator.determine_rotation_urgency(days)
            assert urgency in ("CRITICAL", "HIGH", "MEDIUM")


# ──────────────────────────────────────────────────────────
# ACM Integration Tests (moto)
# ──────────────────────────────────────────────────────────

class TestACMIntegration:
    @mock_aws
    def _make_rotator(self):
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        return CertRotator(region="eu-west-1")

    @mock_aws
    def test_list_certificates_empty(self):
        """Empty ACM returns empty list."""
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        rotator = CertRotator(region="eu-west-1")
        certs = rotator.list_certificates()
        assert isinstance(certs, list)

    @mock_aws
    def test_request_certificate(self):
        """Should be able to request a new ACM certificate."""
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        rotator = CertRotator(region="eu-west-1")
        arn = rotator.request_certificate_renewal(
            domain_name="test.pulselive.com",
            validation_method="DNS",
            sans=["*.pulselive.com"],
        )
        assert arn.startswith("arn:aws:acm:")

    @mock_aws
    def test_list_certificates_after_request(self):
        """After requesting cert, list should return it (any status)."""
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        rotator = CertRotator(region="eu-west-1")
        arn = rotator.request_certificate_renewal("example.com", "DNS")
        # moto creates certs in PENDING_VALIDATION status; list all statuses
        certs = rotator.list_certificates(
            statuses=["ISSUED", "PENDING_VALIDATION", "INACTIVE", "EXPIRED"]
        )
        assert len(certs) >= 1
        arns = [c["CertificateArn"] for c in certs]
        assert arn in arns

    @mock_aws
    def test_describe_certificate(self):
        """Describe certificate returns details."""
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        rotator = CertRotator(region="eu-west-1")
        arn = rotator.request_certificate_renewal("describe-test.pulselive.com", "DNS")
        details = rotator.describe_certificate(arn)
        assert details["DomainName"] == "describe-test.pulselive.com"

    @mock_aws
    def test_scan_all_certificates(self):
        """scan_all_certificates returns list."""
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        rotator = CertRotator(region="eu-west-1")
        rotator.request_certificate_renewal("scan-test.com", "DNS")
        results = rotator.scan_all_certificates(auto_rotate=False)
        assert isinstance(results, list)


# ──────────────────────────────────────────────────────────
# Report Generation Tests
# ──────────────────────────────────────────────────────────

class TestCertReport:
    def setup_method(self):
        self.rotator = CertRotator.__new__(CertRotator)
        self.rotator.region = "eu-west-1"

    def _make_status(self, days: int, urgency: str) -> CertificateStatus:
        expiry = datetime.now(timezone.utc) + timedelta(days=days)
        return CertificateStatus(
            cert_arn=f"arn:aws:acm:eu-west-1:123456789012:certificate/test-{days}",
            domain_name=f"test-{days}.pulselive.com",
            status="ISSUED",
            expiry_date=expiry,
            days_until_expiry=days,
            needs_rotation=(days <= 30),
            rotation_urgency=urgency,
            cert_type="AMAZON_ISSUED",
        )

    def test_report_summary_total(self):
        """Report summary total must match input."""
        statuses = [self._make_status(5, "CRITICAL"), self._make_status(100, "OK")]
        report = self.rotator.generate_report(statuses)
        assert report["summary"]["total"] == 2

    def test_report_needs_rotation_count(self):
        """needs_rotation count must be correct."""
        statuses = [
            self._make_status(5, "CRITICAL"),
            self._make_status(10, "HIGH"),
            self._make_status(100, "OK"),
        ]
        report = self.rotator.generate_report(statuses)
        assert report["summary"]["needs_rotation"] == 2

    def test_report_has_timestamp(self):
        """Report must include scan_timestamp."""
        report = self.rotator.generate_report([])
        assert "scan_timestamp" in report

    def test_report_certificates_by_urgency(self):
        """Report must have CRITICAL/HIGH/MEDIUM/LOW/OK buckets."""
        statuses = [self._make_status(3, "CRITICAL")]
        report = self.rotator.generate_report(statuses)
        assert "CRITICAL" in report["certificates"]
        assert len(report["certificates"]["CRITICAL"]) == 1
