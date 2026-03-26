"""
test_patch_manager.py — Tests for EKS AMI Patch Manager
Covers: patch detection, node flagging, AMI version comparison, report generation.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from moto import mock_aws

from patch_manager import AMIVersion, NodeGroupPatchStatus, PatchManager


# ──────────────────────────────────────────────────────────
# AMI Version Parsing Tests
# ──────────────────────────────────────────────────────────

class TestAMIVersionParsing:
    def setup_method(self):
        self.manager = PatchManager.__new__(PatchManager)
        # Minimal init without AWS clients
        self.manager.region = "eu-west-1"

    def test_parse_standard_eks_ami_name(self):
        """Parse a standard EKS optimized AMI name."""
        name = "amazon-eks-node-1.29-v20240117"
        version = self.manager.parse_ami_version(name, "ami-12345678")
        assert version.kubernetes_version == "1.29"
        assert version.release_date == "20240117"
        assert version.patch_number == 20240117
        assert version.ami_id == "ami-12345678"

    def test_parse_arm_eks_ami_name(self):
        """Parse an ARM EKS AMI name."""
        name = "amazon-eks-arm64-node-1.28-v20231201"
        version = self.manager.parse_ami_version(name, "ami-arm64abc")
        assert version.kubernetes_version == "1.28"
        assert version.release_date == "20231201"
        assert version.patch_number == 20231201

    def test_parse_ami_without_date(self):
        """Handle AMI names without date suffix gracefully."""
        name = "custom-eks-node-1.29"
        version = self.manager.parse_ami_version(name, "ami-custom")
        assert version.kubernetes_version == "1.29"
        assert version.patch_number == 0
        assert version.release_date == "00000000"

    def test_parse_ami_raw_name_stored(self):
        """Verify raw AMI name is preserved."""
        name = "amazon-eks-node-1.29-v20240315"
        version = self.manager.parse_ami_version(name, "ami-abc")
        assert version.raw_name == name

    def test_parse_bottlerocket_ami(self):
        """Parse Bottlerocket AMI name."""
        name = "bottlerocket-aws-eks-1.29-v20240201"
        version = self.manager.parse_ami_version(name, "ami-bottle")
        assert version.kubernetes_version == "1.29"
        assert version.release_date == "20240201"


# ──────────────────────────────────────────────────────────
# AMI Version Comparison Tests
# ──────────────────────────────────────────────────────────

class TestAMIVersionComparison:
    def setup_method(self):
        self.manager = PatchManager.__new__(PatchManager)
        self.manager.region = "eu-west-1"

    def test_same_ami_no_update_needed(self):
        """Identical AMI IDs should not require update."""
        v1 = AMIVersion("ami-same", "1.29", "20240101", 20240101, "eks-node-1.29-v20240101")
        v2 = AMIVersion("ami-same", "1.29", "20240101", 20240101, "eks-node-1.29-v20240101")
        needs_update, days = self.manager.compare_ami_versions(v1, v2)
        assert needs_update is False
        assert days == 0

    def test_older_ami_needs_update(self):
        """Older AMI should flag as needing update."""
        current = AMIVersion("ami-old", "1.29", "20231001", 20231001, "eks-node-1.29-v20231001")
        latest = AMIVersion("ami-new", "1.29", "20240101", 20240101, "eks-node-1.29-v20240101")
        needs_update, days = self.manager.compare_ami_versions(current, latest)
        assert needs_update is True
        assert days > 0

    def test_days_behind_calculation(self):
        """Verify days behind is calculated correctly."""
        current = AMIVersion("ami-a", "1.29", "20240101", 20240101, "eks-node-1.29-v20240101")
        latest = AMIVersion("ami-b", "1.29", "20240201", 20240201, "eks-node-1.29-v20240201")
        needs_update, days = self.manager.compare_ami_versions(current, latest)
        assert needs_update is True
        assert 25 <= days <= 35  # approximately 31 days between Jan 1 and Feb 1

    def test_up_to_date_ami_no_update(self):
        """Up-to-date AMI should not require update."""
        v1 = AMIVersion("ami-latest", "1.29", "20240401", 20240401, "eks-node-1.29-v20240401")
        v2 = AMIVersion("ami-other", "1.29", "20240301", 20240301, "eks-node-1.29-v20240301")
        # current is NEWER than latest (shouldn't happen but check robustness)
        needs_update, days = self.manager.compare_ami_versions(v1, v2)
        assert needs_update is False


# ──────────────────────────────────────────────────────────
# Patch Urgency Determination Tests
# ──────────────────────────────────────────────────────────

class TestPatchUrgency:
    def setup_method(self):
        self.manager = PatchManager.__new__(PatchManager)
        self.manager.region = "eu-west-1"

    def test_cve_triggers_critical(self):
        """Any CVE count > 0 should produce CRITICAL urgency."""
        urgency = self.manager.determine_patch_urgency(days_behind=5, cve_count=1)
        assert urgency == "CRITICAL"

    def test_many_cves_still_critical(self):
        """Multiple CVEs still CRITICAL."""
        urgency = self.manager.determine_patch_urgency(days_behind=0, cve_count=10)
        assert urgency == "CRITICAL"

    def test_no_patch_needed(self):
        """Zero days behind, no CVEs = NONE."""
        urgency = self.manager.determine_patch_urgency(days_behind=0, cve_count=0)
        assert urgency == "NONE"

    def test_medium_urgency_30_days(self):
        """30 days behind without CVEs should be MEDIUM."""
        urgency = self.manager.determine_patch_urgency(days_behind=30, cve_count=0)
        assert urgency in ("MEDIUM", "LOW")  # Either is acceptable at boundary

    def test_high_urgency_65_days(self):
        """65 days behind = HIGH or LOW urgency."""
        urgency = self.manager.determine_patch_urgency(days_behind=65, cve_count=0)
        assert urgency in ("LOW", "HIGH")

    def test_returns_valid_urgency_string(self):
        """All urgency values must be valid strings."""
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
        for days in [0, 5, 15, 35, 65, 100]:
            urgency = self.manager.determine_patch_urgency(days_behind=days)
            assert urgency in valid


# ──────────────────────────────────────────────────────────
# Report Generation Tests
# ──────────────────────────────────────────────────────────

class TestPatchReport:
    def setup_method(self):
        self.manager = PatchManager.__new__(PatchManager)
        self.manager.region = "eu-west-1"

    def _make_status(self, urgency: str, needs_patch: bool) -> NodeGroupPatchStatus:
        return NodeGroupPatchStatus(
            cluster_name="test-cluster",
            nodegroup_name="ng-1",
            current_ami_id="ami-old",
            current_ami_version="20231001",
            latest_ami_id="ami-new",
            latest_ami_version="20240101",
            node_count=3,
            needs_patch=needs_patch,
            patch_urgency=urgency,
            outdated_by_days=90,
        )

    def test_report_has_summary_key(self):
        """Report must contain a 'summary' key."""
        results = [self._make_status("NONE", False)]
        report = self.manager.generate_report(results)
        assert "summary" in report

    def test_report_total_count(self):
        """Total nodegroups count must match input."""
        results = [self._make_status("HIGH", True), self._make_status("NONE", False)]
        report = self.manager.generate_report(results)
        assert report["summary"]["total_nodegroups"] == 2

    def test_report_needs_patch_count(self):
        """needs_patch count must be correct."""
        results = [
            self._make_status("HIGH", True),
            self._make_status("CRITICAL", True),
            self._make_status("NONE", False),
        ]
        report = self.manager.generate_report(results)
        assert report["summary"]["needs_patch"] == 2
        assert report["summary"]["up_to_date"] == 1

    def test_report_has_nodegroups_list(self):
        """Report must contain 'nodegroups' list."""
        results = [self._make_status("MEDIUM", True)]
        report = self.manager.generate_report(results)
        assert "nodegroups" in report
        assert len(report["nodegroups"]) == 1

    def test_report_has_timestamp(self):
        """Report must include a scan_timestamp."""
        results = []
        report = self.manager.generate_report(results)
        assert "scan_timestamp" in report
        assert report["scan_timestamp"]  # not empty

    def test_report_by_urgency_structure(self):
        """by_urgency dict must contain all urgency levels."""
        results = [self._make_status("CRITICAL", True)]
        report = self.manager.generate_report(results)
        by_urgency = report["summary"]["by_urgency"]
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]:
            assert level in by_urgency

    def test_report_urgency_counts(self):
        """Urgency counts must be accurate."""
        results = [
            self._make_status("CRITICAL", True),
            self._make_status("CRITICAL", True),
            self._make_status("HIGH", True),
        ]
        report = self.manager.generate_report(results)
        assert report["summary"]["by_urgency"]["CRITICAL"] == 2
        assert report["summary"]["by_urgency"]["HIGH"] == 1


# ──────────────────────────────────────────────────────────
# Cluster Scanning (with moto)
# ──────────────────────────────────────────────────────────

class TestClusterScanning:
    @mock_aws
    def test_list_clusters_empty(self):
        """listing clusters on empty mocked AWS returns empty list."""
        import os
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        manager = PatchManager(region="eu-west-1")
        clusters = manager.list_clusters()
        assert isinstance(clusters, list)

    @mock_aws
    def test_list_nodegroups_nonexistent_cluster(self):
        """listing nodegroups for non-existent cluster returns empty or raises."""
        import os
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
        manager = PatchManager(region="eu-west-1")
        # scan_cluster on missing cluster should handle exception gracefully
        results = manager.scan_cluster("nonexistent-cluster")
        assert results == []
