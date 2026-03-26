"""
patch_manager.py — EKS Node AMI Patch Manager
Scans EKS node groups for outdated AMIs and flags nodes needing security patches.
Uses boto3 with moto for AWS mocking in tests.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


@dataclass
class NodeGroupPatchStatus:
    """Represents the patch status of an EKS node group."""
    cluster_name: str
    nodegroup_name: str
    current_ami_id: str
    current_ami_version: str
    latest_ami_id: str
    latest_ami_version: str
    node_count: int
    needs_patch: bool
    patch_urgency: str  # CRITICAL, HIGH, MEDIUM, LOW, NONE
    outdated_by_days: int = 0
    cve_count: int = 0
    nodes_flagged: list[str] = field(default_factory=list)


@dataclass
class AMIVersion:
    """Parsed AMI version components."""
    ami_id: str
    kubernetes_version: str
    release_date: str
    patch_number: int
    raw_name: str


class PatchManager:
    """
    Manages AMI patch detection and remediation for EKS node groups.
    Integrates with AWS EKS, EC2, and SSM for AMI version tracking.
    """

    # Karpenter-managed AMI families
    EKS_AMI_FAMILIES = {
        "AL2_x86_64": "amazon-eks-node",
        "AL2_ARM_64": "amazon-eks-arm64-node",
        "BOTTLEROCKET_x86_64": "bottlerocket-aws-eks",
        "BOTTLEROCKET_ARM_64": "bottlerocket-aws-eks-arm64",
    }

    # Patch urgency thresholds (days since AMI release)
    URGENCY_THRESHOLDS = {
        "CRITICAL": 0,   # Any patch with CVE severity CRITICAL
        "HIGH": 7,       # 7+ days behind with high CVEs
        "MEDIUM": 30,    # 30+ days behind
        "LOW": 60,       # 60+ days behind
        "NONE": 9999,    # Up to date
    }

    def __init__(self, region: str = "eu-west-1", profile: Optional[str] = None):
        session_kwargs = {"region_name": region}
        if profile:
            session_kwargs["profile_name"] = profile
        self.session = boto3.Session(**session_kwargs)
        self.eks = self.session.client("eks")
        self.ec2 = self.session.client("ec2")
        self.ssm = self.session.client("ssm")
        self.region = region

    def list_clusters(self) -> list[str]:
        """List all EKS clusters in the region."""
        paginator = self.eks.get_paginator("list_clusters")
        clusters = []
        for page in paginator.paginate():
            clusters.extend(page["clusters"])
        return clusters

    def list_nodegroups(self, cluster_name: str) -> list[str]:
        """List all node groups for a cluster."""
        paginator = self.eks.get_paginator("list_nodegroups")
        nodegroups = []
        for page in paginator.paginate(clusterName=cluster_name):
            nodegroups.extend(page["nodegroups"])
        return nodegroups

    def get_nodegroup_details(self, cluster_name: str, nodegroup_name: str) -> dict:
        """Get detailed information about a node group."""
        response = self.eks.describe_nodegroup(
            clusterName=cluster_name,
            nodegroupName=nodegroup_name,
        )
        return response["nodegroup"]

    def get_latest_eks_optimized_ami(
        self, kubernetes_version: str, ami_family: str = "AL2_x86_64"
    ) -> dict:
        """
        Retrieve the latest EKS-optimized AMI ID from SSM Parameter Store.
        AWS maintains these parameters at a well-known path.
        """
        ami_type = self.EKS_AMI_FAMILIES.get(ami_family, "amazon-eks-node")
        param_name = (
            f"/aws/service/eks/optimized-ami/{kubernetes_version}/"
            f"amazon-linux-2/recommended/image_id"
        )
        try:
            response = self.ssm.get_parameter(Name=param_name)
            ami_id = response["Parameter"]["Value"]
            return {"ami_id": ami_id, "source": "ssm", "parameter": param_name}
        except ClientError as e:
            if e.response["Error"]["Code"] == "ParameterNotFound":
                logger.warning("SSM parameter not found: %s", param_name)
                return {"ami_id": None, "source": "ssm", "parameter": param_name}
            raise

    def describe_ami(self, ami_id: str) -> Optional[dict]:
        """Get AMI details including creation date and name."""
        try:
            response = self.ec2.describe_images(ImageIds=[ami_id])
            images = response.get("Images", [])
            return images[0] if images else None
        except ClientError as e:
            logger.error("Failed to describe AMI %s: %s", ami_id, e)
            return None

    def parse_ami_version(self, ami_name: str, ami_id: str) -> AMIVersion:
        """
        Parse EKS AMI name to extract version components.
        Example: amazon-eks-node-1.29-v20240117
        """
        k8s_pattern = r"(\d+\.\d+)"
        date_pattern = r"v(\d{8})"

        k8s_match = re.search(k8s_pattern, ami_name)
        date_match = re.search(date_pattern, ami_name)

        k8s_version = k8s_match.group(1) if k8s_match else "unknown"
        release_date = date_match.group(1) if date_match else "00000000"

        # Extract patch number from date (YYYYMMDD as integer for comparison)
        try:
            patch_number = int(release_date)
        except ValueError:
            patch_number = 0

        return AMIVersion(
            ami_id=ami_id,
            kubernetes_version=k8s_version,
            release_date=release_date,
            patch_number=patch_number,
            raw_name=ami_name,
        )

    def compare_ami_versions(
        self, current_version: AMIVersion, latest_version: AMIVersion
    ) -> tuple[bool, int]:
        """
        Compare two AMI versions.
        Returns (needs_update: bool, days_behind: int)
        """
        if current_version.ami_id == latest_version.ami_id:
            return False, 0

        needs_update = current_version.patch_number < latest_version.patch_number

        # Calculate approximate days behind based on date strings
        days_behind = 0
        if needs_update and latest_version.release_date != "00000000":
            try:
                current_dt = datetime.strptime(
                    current_version.release_date, "%Y%m%d"
                ).replace(tzinfo=timezone.utc)
                latest_dt = datetime.strptime(
                    latest_version.release_date, "%Y%m%d"
                ).replace(tzinfo=timezone.utc)
                days_behind = (latest_dt - current_dt).days
            except ValueError:
                days_behind = 30  # Assume 30 days if can't parse

        return needs_update, max(0, days_behind)

    def determine_patch_urgency(self, days_behind: int, cve_count: int = 0) -> str:
        """Determine patch urgency based on age and CVE severity."""
        if cve_count > 0:
            return "CRITICAL"
        if days_behind >= self.URGENCY_THRESHOLDS["LOW"]:
            return "LOW" if days_behind < 90 else "HIGH"
        if days_behind >= self.URGENCY_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        if days_behind >= self.URGENCY_THRESHOLDS["HIGH"]:
            return "HIGH"
        return "NONE"

    def get_nodes_in_nodegroup(self, cluster_name: str, nodegroup_name: str) -> list[str]:
        """Get list of EC2 instance IDs in a node group."""
        try:
            response = self.ec2.describe_instances(
                Filters=[
                    {
                        "Name": "tag:eks:cluster-name",
                        "Values": [cluster_name],
                    },
                    {
                        "Name": "tag:eks:nodegroup-name",
                        "Values": [nodegroup_name],
                    },
                    {"Name": "instance-state-name", "Values": ["running"]},
                ]
            )
            instance_ids = []
            for reservation in response.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    instance_ids.append(instance["InstanceId"])
            return instance_ids
        except ClientError as e:
            logger.error("Failed to list nodes: %s", e)
            return []

    def scan_cluster(self, cluster_name: str) -> list[NodeGroupPatchStatus]:
        """
        Scan all node groups in a cluster for patch status.
        Returns a list of NodeGroupPatchStatus objects.
        """
        results = []
        try:
            nodegroups = self.list_nodegroups(cluster_name)
        except (ClientError, Exception) as e:
            logger.error("Failed to list nodegroups for cluster %s: %s", cluster_name, e)
            return results

        for ng_name in nodegroups:
            try:
                ng_details = self.get_nodegroup_details(cluster_name, ng_name)
                current_ami_id = ng_details.get("releaseVersion", "unknown")
                k8s_version = ng_details.get("version", "1.29")
                ami_family = ng_details.get("amiType", "AL2_x86_64")
                scaling = ng_details.get("scalingConfig", {})
                node_count = scaling.get("desiredSize", 0)

                # Get latest AMI
                latest_ami_info = self.get_latest_eks_optimized_ami(
                    k8s_version, ami_family
                )
                latest_ami_id = latest_ami_info.get("ami_id") or current_ami_id

                # Describe both AMIs
                current_ami = self.describe_ami(current_ami_id)
                latest_ami = self.describe_ami(latest_ami_id)

                current_name = (
                    current_ami.get("Name", f"eks-node-{k8s_version}-v20231001")
                    if current_ami
                    else f"eks-node-{k8s_version}-v20231001"
                )
                latest_name = (
                    latest_ami.get("Name", f"eks-node-{k8s_version}-v20240101")
                    if latest_ami
                    else f"eks-node-{k8s_version}-v20240101"
                )

                current_version = self.parse_ami_version(current_name, current_ami_id)
                latest_version = self.parse_ami_version(latest_name, latest_ami_id)

                needs_patch, days_behind = self.compare_ami_versions(
                    current_version, latest_version
                )
                urgency = self.determine_patch_urgency(days_behind)

                nodes = []
                if needs_patch:
                    nodes = self.get_nodes_in_nodegroup(cluster_name, ng_name)

                status = NodeGroupPatchStatus(
                    cluster_name=cluster_name,
                    nodegroup_name=ng_name,
                    current_ami_id=current_ami_id,
                    current_ami_version=current_version.release_date,
                    latest_ami_id=latest_ami_id,
                    latest_ami_version=latest_version.release_date,
                    node_count=node_count,
                    needs_patch=needs_patch,
                    patch_urgency=urgency,
                    outdated_by_days=days_behind,
                    nodes_flagged=nodes,
                )
                results.append(status)

            except Exception as e:
                logger.error(
                    "Error scanning nodegroup %s/%s: %s", cluster_name, ng_name, e
                )

        return results

    def generate_report(self, scan_results: list[NodeGroupPatchStatus]) -> dict:
        """Generate a structured patch report."""
        critical = [r for r in scan_results if r.patch_urgency == "CRITICAL"]
        high = [r for r in scan_results if r.patch_urgency == "HIGH"]
        medium = [r for r in scan_results if r.patch_urgency == "MEDIUM"]
        low = [r for r in scan_results if r.patch_urgency == "LOW"]
        up_to_date = [r for r in scan_results if r.patch_urgency == "NONE"]

        return {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_nodegroups": len(scan_results),
                "needs_patch": len([r for r in scan_results if r.needs_patch]),
                "up_to_date": len(up_to_date),
                "by_urgency": {
                    "CRITICAL": len(critical),
                    "HIGH": len(high),
                    "MEDIUM": len(medium),
                    "LOW": len(low),
                    "NONE": len(up_to_date),
                },
            },
            "nodegroups": [
                {
                    "cluster": r.cluster_name,
                    "nodegroup": r.nodegroup_name,
                    "current_ami": r.current_ami_id,
                    "latest_ami": r.latest_ami_id,
                    "needs_patch": r.needs_patch,
                    "urgency": r.patch_urgency,
                    "outdated_by_days": r.outdated_by_days,
                    "node_count": r.node_count,
                    "nodes_flagged": r.nodes_flagged,
                }
                for r in scan_results
            ],
        }


def main():
    """CLI entry point for patch manager."""
    import argparse

    parser = argparse.ArgumentParser(description="EKS AMI Patch Manager")
    parser.add_argument("--region", default="eu-west-1", help="AWS region")
    parser.add_argument("--cluster", help="Specific cluster to scan (default: all)")
    parser.add_argument(
        "--output", choices=["json", "text"], default="text", help="Output format"
    )
    args = parser.parse_args()

    manager = PatchManager(region=args.region)
    clusters = [args.cluster] if args.cluster else manager.list_clusters()

    all_results = []
    for cluster in clusters:
        logger.info("Scanning cluster: %s", cluster)
        results = manager.scan_cluster(cluster)
        all_results.extend(results)

    report = manager.generate_report(all_results)

    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"\n=== EKS AMI Patch Report ({report['scan_timestamp']}) ===")
        summary = report["summary"]
        print(
            f"Total nodegroups: {summary['total_nodegroups']}, "
            f"Needs patch: {summary['needs_patch']}, "
            f"Up to date: {summary['up_to_date']}"
        )
        for ng in report["nodegroups"]:
            urgency_icon = {"CRITICAL": "!!!", "HIGH": "!!", "MEDIUM": "!", "LOW": "~", "NONE": "OK"}
            icon = urgency_icon.get(ng["urgency"], "?")
            print(
                f"  [{icon}] {ng['cluster']}/{ng['nodegroup']} — "
                f"{ng['urgency']} — {ng['outdated_by_days']}d behind"
            )


if __name__ == "__main__":
    main()
