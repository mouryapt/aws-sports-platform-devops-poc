"""
conftest.py — pytest fixtures with moto AWS mocking for the sports platform POC.
All AWS interactions are mocked — no real credentials needed.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

# Ensure scripts are importable
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

# ──────────────────────────────────────────────────────────
# AWS environment variables for moto (no real credentials)
# ──────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def aws_credentials():
    """Set dummy AWS credentials so moto doesn't complain."""
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
    os.environ.setdefault("AWS_SECURITY_TOKEN", "testing")
    os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
    os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-1")


# ──────────────────────────────────────────────────────────
# Shared moto AWS mock scope
# ──────────────────────────────────────────────────────────

@pytest.fixture
def aws_mock():
    """Start a moto mock_aws context for all AWS services."""
    with mock_aws():
        yield


# ──────────────────────────────────────────────────────────
# EKS / EC2 fixtures
# ──────────────────────────────────────────────────────────

@pytest.fixture
def eks_client(aws_mock):
    return boto3.client("eks", region_name="eu-west-1")


@pytest.fixture
def ec2_client(aws_mock):
    return boto3.client("ec2", region_name="eu-west-1")


@pytest.fixture
def ssm_client(aws_mock):
    return boto3.client("ssm", region_name="eu-west-1")


@pytest.fixture
def iam_client(aws_mock):
    return boto3.client("iam", region_name="eu-west-1")


@pytest.fixture
def eks_cluster(eks_client, iam_client):
    """Create a mock EKS cluster with node groups."""
    # Create IAM role for EKS
    role = iam_client.create_role(
        RoleName="eks-cluster-role",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "eks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]
        }),
    )
    role_arn = role["Role"]["Arn"]

    # Create EKS cluster
    cluster = eks_client.create_cluster(
        name="pulselive-sports-platform",
        version="1.29",
        roleArn=role_arn,
        resourcesVpcConfig={
            "subnetIds": ["subnet-12345678", "subnet-87654321"],
            "securityGroupIds": ["sg-12345678"],
        },
    )

    # Create node group IAM role
    ng_role = iam_client.create_role(
        RoleName="eks-nodegroup-role",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]
        }),
    )

    # Create node group
    eks_client.create_nodegroup(
        clusterName="pulselive-sports-platform",
        nodegroupName="platform-nodes",
        scalingConfig={"minSize": 2, "maxSize": 10, "desiredSize": 3},
        subnets=["subnet-12345678", "subnet-87654321"],
        nodeRole=ng_role["Role"]["Arn"],
        instanceTypes=["m5.xlarge"],
        amiType="AL2_x86_64",
        releaseVersion="1.29.3-20240117",
    )

    return cluster["cluster"]


# ──────────────────────────────────────────────────────────
# ACM Certificate fixtures
# ──────────────────────────────────────────────────────────

@pytest.fixture
def acm_client(aws_mock):
    return boto3.client("acm", region_name="eu-west-1")


@pytest.fixture
def sample_cert(acm_client):
    """Request a mock ACM certificate."""
    response = acm_client.request_certificate(
        DomainName="sports-platform.pulselive.com",
        ValidationMethod="DNS",
        SubjectAlternativeNames=[
            "*.pulselive.com",
            "api.pulselive.com",
            "cdn.pulselive.com",
        ],
        Tags=[
            {"Key": "Project", "Value": "sports-platform"},
            {"Key": "Environment", "Value": "production"},
        ],
    )
    return response["CertificateArn"]


# ──────────────────────────────────────────────────────────
# Secrets Manager fixtures
# ──────────────────────────────────────────────────────────

@pytest.fixture
def secretsmanager_client(aws_mock):
    return boto3.client("secretsmanager", region_name="eu-west-1")


@pytest.fixture
def sample_secrets(secretsmanager_client):
    """Create a set of mock secrets in AWS Secrets Manager."""
    secrets = {}
    secret_defs = [
        ("sports-platform/db/postgres-primary", '{"username": "dbadmin", "password": "MOCK"}'),
        ("sports-platform/api/stripe-webhook", '{"secret": "whsec_MOCK"}'),
        ("sports-platform/auth/jwt-signing-key", '"MOCK_JWT_SECRET_KEY"'),
    ]
    for name, value in secret_defs:
        response = secretsmanager_client.create_secret(
            Name=name,
            SecretString=value,
            Tags=[{"Key": "Project", "Value": "sports-platform"}],
        )
        secrets[name] = response["ARN"]
    return secrets


# ──────────────────────────────────────────────────────────
# Kafka health checker fixture
# ──────────────────────────────────────────────────────────

@pytest.fixture
def kafka_checker():
    """Create a KafkaHealthChecker instance with simulated state."""
    from kafka_health import KafkaHealthChecker
    return KafkaHealthChecker(
        bootstrap_servers=["kafka-0.test:9094", "kafka-1.test:9094", "kafka-2.test:9094"],
        cluster_name="test-kafka-cluster",
        aws_region="eu-west-1",
        use_msk=False,
    )


# ──────────────────────────────────────────────────────────
# Vault auditor fixture
# ──────────────────────────────────────────────────────────

@pytest.fixture
def vault_auditor(aws_mock):
    """Create a VaultSecretsAuditor with mocked AWS."""
    from vault_secrets_audit import VaultSecretsAuditor
    return VaultSecretsAuditor(region="eu-west-1", vault_addr="http://vault-test:8200")


# ──────────────────────────────────────────────────────────
# Patch manager fixture
# ──────────────────────────────────────────────────────────

@pytest.fixture
def patch_manager(aws_mock):
    """Create a PatchManager with mocked AWS."""
    from patch_manager import PatchManager
    return PatchManager(region="eu-west-1")


# ──────────────────────────────────────────────────────────
# Cert rotator fixture
# ──────────────────────────────────────────────────────────

@pytest.fixture
def cert_rotator(aws_mock):
    """Create a CertRotator with mocked AWS."""
    from cert_rotator import CertRotator
    return CertRotator(region="eu-west-1")


# ──────────────────────────────────────────────────────────
# Terraform file paths
# ──────────────────────────────────────────────────────────

@pytest.fixture
def terraform_dir():
    """Return path to terraform directory."""
    return Path(__file__).parent.parent / "terraform"
