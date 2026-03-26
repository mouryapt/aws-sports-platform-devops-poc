"""
test_terraform_modules.py — Validates Terraform module structure and required fields.
Reads HCL files, checks required resources, variables, and outputs are present.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

# Root of the project
PROJECT_ROOT = Path(__file__).parent.parent
TERRAFORM_DIR = PROJECT_ROOT / "terraform"


# ──────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────

def read_tf(path: Path) -> str:
    """Read a Terraform file and return its contents."""
    assert path.exists(), f"Terraform file not found: {path}"
    return path.read_text(encoding="utf-8")


def assert_contains(content: str, pattern: str, file_path: Path):
    """Assert that content contains a pattern."""
    assert pattern in content, (
        f"Expected '{pattern}' in {file_path.relative_to(PROJECT_ROOT)}"
    )


# ──────────────────────────────────────────────────────────
# Main Terraform Config Tests
# ──────────────────────────────────────────────────────────

class TestMainTerraform:
    def setup_method(self):
        self.main_tf = TERRAFORM_DIR / "main.tf"
        self.content = read_tf(self.main_tf)

    def test_terraform_block_present(self):
        """main.tf must have a terraform{} block."""
        assert_contains(self.content, "terraform {", self.main_tf)

    def test_required_version_specified(self):
        """main.tf must specify required_version."""
        assert_contains(self.content, "required_version", self.main_tf)

    def test_aws_provider_required(self):
        """main.tf must require aws provider."""
        assert_contains(self.content, '"hashicorp/aws"', self.main_tf)

    def test_eks_module_present(self):
        """main.tf must include the EKS module."""
        assert re.search(r'module\s+"eks"', self.content), \
            "Expected module 'eks' in main.tf"

    def test_kafka_module_present(self):
        """main.tf must include the Kafka module."""
        assert re.search(r'module\s+"kafka"', self.content), \
            "Expected module 'kafka' in main.tf"

    def test_observability_module_present(self):
        """main.tf must include the observability module."""
        assert re.search(r'module\s+"observability"', self.content), \
            "Expected module 'observability' in main.tf"

    def test_s3_backend_configured(self):
        """main.tf must use S3 backend for state."""
        assert_contains(self.content, 'backend "s3"', self.main_tf)

    def test_vpc_module_present(self):
        """main.tf must include VPC configuration."""
        assert re.search(r'module\s+"vpc"', self.content), \
            "Expected module 'vpc' in main.tf"

    def test_karpenter_version_variable_used(self):
        """main.tf should reference karpenter_version variable."""
        assert_contains(self.content, "karpenter_version", self.main_tf)


# ──────────────────────────────────────────────────────────
# Variables Tests
# ──────────────────────────────────────────────────────────

class TestVariablesTerraform:
    def setup_method(self):
        self.vars_tf = TERRAFORM_DIR / "variables.tf"
        self.content = read_tf(self.vars_tf)

    def test_aws_region_variable(self):
        """variables.tf must define aws_region."""
        assert re.search(r'variable\s+"aws_region"', self.content)

    def test_environment_variable(self):
        """variables.tf must define environment variable."""
        assert re.search(r'variable\s+"environment"', self.content)

    def test_cluster_name_variable(self):
        """variables.tf must define cluster_name."""
        assert re.search(r'variable\s+"cluster_name"', self.content)

    def test_kubernetes_version_variable(self):
        """variables.tf must define kubernetes_version."""
        assert re.search(r'variable\s+"kubernetes_version"', self.content)

    def test_environment_validation_present(self):
        """Environment variable should have validation block."""
        assert_contains(self.content, "validation", self.vars_tf)

    def test_kafka_variables_present(self):
        """Kafka-related variables must be defined."""
        assert re.search(r'variable\s+"kafka_version"', self.content)
        assert re.search(r'variable\s+"kafka_broker_count"', self.content)

    def test_observability_variables_present(self):
        """Observability variables must be defined."""
        assert re.search(r'variable\s+"grafana_version"', self.content)
        assert re.search(r'variable\s+"prometheus_version"', self.content)
        assert re.search(r'variable\s+"loki_version"', self.content)

    def test_karpenter_version_variable(self):
        """Karpenter version variable must be defined."""
        assert re.search(r'variable\s+"karpenter_version"', self.content)


# ──────────────────────────────────────────────────────────
# Outputs Tests
# ──────────────────────────────────────────────────────────

class TestOutputsTerraform:
    def setup_method(self):
        self.outputs_tf = TERRAFORM_DIR / "outputs.tf"
        self.content = read_tf(self.outputs_tf)

    def test_cluster_name_output(self):
        """outputs.tf must export cluster_name."""
        assert re.search(r'output\s+"cluster_name"', self.content)

    def test_cluster_endpoint_output(self):
        """outputs.tf must export cluster_endpoint (sensitive)."""
        assert re.search(r'output\s+"cluster_endpoint"', self.content)
        assert_contains(self.content, "sensitive", self.outputs_tf)

    def test_vpc_id_output(self):
        """outputs.tf must export vpc_id."""
        assert re.search(r'output\s+"vpc_id"', self.content)

    def test_kafka_bootstrap_output(self):
        """outputs.tf must export kafka_bootstrap_brokers."""
        assert re.search(r'output\s+"kafka_bootstrap_brokers"', self.content)

    def test_grafana_endpoint_output(self):
        """outputs.tf must export grafana_endpoint."""
        assert re.search(r'output\s+"grafana_endpoint"', self.content)


# ──────────────────────────────────────────────────────────
# EKS Module Tests
# ──────────────────────────────────────────────────────────

class TestEKSModule:
    def setup_method(self):
        self.eks_tf = TERRAFORM_DIR / "modules" / "eks" / "main.tf"
        self.content = read_tf(self.eks_tf)

    def test_eks_cluster_resource(self):
        """EKS module must define aws_eks_cluster resource."""
        assert re.search(r'resource\s+"aws_eks_cluster"', self.content)

    def test_kms_encryption_configured(self):
        """EKS cluster must use KMS for secrets encryption."""
        assert_contains(self.content, "encryption_config", self.eks_tf)
        assert_contains(self.content, "aws_kms_key", self.eks_tf)

    def test_karpenter_helm_release(self):
        """EKS module must install Karpenter via Helm."""
        assert re.search(r'resource\s+"helm_release"\s+"karpenter"', self.content)

    def test_cloudwatch_logging_enabled(self):
        """EKS module must enable CloudWatch control plane logging."""
        assert_contains(self.content, "enabled_cluster_log_types", self.eks_tf)
        assert_contains(self.content, "aws_cloudwatch_log_group", self.eks_tf)

    def test_karpenter_node_iam_role(self):
        """EKS module must create Karpenter node IAM role."""
        assert re.search(r'"KarpenterNodeRole', self.content)

    def test_cluster_outputs_defined(self):
        """EKS module must export cluster_name, cluster_endpoint, karpenter ARN."""
        assert re.search(r'output\s+"cluster_name"', self.content)
        assert re.search(r'output\s+"cluster_endpoint"', self.content)
        assert re.search(r'output\s+"karpenter_node_role_arn"', self.content)


# ──────────────────────────────────────────────────────────
# Kafka Module Tests
# ──────────────────────────────────────────────────────────

class TestKafkaModule:
    def setup_method(self):
        self.kafka_tf = TERRAFORM_DIR / "modules" / "kafka" / "main.tf"
        self.content = read_tf(self.kafka_tf)

    def test_msk_cluster_resource(self):
        """Kafka module must define aws_msk_cluster."""
        assert re.search(r'resource\s+"aws_msk_cluster"', self.content)

    def test_tls_encryption_configured(self):
        """MSK must enforce TLS encryption."""
        assert_contains(self.content, "encryption_in_transit", self.kafka_tf)
        assert_contains(self.content, '"TLS"', self.kafka_tf)

    def test_iam_authentication_enabled(self):
        """MSK must enable IAM authentication."""
        assert_contains(self.content, "iam", self.kafka_tf)
        assert_contains(self.content, "client_authentication", self.kafka_tf)

    def test_msk_prometheus_monitoring(self):
        """MSK must enable Prometheus JMX and node exporter."""
        assert_contains(self.content, "open_monitoring", self.kafka_tf)
        assert_contains(self.content, "jmx_exporter", self.kafka_tf)

    def test_kafka_outputs_defined(self):
        """Kafka module must export bootstrap brokers."""
        assert re.search(r'output\s+"bootstrap_brokers_tls"', self.content)


# ──────────────────────────────────────────────────────────
# Observability Module Tests
# ──────────────────────────────────────────────────────────

class TestObservabilityModule:
    def setup_method(self):
        self.obs_tf = TERRAFORM_DIR / "modules" / "observability" / "main.tf"
        self.content = read_tf(self.obs_tf)

    def test_loki_helm_release(self):
        """Observability module must install Loki."""
        assert re.search(r'resource\s+"helm_release"\s+"loki"', self.content)

    def test_prometheus_helm_release(self):
        """Observability module must install kube-prometheus-stack."""
        assert re.search(r'resource\s+"helm_release"\s+"kube_prometheus_stack"', self.content)

    def test_s3_bucket_for_loki(self):
        """Observability module must create S3 bucket for Loki."""
        assert re.search(r'resource\s+"aws_s3_bucket"', self.content)

    def test_s3_encryption_enabled(self):
        """Loki S3 bucket must have server-side encryption."""
        assert_contains(self.content, "server_side_encryption_configuration", self.obs_tf)

    def test_grafana_outputs(self):
        """Observability module must export Grafana and Prometheus endpoints."""
        assert re.search(r'output\s+"grafana_endpoint"', self.content)
        assert re.search(r'output\s+"prometheus_endpoint"', self.content)
        assert re.search(r'output\s+"loki_endpoint"', self.content)


# ──────────────────────────────────────────────────────────
# Observability YAML Config Tests
# ──────────────────────────────────────────────────────────

class TestObservabilityConfigs:
    def test_prometheus_rules_file_exists(self):
        """prometheus_rules.yml must exist."""
        rules_file = PROJECT_ROOT / "observability" / "prometheus_rules.yml"
        assert rules_file.exists()

    def test_prometheus_rules_valid_yaml(self):
        """prometheus_rules.yml must be valid YAML."""
        rules_file = PROJECT_ROOT / "observability" / "prometheus_rules.yml"
        content = rules_file.read_text(encoding="utf-8")
        # Parse all YAML documents
        docs = list(yaml.safe_load_all(content))
        assert len(docs) > 0

    def test_prometheus_rules_has_groups(self):
        """Prometheus rules must have alerting groups."""
        rules_file = PROJECT_ROOT / "observability" / "prometheus_rules.yml"
        content = rules_file.read_text(encoding="utf-8")
        assert "groups:" in content

    def test_prometheus_rules_has_slo_alerts(self):
        """Rules must contain SLO-related alert names."""
        rules_file = PROJECT_ROOT / "observability" / "prometheus_rules.yml"
        content = rules_file.read_text(encoding="utf-8")
        assert "SportsAPI" in content or "sports_platform" in content

    def test_loki_config_file_exists(self):
        """loki_config.yml must exist."""
        loki_file = PROJECT_ROOT / "observability" / "loki_config.yml"
        assert loki_file.exists()

    def test_loki_config_valid_yaml(self):
        """loki_config.yml must be valid YAML."""
        loki_file = PROJECT_ROOT / "observability" / "loki_config.yml"
        content = loki_file.read_text(encoding="utf-8")
        docs = list(yaml.safe_load_all(content))
        assert any(d is not None for d in docs)

    def test_grafana_dashboard_json_exists(self):
        """grafana_dashboard.json must exist."""
        dashboard = PROJECT_ROOT / "observability" / "grafana_dashboard.json"
        assert dashboard.exists()

    def test_grafana_dashboard_valid_json(self):
        """grafana_dashboard.json must be valid JSON."""
        import json
        dashboard = PROJECT_ROOT / "observability" / "grafana_dashboard.json"
        data = json.loads(dashboard.read_text(encoding="utf-8"))
        assert "panels" in data
        assert "title" in data

    def test_argocd_application_yaml_exists(self):
        """argocd/application.yaml must exist."""
        app_yaml = PROJECT_ROOT / "argocd" / "application.yaml"
        assert app_yaml.exists()

    def test_argocd_app_of_apps_yaml_exists(self):
        """argocd/app-of-apps.yaml must exist."""
        aoa = PROJECT_ROOT / "argocd" / "app-of-apps.yaml"
        assert aoa.exists()
