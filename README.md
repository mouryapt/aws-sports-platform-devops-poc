# aws-sports-platform-devops-poc

A Python-based proof-of-concept DevOps toolkit simulating the platform engineering infrastructure for a sports streaming platform. Built to demonstrate expertise in the exact technology stack required by Pulselive's Senior DevOps Engineer role.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                     Pulselive Sports Platform                    │
├─────────────────┬──────────────────┬────────────────────────────┤
│   AWS EKS       │   Apache Kafka   │   Observability Stack      │
│   + Karpenter   │   (MSK)          │   Prometheus + Grafana     │
│   (autoscaling) │                  │   + Loki (LGTM)            │
├─────────────────┴──────────────────┴────────────────────────────┤
│   HashiCorp Vault     │    GitOps (ArgoCD)    │  GitLab CI/CD   │
│   Secrets Management  │    App-of-Apps        │  + GitHub Actions│
├───────────────────────┴───────────────────────┴─────────────────┤
│           Terraform IaC (EKS + MSK + VPC + Observability)       │
└─────────────────────────────────────────────────────────────────┘
```

## Technology Stack Demonstrated

| Area | Technologies |
|------|-------------|
| Compute | AWS EKS 1.29, Karpenter v0.33 node autoscaling |
| Messaging | Apache Kafka (AWS MSK), SASL/IAM auth, TLS |
| Observability | Prometheus, Grafana, Loki (LGTM stack), SLO alerting |
| Secrets | HashiCorp Vault, AWS Secrets Manager, ACM |
| GitOps | ArgoCD Application CRDs, App-of-Apps pattern |
| IaC | Terraform (modular: EKS, Kafka, Observability) |
| CI/CD | GitLab CI, GitHub Actions, SonarQube, Trivy |
| Security | AWS IAM, KMS encryption, WAF-ready, TLS rotation |
| Languages | Python 3.11, Bash, HCL (Terraform) |

## Project Structure

```
aws-sports-platform-devops-poc/
├── terraform/                    # IaC modules
│   ├── main.tf                   # Root module (EKS + Kafka + Observability + VPC)
│   ├── variables.tf              # Input variables with validation
│   ├── outputs.tf                # Sensitive outputs (endpoints, ARNs)
│   └── modules/
│       ├── eks/main.tf           # EKS cluster + Karpenter + KMS encryption
│       ├── kafka/main.tf         # MSK cluster + TLS/IAM auth + Prometheus metrics
│       └── observability/main.tf # Prometheus + Grafana + Loki (S3 backend)
├── argocd/
│   ├── application.yaml          # ArgoCD Application CR for sports-platform
│   └── app-of-apps.yaml          # App-of-Apps pattern (Vault, Kafka, Observability)
├── scripts/
│   ├── patch_manager.py          # EKS AMI patch scanner (boto3 + moto)
│   ├── cert_rotator.py           # ACM cert expiry checker + rotation trigger
│   ├── kafka_health.py           # Kafka broker health + consumer lag monitoring
│   └── vault_secrets_audit.py   # Vault/SM secret rotation compliance audit
├── observability/
│   ├── prometheus_rules.yml      # SLO alerting rules (P99 latency, error rate, EKS CPU)
│   ├── grafana_dashboard.json    # Sports platform SLO Grafana dashboard
│   └── loki_config.yml           # Loki log aggregation config (S3 backend, retention)
├── tests/
│   ├── conftest.py               # pytest fixtures with moto AWS mocking
│   ├── test_patch_manager.py     # AMI patch detection tests
│   ├── test_cert_rotator.py      # Certificate rotation tests
│   ├── test_kafka_health.py      # Kafka health check tests
│   ├── test_vault_secrets.py     # Secret audit tests
│   └── test_terraform_modules.py # Terraform config validation tests
├── .gitlab-ci.yml                # GitLab CI (lint→test→sonarqube→build→argocd deploy)
├── .github/workflows/ci.yml      # GitHub Actions equivalent
├── requirements.txt
└── .gitignore
```

## Setup

### Prerequisites

- Python 3.9+
- No real AWS credentials needed (moto mocks all AWS services)

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Run Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ -v --cov=scripts --cov-report=term-missing

# Run a specific test file
python -m pytest tests/test_kafka_health.py -v
```

## Key Scripts

### Patch Manager

Scans EKS node groups for outdated AMIs and flags nodes needing security patches.

```bash
python scripts/patch_manager.py --region eu-west-1 --output json
```

**Features:**
- Parses EKS AMI version names to extract release dates
- Compares current vs. latest AMI via SSM Parameter Store
- Determines patch urgency: CRITICAL / HIGH / MEDIUM / LOW / NONE
- Generates structured JSON reports

### Certificate Rotator

Monitors ACM certificates for expiry and triggers rotation before the deadline.

```bash
python scripts/cert_rotator.py --region eu-west-1 --auto-rotate
```

**Features:**
- Lists all ACM certificates with expiry dates
- Urgency thresholds: CRITICAL (<7d), HIGH (<14d), MEDIUM (<30d), LOW (<60d)
- Auto-triggers ACM renewal requests
- Supports both ACM-issued and imported certificates

### Kafka Health Checker

Monitors Kafka broker health, consumer group lag, and topic health for the sports platform.

```bash
python scripts/kafka_health.py \
  --bootstrap-servers "broker-0:9094,broker-1:9094,broker-2:9094" \
  --output json
```

**Features:**
- Checks all 3 broker states (ACTIVE/OFFLINE/RECOVERING)
- Monitors consumer lag per topic/partition with sport-specific thresholds
  - `sports.events.live`: warning at 100 messages, critical at 500
  - `sports.scores.updates`: warning at 200, critical at 1000
- Calculates overall cluster health score (0-100)
- Simulates broker failure/recovery for testing

### Vault Secrets Auditor

Audits secret rotation compliance across HashiCorp Vault and AWS Secrets Manager.

```bash
python scripts/vault_secrets_audit.py --auto-rotate --output json
```

**Features:**
- Tracks 12 sports platform secrets (DB credentials, API keys, JWT signing keys)
- Enforces rotation policies by sensitivity: CRITICAL=30d, HIGH=60d, MEDIUM=90d, LOW=180d
- Flags OVERDUE / DUE_SOON / NEVER_ROTATED secrets
- Calculates compliance score as % of compliant secrets

## Terraform Modules

### EKS Module (`terraform/modules/eks/`)

- EKS 1.29 cluster with private endpoint + CloudWatch logging
- KMS encryption for Kubernetes secrets
- Karpenter installed via Helm with IRSA role
- Karpenter node IAM role with SSM access (for patch management)

### Kafka Module (`terraform/modules/kafka/`)

- AWS MSK cluster with TLS-only client-broker encryption
- SASL/IAM authentication
- Prometheus JMX + Node exporter enabled
- MSK configuration: `min.insync.replicas=2`, `replication.factor=3`

### Observability Module (`terraform/modules/observability/`)

- `kube-prometheus-stack` (Prometheus + Grafana + Alertmanager) via Helm
- Loki with S3 backend for long-term log storage
- Prometheus retention: 15 days, 50GB cap
- Audit log retention: 90 days (via Loki stream retention)

## CI/CD Pipeline

The `.gitlab-ci.yml` implements:

1. **lint** — flake8, black, isort (Python); `terraform fmt` (IaC); yamllint
2. **test** — pytest with JUnit XML + coverage report
3. **security-scan** — SonarQube quality gate + Trivy container scan + Safety/Bandit
4. **build** — Docker image build + push to registry with BuildKit cache
5. **deploy-staging** — ArgoCD sync to staging with health wait
6. **deploy-production** — Manual gate, ArgoCD sync to production

## SLO Definitions

| SLO | Target | Alert Threshold |
|-----|--------|-----------------|
| API Availability | 99.9% (30-day) | Error rate > 0.1% for 5m |
| API P99 Latency | < 500ms | P99 > 500ms for 5m |
| API P95 Latency | < 300ms | P95 > 300ms for 10m |
| Kafka Consumer Lag (live events) | < 100 messages | Warning at 100, Critical at 500 |
| EKS Node CPU | < 85% | Warning at 85% for 10m |
| Certificate Expiry | > 30 days | Warning at 14d, Critical at 7d |

## Author

**Mourya Padmanabhuni** — Senior DevOps Engineer
GitHub: [mouryapt](https://github.com/mouryapt)
LinkedIn: [mourya-padmanabhuni](https://www.linkedin.com/in/mourya-padmanabhuni/)
