terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.10"
    }
  }
}

# S3 bucket for Loki log storage
resource "aws_s3_bucket" "loki_storage" {
  bucket = var.storage_bucket

  lifecycle {
    prevent_destroy = false
  }
}

resource "aws_s3_bucket_versioning" "loki_storage" {
  bucket = aws_s3_bucket.loki_storage.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "loki_storage" {
  bucket = aws_s3_bucket.loki_storage.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Prometheus namespace
resource "kubernetes_namespace" "monitoring" {
  metadata {
    name = "monitoring"
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }
}

# kube-prometheus-stack (Prometheus + Grafana + Alertmanager)
resource "helm_release" "kube_prometheus_stack" {
  name       = "kube-prometheus-stack"
  repository = "https://prometheus-community.github.io/helm-charts"
  chart      = "kube-prometheus-stack"
  version    = var.prometheus_version
  namespace  = kubernetes_namespace.monitoring.metadata[0].name

  values = [
    yamlencode({
      prometheus = {
        prometheusSpec = {
          retention           = "15d"
          retentionSize       = "50GB"
          storageSpec = {
            volumeClaimTemplate = {
              spec = {
                storageClassName = "gp3"
                resources = {
                  requests = { storage = "100Gi" }
                }
              }
            }
          }
          additionalScrapeConfigs = [
            {
              job_name        = "sports-platform"
              scrape_interval = "15s"
              kubernetes_sd_configs = [{ role = "pod" }]
            }
          ]
        }
      }
      grafana = {
        enabled      = true
        adminPassword = "changeme-use-vault"
        ingress = {
          enabled          = true
          ingressClassName = "nginx"
          hosts            = ["grafana.${var.cluster_name}.internal"]
        }
        plugins = ["grafana-piechart-panel", "grafana-worldmap-panel"]
      }
      alertmanager = {
        alertmanagerSpec = {
          storage = {
            volumeClaimTemplate = {
              spec = {
                storageClassName = "gp3"
                resources = {
                  requests = { storage = "10Gi" }
                }
              }
            }
          }
        }
      }
    })
  ]

  depends_on = [kubernetes_namespace.monitoring]
}

# Loki stack for log aggregation
resource "helm_release" "loki" {
  name       = "loki"
  repository = "https://grafana.github.io/helm-charts"
  chart      = "loki"
  version    = var.loki_version
  namespace  = kubernetes_namespace.monitoring.metadata[0].name

  values = [
    yamlencode({
      loki = {
        storage = {
          type = "s3"
          s3 = {
            region = "eu-west-1"
            bucketnames = var.storage_bucket
          }
        }
        commonConfig = {
          replication_factor = 3
        }
        schemaConfig = {
          configs = [{
            from   = "2024-01-01"
            store  = "tsdb"
            object_store = "s3"
            schema = "v13"
            index = {
              prefix = "loki_index_"
              period = "24h"
            }
          }]
        }
      }
    })
  ]

  depends_on = [kubernetes_namespace.monitoring]
}

output "grafana_endpoint" {
  value = "https://grafana.${var.cluster_name}.internal"
}

output "prometheus_endpoint" {
  value = "http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090"
}

output "loki_endpoint" {
  value = "http://loki.monitoring.svc.cluster.local:3100"
}

variable "cluster_name" {}
variable "environment" {}
variable "grafana_version" {}
variable "prometheus_version" {}
variable "loki_version" {}
variable "storage_bucket" {}
