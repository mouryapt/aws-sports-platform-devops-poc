terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# MSK (Managed Streaming for Apache Kafka) cluster
resource "aws_msk_cluster" "sports_platform" {
  cluster_name           = var.cluster_name
  kafka_version          = var.kafka_version
  number_of_broker_nodes = var.number_of_brokers

  broker_node_group_info {
    instance_type  = var.instance_type
    client_subnets = var.subnet_ids
    storage_info {
      ebs_storage_info {
        volume_size = 1000
      }
    }
    security_groups = [aws_security_group.msk.id]
  }

  encryption_info {
    encryption_in_transit {
      client_broker = "TLS"
      in_cluster    = true
    }
    encryption_at_rest_kms_key_arn = aws_kms_key.msk.arn
  }

  client_authentication {
    sasl {
      iam   = true
      scram = false
    }
    tls {}
  }

  configuration_info {
    arn      = aws_msk_configuration.sports_platform.arn
    revision = aws_msk_configuration.sports_platform.latest_revision
  }

  open_monitoring {
    prometheus {
      jmx_exporter {
        enabled_in_broker = true
      }
      node_exporter {
        enabled_in_broker = true
      }
    }
  }

  logging_info {
    broker_logs {
      cloudwatch_logs {
        enabled   = true
        log_group = "/aws/msk/${var.cluster_name}"
      }
    }
  }

  tags = {
    Environment = var.environment
    Purpose     = "sports-platform-streaming"
  }
}

# MSK configuration
resource "aws_msk_configuration" "sports_platform" {
  kafka_versions = [var.kafka_version]
  name           = "${var.cluster_name}-config"

  server_properties = <<-PROPERTIES
    auto.create.topics.enable=false
    delete.topic.enable=true
    log.retention.hours=168
    num.partitions=6
    default.replication.factor=3
    min.insync.replicas=2
    compression.type=lz4
    message.max.bytes=10485760
  PROPERTIES
}

# KMS key for MSK encryption
resource "aws_kms_key" "msk" {
  description             = "MSK encryption key for ${var.cluster_name}"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

# Security group for MSK
resource "aws_security_group" "msk" {
  name        = "${var.cluster_name}-msk-sg"
  description = "Security group for MSK cluster"
  vpc_id      = var.vpc_id

  ingress {
    from_port   = 9094
    to_port     = 9094
    protocol    = "tcp"
    description = "Kafka TLS"
    cidr_blocks = ["10.0.0.0/8"]
  }

  ingress {
    from_port   = 9098
    to_port     = 9098
    protocol    = "tcp"
    description = "Kafka SASL/IAM"
    cidr_blocks = ["10.0.0.0/8"]
  }

  ingress {
    from_port   = 11001
    to_port     = 11002
    protocol    = "tcp"
    description = "Prometheus JMX/Node exporter"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# MSK topics for sports events
resource "aws_msk_scram_secret_association" "sports_platform" {
  cluster_arn     = aws_msk_cluster.sports_platform.arn
  secret_arn_list = []
}

output "bootstrap_brokers_tls" {
  value = aws_msk_cluster.sports_platform.bootstrap_brokers_tls
}

output "cluster_arn" {
  value = aws_msk_cluster.sports_platform.arn
}

output "zookeeper_connect_string" {
  value = aws_msk_cluster.sports_platform.zookeeper_connect_string
}

variable "cluster_name" {}
variable "kafka_version" {}
variable "vpc_id" {}
variable "subnet_ids" { type = list(string) }
variable "instance_type" {}
variable "number_of_brokers" { type = number }
variable "environment" {}
