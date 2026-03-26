terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.20"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.10"
    }
  }
  backend "s3" {
    bucket         = "pulselive-terraform-state"
    key            = "sports-platform/terraform.tfstate"
    region         = "eu-west-1"
    encrypt        = true
    dynamodb_table = "pulselive-terraform-locks"
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project     = "sports-platform"
      Environment = var.environment
      ManagedBy   = "terraform"
      Team        = "platform-engineering"
    }
  }
}

# VPC for the sports platform
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"

  name = "${var.cluster_name}-vpc"
  cidr = var.vpc_cidr

  azs             = var.availability_zones
  private_subnets = var.private_subnet_cidrs
  public_subnets  = var.public_subnet_cidrs

  enable_nat_gateway     = true
  single_nat_gateway     = false
  one_nat_gateway_per_az = true
  enable_dns_hostnames   = true
  enable_dns_support     = true

  public_subnet_tags = {
    "kubernetes.io/role/elb" = 1
  }

  private_subnet_tags = {
    "kubernetes.io/role/internal-elb"             = 1
    "karpenter.sh/discovery"                       = var.cluster_name
  }
}

# EKS cluster with Karpenter
module "eks" {
  source = "./modules/eks"

  cluster_name       = var.cluster_name
  cluster_version    = var.kubernetes_version
  vpc_id             = module.vpc.vpc_id
  private_subnet_ids = module.vpc.private_subnets
  environment        = var.environment
  node_instance_types = var.node_instance_types
  karpenter_version  = var.karpenter_version
}

# MSK Kafka cluster
module "kafka" {
  source = "./modules/kafka"

  cluster_name      = "${var.cluster_name}-kafka"
  kafka_version     = var.kafka_version
  vpc_id            = module.vpc.vpc_id
  subnet_ids        = module.vpc.private_subnets
  instance_type     = var.kafka_instance_type
  number_of_brokers = var.kafka_broker_count
  environment       = var.environment
}

# Observability stack (Prometheus + Grafana + Loki)
module "observability" {
  source = "./modules/observability"

  cluster_name     = var.cluster_name
  environment      = var.environment
  grafana_version  = var.grafana_version
  prometheus_version = var.prometheus_version
  loki_version     = var.loki_version
  storage_bucket   = "pulselive-observability-${var.environment}"
}
