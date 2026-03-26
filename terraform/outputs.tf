output "cluster_name" {
  description = "Name of the EKS cluster"
  value       = module.eks.cluster_name
}

output "cluster_endpoint" {
  description = "EKS cluster API endpoint"
  value       = module.eks.cluster_endpoint
  sensitive   = true
}

output "cluster_certificate_authority_data" {
  description = "Base64 encoded certificate authority data"
  value       = module.eks.cluster_certificate_authority_data
  sensitive   = true
}

output "vpc_id" {
  description = "ID of the VPC"
  value       = module.vpc.vpc_id
}

output "private_subnet_ids" {
  description = "IDs of private subnets"
  value       = module.vpc.private_subnets
}

output "kafka_bootstrap_brokers" {
  description = "MSK Kafka bootstrap broker endpoints"
  value       = module.kafka.bootstrap_brokers_tls
  sensitive   = true
}

output "grafana_endpoint" {
  description = "Grafana dashboard URL"
  value       = module.observability.grafana_endpoint
}

output "prometheus_endpoint" {
  description = "Prometheus endpoint"
  value       = module.observability.prometheus_endpoint
}

output "karpenter_node_role_arn" {
  description = "IAM role ARN for Karpenter nodes"
  value       = module.eks.karpenter_node_role_arn
}
