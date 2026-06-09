variable "aws_region" {
  description = "AWS region for security services"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project name used in resource naming"
  type        = string
  default     = "zero-trust"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "production"
}

variable "enable_scp" {
  description = "Enable Organizations SCP (requires management account)"
  type        = bool
  default     = false
}

variable "organization_root_id" {
  description = "Organizations root ID for SCP attachment"
  type        = string
  default     = ""
}

variable "alert_emails" {
  description = "Email addresses for security alert subscriptions"
  type        = list(string)
  default     = []
}

variable "sns_kms_key_arn" {
  description = "KMS key ARN for encrypting SNS topics"
  type        = string
  default     = null
}

variable "cloudtrail_bucket_name" {
  description = "S3 bucket name for CloudTrail logs"
  type        = string
}

variable "waf_web_acl_name" {
  description = "Name for the WAF Web ACL"
  type        = string
  default     = "zero-trust-waf"
}
