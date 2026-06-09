terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
      Security    = "zero-trust"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# --- Organizations SCP (apply in management account) ---
resource "aws_organizations_policy" "zero_trust_scp" {
  count = var.enable_scp ? 1 : 0

  name        = "${var.project_name}-zero-trust-scp"
  description = "Deny insecure actions: public S3 ACLs, unencrypted EBS, root access keys"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyPublicS3ACLs"
        Effect   = "Deny"
        Action   = ["s3:PutBucketPublicAccessBlock", "s3:PutBucketAcl", "s3:PutObjectAcl"]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-acl" = ["private", "bucket-owner-full-control"]
          }
        }
      },
      {
        Sid      = "DenyUnencryptedEBS"
        Effect   = "Deny"
        Action   = ["ec2:RunInstances"]
        Resource = ["arn:${data.aws_partition.current.partition}:ec2:*:*:volume/*"]
        Condition = {
          Bool = { "ec2:Encrypted" = "false" }
        }
      },
      {
        Sid      = "DenyRootAccessKeys"
        Effect   = "Deny"
        Action   = ["iam:CreateAccessKey"]
        Resource = ["arn:${data.aws_partition.current.partition}:iam::*:root"]
      }
    ]
  })
}

resource "aws_organizations_policy_attachment" "zero_trust_scp" {
  count = var.enable_scp ? 1 : 0

  policy_id = aws_organizations_policy.zero_trust_scp[0].id
  target_id = var.organization_root_id
}

# --- GuardDuty ---
resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = {
    Name = "${var.project_name}-guardduty"
  }
}

# --- Security Hub ---
resource "aws_securityhub_account" "main" {
  enable_default_standards = true
  auto_enable_controls     = true
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "aws_foundational" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# --- SNS for security findings ---
resource "aws_sns_topic" "security_alerts" {
  name              = "${var.project_name}-security-alerts"
  kms_master_key_id = var.sns_kms_key_arn
}

resource "aws_sns_topic_subscription" "security_email" {
  count     = length(var.alert_emails)
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_emails[count.index]
}

resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "${var.project_name}-guardduty-findings"
  description = "Route GuardDuty findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [4, 4.0, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8, 4.9, 5, 5.0, 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 6, 6.0, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 7, 7.0, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 8]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "security-alerts"
  arn       = aws_sns_topic.security_alerts.arn
}
