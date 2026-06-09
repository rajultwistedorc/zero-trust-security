# AWS Config rules for continuous compliance monitoring

resource "aws_config_configuration_recorder" "main" {
  name     = "${var.project_name}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${var.project_name}-delivery"
  s3_bucket_name = aws_s3_bucket.cloudtrail.bucket
  sns_topic_arn  = aws_sns_topic.security_alerts.arn

  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

resource "aws_iam_role" "config" {
  name               = "${var.project_name}-config-role"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

data "aws_iam_policy_document" "config_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

locals {
  managed_rules = {
    s3_bucket_public_read_prohibited = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3_bucket_public_write_prohibited = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    encrypted_volumes                = "ENCRYPTED_VOLUMES"
    root_access_key_check            = "IAM_ROOT_ACCESS_KEY_CHECK"
    mfa_enabled_for_iam_console      = "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS"
    cloudtrail_enabled               = "CLOUD_TRAIL_ENABLED"
    guardduty_enabled                = "GUARDDUTY_ENABLED_CENTRALIZED"
    securityhub_enabled              = "SECURITYHUB_ENABLED"
    restricted_ssh                   = "INCOMING_SSH_DISABLED"
    iam_password_policy              = "IAM_PASSWORD_POLICY"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.managed_rules

  name = "${var.project_name}-${each.key}"
  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder.main]
}

# Custom rule: require S3 bucket encryption
resource "aws_config_config_rule" "s3_encryption" {
  name = "${var.project_name}-s3-bucket-server-side-encryption-enabled"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
  }
  depends_on = [aws_config_configuration_recorder.main]
}

resource "aws_config_remediation_configuration" "encrypt_ebs" {
  config_rule_name = aws_config_config_rule.managed["encrypted_volumes"].name
  target_type      = "SSM_DOCUMENT"
  target_id        = "AWS-EnableEBSEncryption"
  target_version   = "1"

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.config_remediation.arn
  }

  automatic                  = true
  maximum_automatic_attempts = 3
  retry_attempt_seconds      = 60
}

resource "aws_iam_role" "config_remediation" {
  name               = "${var.project_name}-config-remediation"
  assume_role_policy = data.aws_iam_policy_document.config_remediation_assume.json
}

data "aws_iam_policy_document" "config_remediation_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role_policy_attachment" "config_remediation" {
  role       = aws_iam_role.config_remediation.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonSSMAutomationRole"
}
