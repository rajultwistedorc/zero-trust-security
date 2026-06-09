# Least-privilege IAM roles and policies for zero-trust workloads

resource "aws_iam_role" "app_runtime" {
  name               = "${var.project_name}-app-runtime"
  assume_role_policy = data.aws_iam_policy_document.app_runtime_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "app_runtime_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com", "pods.eks.amazonaws.com"]
    }
    actions = ["sts:AssumeRole", "sts:TagSession"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [var.aws_region]
    }
  }
}

resource "aws_iam_policy" "app_runtime" {
  name        = "${var.project_name}-app-runtime-policy"
  description = "Least privilege: read secrets, write app logs only"
  policy      = data.aws_iam_policy_document.app_runtime_permissions.json
}

data "aws_iam_policy_document" "app_runtime_permissions" {
  statement {
    sid    = "ReadAppSecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret"
    ]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:secret:${var.project_name}/*"]
  }

  statement {
    sid    = "WriteAppLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/${var.project_name}/*"]
  }

  statement {
    sid    = "DenyWildcardActions"
    effect = "Deny"
    actions = ["*"]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_iam_role_policy_attachment" "app_runtime" {
  role       = aws_iam_role.app_runtime.name
  policy_arn = aws_iam_policy.app_runtime.arn
}

# Break-glass admin role with MFA requirement
resource "aws_iam_role" "break_glass_admin" {
  name               = "${var.project_name}-break-glass-admin"
  assume_role_policy = data.aws_iam_policy_document.break_glass_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "break_glass_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions = ["sts:AssumeRole"]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
}

resource "aws_iam_role_policy_attachment" "break_glass_readonly" {
  role       = aws_iam_role.break_glass_admin.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# CI/CD deploy role — scoped to ECR and EKS
resource "aws_iam_role" "cicd_deploy" {
  name               = "${var.project_name}-cicd-deploy"
  assume_role_policy = data.aws_iam_policy_document.cicd_assume.json
}

data "aws_iam_policy_document" "cicd_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"]
    }
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.project_name}/*:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_policy" "cicd_deploy" {
  name   = "${var.project_name}-cicd-deploy-policy"
  policy = data.aws_iam_policy_document.cicd_deploy_permissions.json
}

data "aws_iam_policy_document" "cicd_deploy_permissions" {
  statement {
    sid    = "ECRPushPull"
    effect = "Allow"
    actions = [
      "ecr:GetAuthorizationToken",
      "ecr:BatchCheckLayerAvailability",
      "ecr:PutImage",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "EKSDeploy"
    effect = "Allow"
    actions = [
      "eks:DescribeCluster",
      "eks:ListClusters"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy_attachment" "cicd_deploy" {
  role       = aws_iam_role.cicd_deploy.name
  policy_arn = aws_iam_policy.cicd_deploy.arn
}

# Password policy enforcement
resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 16
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}
