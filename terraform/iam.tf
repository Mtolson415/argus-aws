# IAM for:
#   1. the lab-host EC2 instance profile (SSM managed instance + CloudWatch agent + break-glass read)
#   2. the least-privilege oob-operator user (SSM sessions only; optional MFA requirement)
# No access keys or passwords are created by Terraform.

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lab_host" {
  name               = "${var.project}-lab-host"
  description        = "EC2 role for the OOB lab host: SSM managed instance + CloudWatch agent"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json

  tags = {
    Name = "${var.project}-lab-host"
  }
}

resource "aws_iam_role_policy_attachment" "lab_host_ssm" {
  role       = aws_iam_role.lab_host.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "lab_host_cloudwatch" {
  role       = aws_iam_role.lab_host.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/CloudWatchAgentServerPolicy"
}

data "aws_iam_policy_document" "lab_host_inline" {
  statement {
    sid       = "ReadBreakGlassPassword"
    effect    = "Allow"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:${local.partition}:ssm:${local.region}:${local.account_id}:parameter/oob/lab/breakglass-password"]
  }

  statement {
    sid       = "DecryptSecureStringViaSsmOnly"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "lab_host_inline" {
  name   = "${var.project}-lab-host-inline"
  role   = aws_iam_role.lab_host.id
  policy = data.aws_iam_policy_document.lab_host_inline.json
}

# Allow the instance's CloudWatch agent to write to log groups encrypted with the lab CMK.
resource "aws_iam_role_policy" "lab_host_cmk" {
  count = var.enable_kms_cmk ? 1 : 0

  name = "${var.project}-lab-host-cmk"
  role = aws_iam_role.lab_host.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "UseLabCmkForEncryptedLogGroups"
      Effect = "Allow"
      Action = [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:GenerateDataKey*",
        "kms:DescribeKey",
      ]
      Resource = aws_kms_key.lab[0].arn
    }]
  })
}

resource "aws_iam_instance_profile" "lab_host" {
  name = "${var.project}-lab-host"
  role = aws_iam_role.lab_host.name

  tags = {
    Name = "${var.project}-lab-host"
  }
}

# ---------------------------------------------------------------------------
# Operator: shell + port-forwarding sessions to the lab host only.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "operator" {
  statement {
    sid     = "StartSessionsToLabHostOnly"
    effect  = "Allow"
    actions = ["ssm:StartSession"]

    resources = [
      aws_instance.lab_host.arn,
      "arn:${local.partition}:ssm:${local.region}::document/SSM-SessionManagerRunShell",
      "arn:${local.partition}:ssm:${local.region}::document/AWS-StartPortForwardingSession",
    ]
  }

  statement {
    sid       = "ManageOwnSessions"
    effect    = "Allow"
    actions   = ["ssm:TerminateSession", "ssm:ResumeSession"]
    resources = ["arn:${local.partition}:ssm:${local.region}:${local.account_id}:session/*"]
  }

  statement {
    sid       = "ReadSsmSessionMetadata"
    effect    = "Allow"
    actions   = ["ssm:DescribeSessions", "ssm:DescribeInstanceInformation", "ssm:GetConnectionStatus"]
    resources = ["*"]
  }

  statement {
    sid       = "DescribeTargetInstance"
    effect    = "Allow"
    actions   = ["ec2:DescribeInstances"]
    resources = ["*"]
  }

  statement {
    sid       = "DeliverSessionLogsToS3"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/ssm-sessions/*"]
  }

  statement {
    sid       = "ReadCloudTrailAndSessionLogs"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
  }

  statement {
    sid       = "DeliverSessionLogsToCloudWatch"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${aws_cloudwatch_log_group.ssm_sessions.name}:*"]
  }

  statement {
    sid       = "ReadLogsForInvestigation"
    effect    = "Allow"
    actions   = ["logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults", "logs:DescribeLogGroups", "logs:DescribeLogStreams"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadDetectionFindings"
    effect    = "Allow"
    actions   = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:DescribeTable"]
    resources = ["arn:${local.partition}:dynamodb:${local.region}:${local.account_id}:table/${var.project}-findings"]
  }
}

resource "aws_iam_user" "operator" {
  count = local.operator_count

  name = "oob-operator"
  path = "/lab/"

  tags = {
    Name = "oob-operator"
  }
}

# Customer-managed policy (6,144-character limit) instead of an inline user policy
# (2,048-character limit), keeping the operator policy well clear of IAM size limits.
resource "aws_iam_policy" "operator" {
  count = local.operator_count

  name        = "oob-operator-least-privilege"
  description = "Least-privilege operator policy for the OOB lab host"
  policy      = data.aws_iam_policy_document.operator.json
}

resource "aws_iam_user_policy_attachment" "operator" {
  count = local.operator_count

  user       = aws_iam_user.operator[0].name
  policy_arn = aws_iam_policy.operator[0].arn
}

# Explicit deny unless the caller authenticated with MFA. BoolIfExists matches when the
# key is absent, so long-lived access keys or non-MFA console sessions cannot start sessions.
resource "aws_iam_user_policy" "operator_require_mfa" {
  count = local.operator_count * (var.require_operator_mfa ? 1 : 0)

  name = "oob-operator-require-mfa"
  user = aws_iam_user.operator[0].name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyStartSessionWithoutMfa"
      Effect    = "Deny"
      Action    = "ssm:StartSession"
      Resource  = "*"
      Condition = { BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" } }
    }]
  })
}

resource "aws_iam_user_policy" "operator_cmk" {
  count = local.operator_count * (var.enable_kms_cmk ? 1 : 0)

  name = "oob-operator-cmk-session-logging"
  user = aws_iam_user.operator[0].name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "UseLabCmkForEncryptedSessionLogs"
      Effect = "Allow"
      Action = [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:GenerateDataKey*",
        "kms:DescribeKey",
      ]
      Resource = aws_kms_key.lab[0].arn
    }]
  })
}
