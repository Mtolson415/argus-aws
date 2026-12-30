# Optional customer-managed key (~$1/month) for the CloudWatch log groups used by
# Session Manager logging and the lab-host log shipping. Set enable_kms_cmk = false
# for a strict $0 deployment (log groups then use the AWS-owned logs key).

data "aws_iam_policy_document" "kms" {
  count = var.enable_kms_cmk ? 1 : 0

  statement {
    sid    = "AccountRootFullAccess"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "CloudWatchLogsEncryptionForLabLogGroups"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/aws/oob/*"]
    }
  }
}

resource "aws_kms_key" "lab" {
  count = var.enable_kms_cmk ? 1 : 0

  description         = "OOB lab CMK for CloudWatch log groups"
  enable_key_rotation = true
  policy              = data.aws_iam_policy_document.kms[0].json

  tags = {
    Name = "${var.project}-logs"
  }
}

resource "aws_kms_alias" "lab" {
  count = var.enable_kms_cmk ? 1 : 0

  name          = "alias/${var.project}"
  target_key_id = aws_kms_key.lab[0].key_id
}
