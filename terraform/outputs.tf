# --- SSM Parameter Store contract with the CDK detection stack and operator scripts ---
# Terraform owns the foundation and publishes these values; the CDK app reads them
# via {{resolve:ssm:...}} and scripts/ read them with `aws ssm get-parameter`.

resource "aws_ssm_parameter" "lab_region" {
  name  = "/oob/lab/region"
  type  = "String"
  value = local.region
  tags  = { Name = "oob-lab-region" }
}

resource "aws_ssm_parameter" "lab_instance_id" {
  name  = "/oob/lab/instance-id"
  type  = "String"
  value = aws_instance.lab_host.id
  tags  = { Name = "oob-lab-instance-id" }
}

resource "aws_ssm_parameter" "lab_log_bucket" {
  name  = "/oob/lab/log-bucket"
  type  = "String"
  value = aws_s3_bucket.logs.id
  tags  = { Name = "oob-lab-log-bucket" }
}

resource "aws_ssm_parameter" "lab_trail_name" {
  name  = "/oob/lab/trail-name"
  type  = "String"
  value = aws_cloudtrail.lab.name
  tags  = { Name = "oob-lab-trail-name" }
}

resource "aws_ssm_parameter" "lab_log_group_ssm" {
  name  = "/oob/lab/log-group-ssm"
  type  = "String"
  value = aws_cloudwatch_log_group.ssm_sessions.name
  tags  = { Name = "oob-lab-log-group-ssm" }
}

resource "aws_ssm_parameter" "lab_log_group_host" {
  name  = "/oob/lab/log-group-host"
  type  = "String"
  value = aws_cloudwatch_log_group.lab_host.name
  tags  = { Name = "oob-lab-log-group-host" }
}

# --- Human-readable outputs ---

output "lab_host_instance_id" {
  description = "Instance ID of the lab host (SSM-managed; no SSH)."
  value       = aws_instance.lab_host.id
}

output "lab_host_public_ip" {
  description = "Public IPv4 of the lab host. It has no inbound SG rules; all access is SSM."
  value       = aws_instance.lab_host.public_ip
}

output "log_bucket_name" {
  description = "Object Lock protected CloudTrail/session log bucket."
  value       = aws_s3_bucket.logs.id
}

output "cloudtrail_name" {
  description = "CloudTrail trail name."
  value       = aws_cloudtrail.lab.name
}

output "operator_user_name" {
  description = "Least-privilege operator IAM user (no credentials created here)."
  value       = var.create_operator_user ? aws_iam_user.operator[0].name : null
}

output "kms_key_arn" {
  description = "Lab CMK ARN when enable_kms_cmk is true, otherwise null."
  value       = one(aws_kms_key.lab[*].arn)
}

output "ssh_ingress_rule_count" {
  description = "Sanity check: the lab-host SG has zero ingress rules."
  value       = length(aws_security_group.lab_host.ingress)
}

output "cdk_next_step" {
  description = "Deploy the detection stack after Terraform finishes."
  value       = "cd /path/to/repo/cdk && pip install -r requirements.txt && CDK_DEFAULT_REGION=${local.region} cdk deploy"
}
