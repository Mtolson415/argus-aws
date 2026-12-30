variable "aws_region" {
  description = "AWS region for the lab (single region by design to stay in the free tier)."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Name prefix applied to resources."
  type        = string
  default     = "oob-lab"
}

variable "instance_type" {
  description = "Lab host instance type. t2.micro is free-tier eligible in us-east-1."
  type        = string
  default     = "t2.micro"
}

variable "ubuntu_ami_ssm_parameter" {
  description = "Public SSM parameter holding the Ubuntu 22.04 amd64 AMI ID."
  type        = string
  default     = "/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
}

variable "root_volume_size_gb" {
  description = "Root EBS volume size in GiB (free tier includes 30 GiB)."
  type        = number
  default     = 20
}

variable "enable_kms_cmk" {
  description = "Create a customer-managed KMS key for the CloudWatch log groups (~$1/month). Set false for a strict $0 lab."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the lab log groups."
  type        = number
  default     = 7
}

variable "object_lock_retention_days" {
  description = "Default GOVERNANCE-mode Object Lock retention on the CloudTrail bucket."
  type        = number
  default     = 30
}

variable "create_operator_user" {
  description = "Create the least-privilege oob-operator IAM user. Terraform does not create credentials."
  type        = bool
  default     = true
}

variable "require_operator_mfa" {
  description = "Attach an explicit-deny policy requiring MFA-authenticated credentials for ssm:StartSession."
  type        = bool
  default     = true
}

variable "budget_limit_usd" {
  description = "Monthly AWS Budgets limit surfaced as an alarm."
  type        = string
  default     = "5"
}

variable "alert_email" {
  description = "Email address for the AWS Budgets notification. Leave empty to skip notifications."
  type        = string
  default     = ""
}
