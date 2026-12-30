data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = var.aws_region
  partition  = data.aws_partition.current.partition

  log_bucket_name = "${var.project}-logs-${local.account_id}-${local.region}"
  trail_name      = "${var.project}-trail"
  instance_name   = "${var.project}-lab-host"

  operator_count = var.create_operator_user ? 1 : 0

  tags = {
    Project   = var.project
    ManagedBy = "terraform"
    Purpose   = "oob-detection-lab"
  }
}
