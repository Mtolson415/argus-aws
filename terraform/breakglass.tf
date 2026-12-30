# Break-glass local account.
# Terraform generates a password and stores it as an SSM SecureString; the lab-host
# bootstrap reads it (via its instance role) and creates the oob-breakglass local user.
# The account exists for the EC2 Serial Console path if SSM is ever unavailable.

resource "random_password" "breakglass" {
  length           = 24
  special          = true
  override_special = "_-"
}

resource "aws_ssm_parameter" "breakglass_password" {
  name        = "/oob/lab/breakglass-password"
  description = "Break-glass local password for the OOB lab host (serial console recovery)"
  type        = "SecureString"
  value       = random_password.breakglass.result

  tags = {
    Name = "oob-lab-breakglass-password"
  }
}
