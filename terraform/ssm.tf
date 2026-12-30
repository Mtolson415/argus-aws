# Session Manager preferences: log every shell/port-forwarding session to S3 and
# CloudWatch Logs, enforce idle timeout and max session duration. This is the
# audit trail for the OOB management plane.

locals {
  session_inputs = {
    for k, v in {
      s3BucketName                = aws_s3_bucket.logs.id
      s3KeyPrefix                 = "ssm-sessions"
      s3EncryptionEnabled         = true
      cloudWatchLogGroupName      = aws_cloudwatch_log_group.ssm_sessions.name
      cloudWatchStreamingEnabled  = true
      cloudWatchEncryptionEnabled = var.enable_kms_cmk
      kmsKeyId                    = one(aws_kms_key.lab[*].arn)
      idleSessionTimeout          = "10"
      maxSessionDuration          = "60"
      runAsEnabled                = false
    } : k => v if v != null
  }
}

resource "aws_ssm_document" "session_preferences" {
  name            = "SSM-SessionManagerRunShell"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "OOB lab Session Manager preferences: S3 + CloudWatch logging, idle timeout, max duration"
    sessionType   = "Standard"
    inputs        = local.session_inputs
  })
}
