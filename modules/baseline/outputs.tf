output "kms_key_arn" {
  value = aws_kms_key.main.arn
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}

output "log_group" {
  value = aws_cloudwatch_log_group.app.name
}

output "secret_arn" {
  description = "Secret container. Set its value outside code."
  value       = aws_secretsmanager_secret.app.arn
}

output "role_arn" {
  value = aws_iam_role.app.arn
}

output "security_group_id" {
  value = aws_security_group.app.id
}
