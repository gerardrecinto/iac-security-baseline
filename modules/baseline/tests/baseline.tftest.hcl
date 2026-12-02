# Offline tests: the AWS provider is mocked, so no account or credentials are
# needed. Each run name is referenced by controls/controls.json.

mock_provider "aws" {
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:123456789012:key/11111111-2222-3333-4444-555555555555"
      key_id = "11111111-2222-3333-4444-555555555555"
    }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::demo-audit-123456789012"
    }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = {
      arn = "arn:aws:secretsmanager:us-west-2:123456789012:secret:demo/app-AbCdEf"
    }
  }
  mock_resource "aws_iam_policy" {
    defaults = {
      arn = "arn:aws:iam::123456789012:policy/demo-app"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/demo-app"
    }
  }
}

variables {
  name         = "demo"
  account_id   = "123456789012"
  region       = "us-west-2"
  vpc_id       = "vpc-0abc1234"
  egress_cidrs = ["10.0.0.0/16"]
}

run "key_rotation_on" {
  assert {
    condition     = aws_kms_key.main.enable_key_rotation == true
    error_message = "KMS key rotation must be enabled."
  }
  assert {
    condition     = aws_kms_key.main.deletion_window_in_days == 30
    error_message = "KMS key deletion window must be 30 days."
  }
}

run "bucket_encrypted_with_kms" {
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.logs.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    error_message = "Log bucket must use SSE-KMS."
  }
  assert {
    condition     = aws_s3_bucket_versioning.logs.versioning_configuration[0].status == "Enabled"
    error_message = "Log bucket versioning must be enabled."
  }
}

run "bucket_blocks_public_access" {
  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "All four public access block settings must be on."
  }
}

run "bucket_denies_plain_http" {
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" && s.Condition.Bool["aws:SecureTransport"] == "false"
    ])
    error_message = "Bucket policy must deny requests that do not use TLS."
  }
}

run "trail_covers_all_regions_and_validates" {
  assert {
    condition     = aws_cloudtrail.main.is_multi_region_trail == true
    error_message = "Trail must cover all regions."
  }
  assert {
    condition     = aws_cloudtrail.main.enable_log_file_validation == true
    error_message = "Trail log file validation must be on."
  }
}

run "log_group_encrypted_and_kept_a_year" {
  assert {
    condition     = aws_cloudwatch_log_group.app.kms_key_id != null
    error_message = "Log group must be encrypted with the KMS key."
  }
  assert {
    condition     = aws_cloudwatch_log_group.app.retention_in_days >= 365
    error_message = "Logs must be kept at least 365 days."
  }
}

run "secret_encrypted_with_recovery_window" {
  assert {
    condition     = aws_secretsmanager_secret.app.kms_key_id != null
    error_message = "Secret must use the customer managed key."
  }
  assert {
    condition     = aws_secretsmanager_secret.app.recovery_window_in_days == 30
    error_message = "Secret must keep a 30 day recovery window."
  }
}

run "role_policy_has_no_wildcards" {
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.app.policy).Statement :
      alltrue([for a in flatten([s.Action]) : !strcontains(a, "*")]) &&
      alltrue([for r in flatten([s.Resource]) : r != "*"])
    ])
    error_message = "Role policy must name its actions and resources."
  }
}

run "role_trust_is_pinned_to_account" {
  assert {
    condition     = jsondecode(aws_iam_role.app.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    error_message = "Role trust policy must be pinned to this account."
  }
}

run "no_ingress_and_egress_443_only" {
  assert {
    condition     = length(aws_security_group.app.ingress) == 0
    error_message = "Security group must have no inline ingress rules."
  }
  assert {
    condition = alltrue([
      for r in aws_vpc_security_group_egress_rule.https :
      r.from_port == 443 && r.to_port == 443 && r.cidr_ipv4 != "0.0.0.0/0"
    ])
    error_message = "Egress must be 443 to named CIDRs only."
  }
}

run "rejects_open_egress" {
  command = plan
  variables {
    egress_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.egress_cidrs]
}

run "rejects_short_retention" {
  command = plan
  variables {
    log_retention_days = 30
  }
  expect_failures = [var.log_retention_days]
}
