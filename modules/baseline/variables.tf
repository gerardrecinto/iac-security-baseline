variable "name" {
  description = "Prefix for every resource name."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.name))
    error_message = "name must be 3 to 31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "account_id" {
  description = "AWS account ID that owns the keys and the log bucket."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12 digit AWS account ID."
  }
}

variable "region" {
  description = "Region used in log group and key policy ARNs."
  type        = string
}

variable "vpc_id" {
  description = "VPC for the workload security group."
  type        = string
}

variable "egress_cidrs" {
  description = "CIDR blocks the workload may reach on 443. Never 0.0.0.0/0."
  type        = list(string)

  validation {
    condition     = length(var.egress_cidrs) > 0 && !contains(var.egress_cidrs, "0.0.0.0/0")
    error_message = "egress_cidrs must list at least one CIDR and must not contain 0.0.0.0/0."
  }
}

variable "trusted_service" {
  description = "AWS service principal allowed to assume the workload role."
  type        = string
  default     = "ecs-tasks.amazonaws.com"
}

variable "log_retention_days" {
  description = "Days to keep application logs. One year or more."
  type        = number
  default     = 365

  validation {
    condition     = contains([365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be 365 or a longer retention value CloudWatch accepts."
  }
}
