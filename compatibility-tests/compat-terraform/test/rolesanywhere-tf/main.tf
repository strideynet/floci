# Verifies the IAM Roles Anywhere control plane through the Terraform AWS provider: a trust
# anchor with a CERTIFICATE_BUNDLE source, and a profile naming an IAM role whose trust policy
# lets Roles Anywhere assume it.
#
# The CA is the fixed test CA of src/test/java/io/floci/aws/services/rolesanywhere/RolesAnywhereTestMaterial.java,
# an EC P-256 root valid until 2126.

locals {
  ca_pem = <<-EOT
    -----BEGIN CERTIFICATE-----
    MIIBwTCCAWegAwIBAgIUD3JHnuHRiTShjlcPjMIvt2sMyFYwCgYIKoZIzj0EAwIw
    LTEbMBkGA1UEAwwSRmxvY2kgVGVzdCBSb290IENBMQ4wDAYDVQQKDAVGbG9jaTAg
    Fw0yNjExMjcwOTI3NDJaGA8yMTI2MTEwMzA5Mjc0MlowLTEbMBkGA1UEAwwSRmxv
    Y2kgVGVzdCBSb290IENBMQ4wDAYDVQQKDAVGbG9jaTBZMBMGByqGSM49AgEGCCqG
    SM49AwEHA0IABFKXI0ucyB/8snrNgxlhJ28pjJoy9WMtntQG/v6Tmj79d04uERJs
    oftCvw+xAzvmy8/Irc3leVB3+/snv5w0SoyjYzBhMB0GA1UdDgQWBBST3W07p8PL
    o7CMtR39TfbFkiQDhzAfBgNVHSMEGDAWgBST3W07p8PLo7CMtR39TfbFkiQDhzAP
    BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBF
    AiEA+wAG4UodsKFZKzzwmNJjf7ahRQnZ1mUquqsunf5vJoACICEIbdzHzvi9HQ4x
    JU3gHpx30DS4USYVNBulmE03K+WG
    -----END CERTIFICATE-----
  EOT
}

resource "aws_iam_role" "workload" {
  name = "floci-rolesanywhere-workload"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "rolesanywhere.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
    }]
  })
}

resource "aws_rolesanywhere_trust_anchor" "test" {
  name    = "floci-rolesanywhere-anchor"
  enabled = true

  source {
    source_type = "CERTIFICATE_BUNDLE"
    source_data {
      x509_certificate_data = local.ca_pem
    }
  }

  tags = {
    team = "identity"
  }
}

resource "aws_rolesanywhere_profile" "test" {
  name             = "floci-rolesanywhere-profile"
  enabled          = true
  role_arns        = [aws_iam_role.workload.arn]
  duration_seconds = 3600

  tags = {
    team = "identity"
  }
}

output "trust_anchor_arn" {
  value = aws_rolesanywhere_trust_anchor.test.arn
}

output "trust_anchor_id" {
  value = aws_rolesanywhere_trust_anchor.test.id
}

output "profile_arn" {
  value = aws_rolesanywhere_profile.test.arn
}

output "profile_id" {
  value = aws_rolesanywhere_profile.test.id
}

output "role_arn" {
  value = aws_iam_role.workload.arn
}
