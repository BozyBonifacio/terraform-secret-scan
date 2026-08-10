terraform {
  required_version = ">= 1.6.0"
}

# terraform_data keeps this demo credential-free while still producing a real
# Terraform plan whose proposed values can be scanned for hardcoded secrets.
#
# This example is clean and passes the scan. To see the scan reject a plan,
# add a hardcoded credential such as `api_key = "AKIAIOSFODNN7EXAMPLE"` to the
# input below and re-run `make scan` (see README.md).
resource "terraform_data" "application" {
  input = {
    name        = "secret-scan-demo"
    owner       = "platform-team"
    environment = "development"

    # Reference configuration only — never commit real credentials. Inject
    # secrets at runtime from a secrets manager (Vault, AWS Secrets Manager, …).
    config_endpoint = "https://config.internal.example.com"

    # DEMO: intentionally hardcoded secret to exercise the secret scan.
    # The "Terraform secret scan" check should reject this plan.
    api_key = "AKIAIOSFODNN7EXAMPLE"
  }
}
