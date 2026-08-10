# Terraform secret scanning

A minimal, credential-free example that scans a real Terraform plan JSON for hardcoded secrets with [Conftest](https://www.conftest.dev/) and OPA/Rego before infrastructure changes can merge.

## What the scan detects

- Values matching well-known secret formats: AWS access key IDs, GitHub tokens, Slack tokens, Google API keys, PEM private-key blocks, and JSON web tokens.
- Sensitive-looking attributes (`password`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `credential`, …) that carry a non-empty plaintext literal.

The demo uses the built-in `terraform_data` resource, so neither cloud credentials nor provider downloads are required. Every string in the plan's proposed values is walked recursively, so nested secrets are caught too.

## Run locally

Install Terraform 1.6+ and Conftest 0.62+, then run:

```bash
make scan
make test
```

`make scan` creates a saved plan, converts it with `terraform show -json`, and scans `plan.json` under `policy/`. The shipped `main.tf` is clean, so the scan passes.

## Test it with a pull request

Create a branch and add a hardcoded credential to `main.tf`, for example:

```hcl
input = {
  name        = "secret-scan-demo"
  owner       = "platform-team"
  environment = "development"
  api_key     = "AKIAIOSFODNN7EXAMPLE"
}
```

Push the branch and open a PR. The **Terraform secret scan** check will fail with:

```text
terraform_data.application exposes a hardcoded secret (AWS access key ID) at input.api_key
```

Remove the credential and push again; the check will pass. For production use, run this scan against plans for your actual provider resources, extend `policy/secret_scan.rego` with signatures for your own token formats, and make this workflow a required branch-protection check.
