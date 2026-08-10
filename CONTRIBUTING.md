# Contributing

1. Create a branch from `main`.
2. Run `make scan test`.
3. Push the branch and open a pull request.

To demonstrate enforcement, add a hardcoded credential such as `api_key = "AKIAIOSFODNN7EXAMPLE"` to the `input` block in `main.tf`. The pull-request workflow should reject the plan. Remove the credential to make it pass.
