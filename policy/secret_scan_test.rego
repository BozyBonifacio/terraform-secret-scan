package terraform.secrets_test

import rego.v1
import data.terraform.secrets

test_clean_plan_is_allowed if {
  count(secrets.deny) == 0 with input as clean_plan
}

test_aws_access_key_is_denied if {
  some message in secrets.deny with input as aws_key_plan
  contains(message, "AWS access key ID")
}

test_private_key_block_is_denied if {
  some message in secrets.deny with input as private_key_plan
  contains(message, "private key block")
}

test_plaintext_password_attribute_is_denied if {
  some message in secrets.deny with input as password_plan
  contains(message, "plaintext secret")
}

test_short_sensitive_value_is_ignored if {
  count(secrets.deny) == 0 with input as short_password_plan
}

clean_plan := {"planned_values": {"root_module": {"resources": [{
  "address": "terraform_data.application",
  "mode": "managed",
  "type": "terraform_data",
  "values": {"input": {
    "owner": "platform-team",
    "environment": "development",
    "config_endpoint": "https://config.internal.example.com",
  }},
}]}}}

aws_key_plan := {"planned_values": {"root_module": {"resources": [{
  "address": "terraform_data.application",
  "mode": "managed",
  "type": "terraform_data",
  "values": {"input": {"config": "AKIAIOSFODNN7EXAMPLE"}},
}]}}}

private_key_plan := {"planned_values": {"root_module": {"resources": [{
  "address": "terraform_data.application",
  "mode": "managed",
  "type": "terraform_data",
  "values": {"input": {"tls": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIB\n-----END RSA PRIVATE KEY-----"}},
}]}}}

password_plan := {"planned_values": {"root_module": {"resources": [{
  "address": "terraform_data.application",
  "mode": "managed",
  "type": "terraform_data",
  "values": {"input": {"db_password": "sup3r-s3cret-value"}},
}]}}}

short_password_plan := {"planned_values": {"root_module": {"resources": [{
  "address": "terraform_data.application",
  "mode": "managed",
  "type": "terraform_data",
  "values": {"input": {"password": "x"}},
}]}}}
