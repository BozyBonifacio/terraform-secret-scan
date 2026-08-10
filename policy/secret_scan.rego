package terraform.secrets

import rego.v1

# All managed resources whose planned values will be scanned for secrets.
managed_resources contains resource if {
  resource := input.planned_values.root_module.resources[_]
  resource.mode == "managed"
}

# Well-known secret formats, matched against every string value in the plan.
secret_signatures := {
  "AWS access key ID": `AKIA[0-9A-Z]{16}`,
  "GitHub personal access token": `ghp_[0-9A-Za-z]{36}`,
  "GitHub fine-grained token": `github_pat_[0-9A-Za-z_]{22,}`,
  "Slack token": `xox[baprs]-[0-9A-Za-z-]{10,}`,
  "Google API key": `AIza[0-9A-Za-z_\-]{35}`,
  "private key block": `-----BEGIN [A-Z ]*PRIVATE KEY-----`,
  "JSON web token": `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
}

# Attribute names that should never carry a plaintext literal value.
sensitive_name_pattern := `(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)`

# Deny when a value matches a known secret signature.
deny contains msg if {
  resource := managed_resources[_]
  walk(resource.values, [path, value])
  is_string(value)

  some name, pattern in secret_signatures
  regex.match(pattern, value)

  msg := sprintf(
    "%s exposes a hardcoded secret (%s) at %s",
    [resource.address, name, path_string(path)],
  )
}

# Deny when a sensitive-looking attribute holds a non-empty plaintext literal.
deny contains msg if {
  resource := managed_resources[_]
  walk(resource.values, [path, value])
  is_string(value)
  count(path) > 0

  key := path[count(path) - 1]
  is_string(key)
  regex.match(sensitive_name_pattern, key)
  looks_like_secret_value(value)

  msg := sprintf(
    "%s sets a plaintext secret in attribute %s; source it from a secrets manager instead",
    [resource.address, path_string(path)],
  )
}

looks_like_secret_value(value) if {
  trimmed := trim_space(value)
  count(trimmed) >= 8
}

path_string(path) := concat(".", [
  sprintf("%v", [path[i]]) |
  some i in numbers.range(0, count(path) - 1)
])
