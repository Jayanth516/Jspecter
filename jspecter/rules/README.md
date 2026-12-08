# JSpecter rules directory

All extraction patterns live here as YAML — nothing is hardcoded in Go.
The rules engine is implemented in stage 5; the schema below is frozen now
so rules can be written (and imported from gitleaks/nuclei-templates) at any
time.

## File layout

```
rules/
  secrets.yaml     # cloud, payment, messaging, auth, database, crypto
  buckets.yaml     # S3/GCS/Azure buckets, Firebase URLs
  endpoints.yaml   # path patterns worth highlighting
  sinks.yaml       # dangerous DOM/JS sinks
```

## Rule schema

```yaml
- id: aws-access-key            # unique, lowercase-kebab, used in --rules-only
  name: "AWS Access Key ID"
  category: cloud               # cloud|payment|messaging|auth|database|crypto|internal|bucket|misc
  pattern: '(?i)AKIA[0-9A-Z]{16}'
  confidence: high              # base confidence for a bare regex hit
  entropy_min: 3.5              # optional: only match if Shannon entropy >= value
  keywords: ["aws", "key"]      # optional: nearby identifiers that raise confidence
  allowlist_regex:              # optional: candidate values to ignore (placeholders)
    - 'AKIAIOSFODNN7EXAMPLE'
  description: "Amazon Web Services access key ID (20 chars, AKIA prefix)"
```

## Scoring contract (stage 6)

- `confidence` is the floor for a single regex hit with no surrounding context.
- Context signals (variable name, nearby code, `keywords`) raise the score.
- A value found by 2+ independent tools/rules gets a cross-tool bonus.
- `allowlist_regex` and the vendor filter exist to keep noise down: accuracy
  beats raw regex volume.

## Importing

`jspecter rules import gitleaks` and `jspecter rules import nuclei` convert
upstream rule sets into this schema (stage 5). Credit headers in each
converted file point back to the source project.
