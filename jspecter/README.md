# JSpecter

JavaScript recon for **authorized** bug bounty / pentest work. It finds JS files
on your targets, downloads and de-duplicates them, and extracts endpoints,
parameters, secrets, domains and cloud buckets.

> Only scan targets you own or are explicitly allowed to test.

## Build

    go build -o jspecter ./cmd/jspecter
    go test ./...

## Quick start

    # one domain
    ./jspecter scan -d example.com -o results/

    # a list of hosts, restricted by a scope file (recommended)
    ./jspecter scan -l resolved.txt --scope scope.txt --rate 5 -o results/

    # also run external tools if installed (gau, waybackurls) and crawl with katana
    ./jspecter scan -d example.com --crawl

    # authenticated scan
    ./jspecter scan -d app.example.com -H "Authorization: Bearer TOKEN" --cookie "session=abc"

    # analyze JS you already have
    ./jspecter scan --local-dir ./js_files
    ./jspecter scan --js-list js_urls.txt

`jspecter doctor` shows which external tools are installed.

## Scope file (`--scope`)

One entry per line, `#` for comments:

    app.example.com          exact host
    *.example.com            example.com and all subdomains
    re:^api[0-9]+\.corp\.io$ regular expression on the host

* Hosts not matched are **never contacted** (including redirects).
* A missing or empty scope file is an error.
* Without `--scope`, only the targets you list are in scope (add `--subdomains`
  to include their subdomains). JS hosted on a CDN or sibling host is dropped
  unless your scope file allows it, so use `*.example.com` when needed.

## Output (`-o DIR`)

| File | Contents |
|---|---|
| `js_urls.txt` | every in-scope JS URL found |
| `fetch_report.tsv` | status, size, hash, sources and notes per URL |
| `findings.jsonl` | all findings (secrets masked) |
| `endpoints.txt`, `params.txt`, `domains.txt`, `buckets.txt` | unique values, ready for ffuf/Arjun |
| `secrets.txt` | rule, masked value, file:line |
| `js/` | the downloaded JS files |

Secrets are masked everywhere unless you pass `--show-secrets`.

## What works today

* Collection: Wayback CDX, homepage `<script>` parsing, and (if installed) gau,
  waybackurls, katana (`--crawl`).
* Filtering (JS only, vendor libraries skipped), scope enforcement, rate
  limiting, retries, proxy, headers/cookies, size cap, soft-404 detection.
* De-duplication by content hash.
* Extraction: endpoints, parameters, domains, internal routes, secrets
  (AWS, Google, GitHub, Slack, Stripe, Razorpay, SendGrid, JWT, private keys,
  high-entropy `key = "value"`), buckets (S3, GCS, Azure, Firebase), GraphQL
  operations, risky sinks.

## Not implemented yet (flags are accepted but ignored or rejected)

CommonCrawl/OTX/URLScan collectors, webpack chunk and sourcemap recovery, AST
extraction, YAML rules (`--rules`), `--verify`, `--probe`, HTML report,
diff/monitor, `--resume`, `--notify`.

## Troubleshooting

* `go build` / `go test` errors: run `go vet ./...` and send the first error.
* No JS found: check the "Dropped" line in the summary (scope too narrow?),
  run `jspecter doctor`, add `--crawl`, and re-run with `-v`.
* Wayback is slow for large domains; lower `--max-urls` or use `--since 2023`.
