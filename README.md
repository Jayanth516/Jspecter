# jspecter

JavaScript reconnaissance tool written in Go for authorized bug bounty and penetration testing. `jspecter` discovers JavaScript files across targets, downloads and deduplicates them, and extracts endpoints, parameters, secrets, domains, and cloud buckets.

> **Legal Disclaimer:** Only scan targets you own or have explicit written permission to test.

---

## Prerequisites & Build

* **Go** (1.21 or higher)
* **Optional external tools:** `gau`, `waybackurls`, and `katana` (for extended URL discovery and crawling)

```bash
# Build the binary
go build -o jspecter ./cmd/jspecter

# Run tests
go test ./...

# Check which optional external tools are installed
./jspecter doctor
```

---

## Quick Start

```bash
# Scan a single domain
./jspecter scan -d example.com -o results/

# Scan a list of hosts restricted by a scope file (recommended)
./jspecter scan -l resolved.txt --scope scope.txt --rate 5 -o results/

# Include external tools (gau, waybackurls) and active crawling (katana)
./jspecter scan -d example.com --crawl

# Authenticated scan using custom headers and cookies
./jspecter scan -d app.example.com -H "Authorization: Bearer TOKEN" --cookie "session=abc"

# Analyze local JS files or a pre-collected list of JS URLs
./jspecter scan --local-dir ./js_files
./jspecter scan --js-list js_urls.txt
```

---

## Scope File (`--scope`)

Create a text file with one rule per line (`#` for comments). Hosts not matching the scope are never contacted (including redirects).

| Rule Syntax | Description |
| :--- | :--- |
| `app.example.com` | Matches the exact host only |
| `*.example.com` | Matches `example.com` and all subdomains |
| `re:^api[0-9]+\.corp\.io$` | Matches hosts using a regular expression |

* **Note:** A missing or empty scope file returns an error. Without `--scope`, only the exact targets listed are in scope (add `--subdomains` to include subdomains). JS hosted on CDNs or sibling hosts is dropped unless explicitly allowed by your scope file.

---

## Output (`-o DIR`)

All secrets are **masked by default** unless you pass the `--show-secrets` flag.

| File / Folder | Contents |
| :--- | :--- |
| `js_urls.txt` | Every in-scope JS URL discovered |
| `fetch_report.tsv` | HTTP status, size, hash, sources, and notes per URL |
| `findings.jsonl` | All findings in JSON Lines format (secrets masked) |
| `endpoints.txt` | Unique endpoints (ready for `ffuf` / `Arjun`) |
| `params.txt` | Unique parameter names |
| `domains.txt` | Unique discovered domains/subdomains |
| `buckets.txt` | Unique cloud storage buckets |
| `secrets.txt` | Rule name, masked value, and `file:line` location |
| `js/` | Directory containing all downloaded, deduplicated JS files |

---

## Project Status

### What Works Today
* **Collection:** Wayback CDX, homepage `<script>` tag parsing, and integration with `gau`, `waybackurls`, and `katana` (`--crawl`).
* **Filtering & Networking:** JS-only filtering (skips common vendor libraries), strict scope enforcement, rate limiting, retries, proxy support, custom headers/cookies, file size caps, soft-404 detection, and content-hash deduplication.
* **Extraction:**
  * Endpoints, parameters, domains, and internal routes
  * Secrets (AWS, Google, GitHub, Slack, Stripe, Razorpay, SendGrid, JWTs, private keys, high-entropy `key = "value"` pairs)
  * Cloud buckets (AWS S3, GCS, Azure, Firebase)
  * GraphQL operations and risky DOM sinks

### Planned / Not Implemented Yet
*(Flags may be accepted by the CLI but are currently ignored or rejected)*
* CommonCrawl, OTX, and URLScan collectors
* Webpack chunk and sourcemap recovery
* AST-based extraction and custom YAML rules (`--rules`)
* Secret verification (`--verify`) and endpoint probing (`--probe`)
* HTML reports, diff/monitor mode, `--resume`, and `--notify`

---

## Troubleshooting

* **Build or test errors:** Run `go vet ./...` and check the first reported error.
* **No JS files found:** Check the `"Dropped"` count in the scan summary (your scope may be too narrow), run `./jspecter doctor`, add `--crawl`, and re-run with `-v` for verbose logs.
* **Slow Wayback queries:** Large domains can take a long time; lower `--max-urls` or filter by year using `--since 2023`.
