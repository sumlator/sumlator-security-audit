# Sumlator Domain Security Audit — GitHub Action (v2.0)

[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-Sumlator_Domain_Security_Audit-blue?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/sumlator-domain-security-audit) · **Live on GitHub Actions Marketplace:** https://github.com/marketplace/actions/sumlator-domain-security-audit

> Live docs & setup portal: https://sumlator.github.io/sumlator-security-audit/

> **100% Free & Open:** Zero API keys, zero paywalls, zero commercial tiers — MIT-licensed zero-dependency GitHub Action emitting SARIF 2.1.0 alerts backed by [sumlator.com](https://sumlator.com).

```bash
# Run the same audit locally in 5 seconds (zero install, zero API key)
npx -y sumlator-cli audit example.com
```

![Sumlator Domain Security & SEO Audit report](docs/screenshot-audit.png)

Zero-dependency DevSecOps GitHub Action that audits one or multiple production domains for **HTTP security headers**, **SSL/TLS certificate hygiene**, **SPF / DMARC / DNSSEC / CAA**, and **passive CVE advisories**, uploads **SARIF 2.1.0** findings straight to **GitHub Security → Code Scanning**, and writes a full Markdown report to `$GITHUB_STEP_SUMMARY`.

## Quick Start (SARIF 2.1.0 + Passive CVE Gate + Multi-Domain)

```yaml
name: Domain Security Audit

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1' # Weekly Monday 06:00 UTC
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Audit production domains with Sumlator
        id: sumlator
        uses: sumlator/sumlator-security-audit@v2
        with:
          domains: |
            example.com
            app.example.com
          fail-on-grade: D
          fail-on-cve: 'true'
          require-spf: 'true'
          require-dmarc: 'true'
          sarif-file: sumlator-audit.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.sumlator.outputs.sarif-file }}
```

## Inputs

| Input | Required | Default | Description |
| --- | :---: | --- | --- |
| `domain` | No* | `""` | Single domain name to audit (e.g. `example.com`) |
| `domains` | No* | `""` | Multiple domains (newline- or comma-separated) |
| `fail-on-grade` | No | `D` | Fail if HTTP security grade is at or below this grade (`A+`..`F`; `D` fails on `D`, `F`, or `N/A`) |
| `min-security-grade` | No | `""` | Optional minimum required grade (`A+`..`F`, backward-compatible alias) |
| `fail-on-cve` | No | `false` | Fail if high-confidence or CISA KEV passive CVEs are detected (`true`/`false`) |
| `sarif-file` | No | `""` | Output path for a **SARIF 2.1.0** report (`github/codeql-action/upload-sarif@v3`) |
| `require-spf` | No | `true` | Fail if SPF TXT record is missing or unchecked |
| `require-dmarc` | No | `true` | Fail if DMARC TXT record is missing or unchecked |
| `require-dnssec` | No | `false` | Fail if DNSSEC is not enabled |
| `require-caa` | No | `false` | Fail if CAA DNS record is missing |
| `api-url` | No | `https://sumlator.com` | Custom Sumlator API base URL |
| `api-key` | No | `""` | Optional API key sent via `X-API-Key` |

*\*Provide either `domain` or `domains`.*

## Outputs

| Output | Description |
| --- | --- |
| `security-grade` | Detected HTTP security header grade for primary domain (`A+`..`F`, or `N/A`) |
| `global-rank` | Sumlator global rank for primary domain (empty if unranked) |
| `badge-markdown` | Ready-to-paste Markdown Security SVG badge snippet |
| `cve-count` | Total passive CVE advisories detected across audited domains |
| `sarif-file` | Path to generated SARIF 2.1.0 file (empty if not requested) |
| `passed` | `"true"` if all gates passed across all domains, `"false"` otherwise |

## SARIF 2.1.0 Rules

| Rule ID | Severity | Description |
| --- | :---: | --- |
| `SUMLATOR-HDR-GRADE` | Error | HTTP security header grade below policy threshold |
| `SUMLATOR-HDR-MISSING` | Warning | Recommended HTTP security header missing (HSTS, CSP, etc.) |
| `SUMLATOR-EMAIL-SPF` | Error | SPF record missing or unchecked |
| `SUMLATOR-EMAIL-DMARC` | Error | DMARC record missing or unchecked |
| `SUMLATOR-DNS-DNSSEC` | Warning/Error | DNSSEC not enabled |
| `SUMLATOR-DNS-CAA` | Warning/Error | CAA record missing |
| `SUMLATOR-TLS-INVALID` | Error | Invalid TLS certificate or no working HTTPS |
| `SUMLATOR-TLS-EXPIRING` | Warning | TLS certificate expires within 14 days |
| `SUMLATOR-CVE-PASSIVE` | Error/Warning | Passive version-based CVE advisory detected on observed web stack |
| `SUMLATOR-API-ERROR` | Error | Live inspection API returned an error |

## Requirements

- Runs on any GitHub-hosted runner with **Node.js 18+** (uses built-in `fetch`, zero npm install overhead).

## License

MIT
