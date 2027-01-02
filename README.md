# Sumlator Domain Security Audit — GitHub Action (v2.0)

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
---

## Sumlator 4-Pillar Open Ecosystem (`sumlator.com` — 100% Free, Zero Auth)

Sumlator unites **Multi-Source Website Rankings (`19.5M+` domains · `9` independent sources · `238` countries)**, **Raw Web Stack Search (`8.9M+` deep-crawled sites & `126.1M` backlinks)**, **Tech Stack & Infrastructure Intelligence (`9,200+` signatures)**, and **Live Security / OSINT / AI-Readiness (`SSL`, `Headers`, `SPF/DMARC`, `Web CVEs`, `/llms.txt`)**:

| Channel | Official Link / Quick Install |
|---|---|
| **Multi-Source Website Rankings & Explorer** | [Top Websites (19.5M+ / 9 Sources)](https://sumlator.com/top) · [Raw Stack Explorer](https://sumlator.com/explorer) · [OpenAPI 3.1 Docs](https://sumlator.com/developers) |
| **Browser Extensions (Official Stores)** | [Chrome Web Store](https://chromewebstore.google.com/detail/sumlator-%E2%80%94-web-stack-seo/ebmliplkmomomfbgbibhpoockalhnknl) · [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/sumlator-%E2%80%94-web-stack-seo/pccalmcbdefodgbcmngbmkabijlokago) |
| **Official SDKs & Packages** | **PyPI:** [`pip install sumlator`](https://pypi.org/project/sumlator/) · **Go:** [`pkg.go.dev/github.com/sumlator/sumlator-go`](https://pkg.go.dev/github.com/sumlator/sumlator-go@v1.0.0) · **TS/Edge:** [`npm sumlator-sdk`](https://www.npmjs.com/package/sumlator-sdk) · **PHP:** [`sumlator-php`](https://github.com/sumlator/sumlator-php) · **n8n:** [`npm n8n-nodes-sumlator`](https://www.npmjs.com/package/n8n-nodes-sumlator) · **CLI:** [`npx sumlator-cli`](https://www.npmjs.com/package/sumlator-cli) · **MCP:** [`sumlator-mcp`](https://www.npmjs.com/package/sumlator-mcp) |
| **IDE & Agent Tooling** | [VS Code / Cursor Extension](https://github.com/sumlator/sumlator-vscode) · [Raycast Extension](https://github.com/sumlator/sumlator-raycast) · [Agent Skills (`skills.sh`)](https://github.com/sumlator/sumlator-agent-skills) |
| **28 CC BY 4.0 Datasets & 6 Public Kaggle Notebooks** | [Open Datasets Repo](https://github.com/sumlator/sumlator-open-datasets) · [AI Economy](https://www.kaggle.com/code/sumlator/ai-economy-llms-txt-adoption-3m) · [Email & DNS](https://www.kaggle.com/code/sumlator/email-dns-infrastructure-centralization-7m) · [Web CVE & ASN](https://www.kaggle.com/code/sumlator/web-cve-hosting-asn-security-posture) · [B2B SaaS TXT](https://www.kaggle.com/code/sumlator/b2b-saas-dns-txt-verification-share-7m) · [Country Security Index](https://www.kaggle.com/code/sumlator/global-country-web-security-index) · [TLD Economy & AI Blocking](https://www.kaggle.com/code/sumlator/tld-economy-ai-blocking-by-category) |
