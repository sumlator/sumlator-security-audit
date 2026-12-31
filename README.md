# Sumlator Domain Security Audit — GitHub Action

Zero-dependency Composite GitHub Action that audits your production domain's **HTTP security headers**, **SSL/TLS certificate**, **SPF**, and **DMARC** using the [Sumlator](https://sumlator.com) live inspection API, writes a rich Markdown report with an embeddable SVG security badge to `$GITHUB_STEP_SUMMARY`, and fails CI if security gates regress.

## Quick Start

```yaml
name: Domain Security Audit

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1' # Weekly Monday 06:00 UTC
  workflow_dispatch:

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Audit domain security with Sumlator
        id: sumlator
        uses: tqpqpqp/sumlator-security-audit@main
        with:
          domain: example.com
          min-security-grade: B
          require-spf: 'true'
          require-dmarc: 'true'

      - name: Print outputs
        run: |
          echo "Security Grade: ${{ steps.sumlator.outputs.security-grade }}"
          echo "Global Rank: ${{ steps.sumlator.outputs.global-rank }}"
          echo "Badge: ${{ steps.sumlator.outputs.badge-markdown }}"
```

## Inputs

| Input | Required | Default | Description |
| --- | :---: | --- | --- |
| `domain` | Yes | — | Domain name to audit (e.g. `example.com`) |
| `min-security-grade` | No | `B` | Minimum required HTTP security header grade (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `require-spf` | No | `true` | Fail if no SPF TXT record is detected (`true`/`false`) |
| `require-dmarc` | No | `true` | Fail if no DMARC record is detected (`true`/`false`) |
| `api-url` | No | `https://sumlator.com` | Custom Sumlator API base URL |
| `api-key` | No | `""` | Optional API key sent in the `X-API-Key` header |

## Outputs

| Output | Description |
| --- | --- |
| `security-grade` | Detected HTTP security header grade (`A+` through `F`, or `N/A`) |
| `global-rank` | Sumlator global rank number (empty string if domain is unranked) |
| `badge-markdown` | Ready-to-paste Markdown badge snippet |

## Security Badge

The action automatically includes your live security badge in the workflow Step Summary and `badge-markdown` output:

```markdown
[![Sumlator Security](https://sumlator.com/badge/example.com.svg?style=security)](https://sumlator.com/site/example.com)
```

Or embed the full auto Dark/Light README profile card (`rank`, `tech stack`, `security grade`, `AI readiness`):

```html
<a href="https://sumlator.com/site/example.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://sumlator.com/badge/card/example.com.svg?theme=dark" />
    <img alt="example.com — Sumlator Profile" src="https://sumlator.com/badge/card/example.com.svg?theme=light" />
  </picture>
</a>
```

Customize at https://sumlator.com/badge

## Requirements

- Runs on any GitHub-hosted runner with **Node.js 18+** (uses built-in `fetch`, zero npm install overhead).
- Pass `api-key` via GitHub Secrets (`${{ secrets.SUMLATOR_API_KEY }}`) if targeting a rate-limit-exempt key.

## Related Sumlator Open-Source Tools

- **Official Zero-Auth MCP Server (20 tools):** https://github.com/tqpqpqp/sumlator-mcp
- **Zero-Dependency CLI:** https://github.com/tqpqpqp/sumlator-cli
- **Open Web Infrastructure Datasets (CC BY 4.0):** https://github.com/tqpqpqp/sumlator-open-datasets
- **Live Raw Search (6.5M+ sites) & API Docs:** https://sumlator.com/developers

## License

MIT
