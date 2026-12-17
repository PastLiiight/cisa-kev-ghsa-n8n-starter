# cisa-kev-ghsa-n8n-starter

[![CI](https://github.com/PastLiiight/cisa-kev-ghsa-n8n-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/cisa-kev-ghsa-n8n-starter/actions/workflows/ci.yml)
[![Daily KEV & GHSA Snapshot](https://github.com/PastLiiight/cisa-kev-ghsa-n8n-starter/actions/workflows/daily-snapshot.yml/badge.svg)](https://github.com/PastLiiight/cisa-kev-ghsa-n8n-starter/actions/workflows/daily-snapshot.yml)

Zero-dependency **CISA KEV (Known Exploited Vulnerabilities)** + **GitHub Security Advisories (GHSA)** + **FIRST.org Live EPSS** Python 3 starter CLI plus a ready-to-import **5-node n8n zero-day & ransomware alert workflow** for DevSecOps engineers, SOC teams, MSPs, and AI security agents.

Query official public vulnerability feeds directly with no API keys, no proxies, and no `pip` installs.

- **Browse today's live 15-advisory CISA KEV + Critical GHSA threat index:** [LIVE-KEV-GHSA.md](./LIVE-KEV-GHSA.md) *(auto-refreshed daily via GitHub Actions)*
- **Run the hosted cloud Actor on Apify Store:** [CISA KEV, GitHub GHSA & EPSS Zero-Day Diff Monitor](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
- **Need managed $299/mo custom SBOM & tech-stack zero-day watchlists?** [Request a private threat briefing at pastlight.dev](https://pastlight.dev/)

## What Is Included

1. `fetch_cves.py` — Pure Python 3 standard-library CLI (zero third-party dependencies) that queries **CISA KEV JSON**, **GitHub Reviewed Security Advisories (GHSA)**, and **FIRST.org EPSS v1**, cross-correlates shared CVEs (`CISA_KEV+GITHUB_GHSA`), flags ransomware campaigns and CISA BOD 26-04 forensic triage requirements, and emits Markdown or standardized JSON with deterministic `snapshot_sha256` diff hashes.
2. `n8n-kev-ghsa-alert.json` — Drop-in 5-node n8n workflow template that calls [`zhengheee/cisa-kev-ghsa-cve-diff`](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff) daily via `POST https://api.apify.com/v2/acts/zhengheee~cisa-kev-ghsa-cve-diff/run-sync-get-dataset-items`, filters records where `in_cisa_kev == true`, `known_ransomware_use == true`, or `epss_score >= 0.5`, formats a clean SOC/Slack alert, and pushes to any webhook.

## Quickstart: Python CLI (`fetch_cves.py`)

Requires Python 3.10+ with zero external packages.

```bash
python fetch_cves.py --days 30 --limit 10
```

### Common Examples

```bash
# Preview the latest cross-correlated CISA KEV + Critical/High GHSA advisories with live EPSS
python fetch_cves.py --days 30 --limit 20

# Filter for known ransomware vulnerabilities only
python fetch_cves.py --days 180 --ransomware --limit 15

# Watch a specific open-source ecosystem (npm, pip, go, maven, rust, composer, actions)
python fetch_cves.py --source ghsa --ecosystem pip --severity critical --limit 10 --json

# Filter by high exploitation probability (EPSS >= 50%) and save Markdown brief
python fetch_cves.py --days 60 --min-epss 0.5 --limit 15 --output THREAT_BRIEF.md
```

### CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--days` | `30` | Lookback window in days (`1` to `365`) |
| `--keyword` | *(none)* | Case-insensitive filter across CVE/GHSA IDs, vendors, packages, titles, descriptions, and CWEs |
| `--ecosystem` | *(all)* | Package ecosystem filter for GHSA (`npm`, `pip`, `go`, `maven`, `rust`, `nuget`, `composer`, `rubygems`, `actions`) |
| `--severity` | `all` | Severity scope: `all` (critical + high), `critical`, or `high` |
| `--ransomware` | `false` | Return only vulnerabilities confirmed used in ransomware campaigns |
| `--min-epss` | `0.0` | Minimum FIRST.org EPSS 30-day exploitation probability (`0.0` to `1.0`) |
| `--limit` | `20` | Maximum deduplicated records returned (`1` to `100`) |
| `--source` | `all` | Feed scope: `all`, `kev`, or `ghsa` |
| `--output` | *(stdout)* | Optional path to write Markdown or JSON output |
| `--json` | `false` | Output standardized JSON instead of Markdown |
| `--timeout` | `20.0` | Per-request HTTP timeout in seconds |

### Real Cross-Correlated JSON Output Example

```json
{
  "advisory_id": "GHSA-qc22-rmgc-vg94",
  "cve_id": "CVE-2026-133968",
  "source_system": "CISA_KEV+GITHUB_GHSA",
  "severity": "critical",
  "in_cisa_kev": true,
  "known_ransomware_use": false,
  "forensic_triage_required": true,
  "cvss_score": 9.3,
  "epss_score": 0.78206,
  "epss_percentile": 0.9959,
  "vendor_or_ecosystem": "pip",
  "product_or_package": "monailabel (< 0.8.6)",
  "title": "MONAILabel: Path traversal in datastore upload endpoints allows arbitrary file write",
  "published_at_utc": "2026-12-16T21:47:55Z",
  "due_date_utc": "2026-11-26T00:00:00Z",
  "cwes": ["CWE-22", "CWE-24"],
  "source_url": "https://github.com/advisories/GHSA-qc22-rmgc-vg94",
  "snapshot_sha256": "4538f36985e64dc7b5b2bce7c64291823f161c4ad7aafbf7571925baa328b521"
}
```

## Quickstart: n8n Daily Zero-Day & Ransomware Alert Workflow

1. Open n8n and import `n8n-kev-ghsa-alert.json` (**Workflows -> Import from File**).
2. Set two environment variables in n8n:
   - `APIFY_API_TOKEN` — your Apify API token for [`zhengheee/cisa-kev-ghsa-cve-diff`](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
   - `ALERT_WEBHOOK_URL` — your Slack Incoming Webhook, PagerDuty/Teams bridge, or SIEM webhook endpoint
3. Optional: narrow `ecosystems`, `keywords`, or `onlyRansomware` inside **Run Apify CISA KEV & GHSA Monitor** to match your exact stack.
4. Activate the workflow for automated daily zero-day triage.

## Local CLI vs. Hosted Apify Actor vs. Managed Watchlist ($299/mo)

| Tier | Best For | Link |
| --- | --- | --- |
| **This Starter CLI (`fetch_cves.py`)** | Local DevSecOps triage, ad-hoc CISA KEV + GHSA + EPSS exploration, and Markdown briefs | [fetch_cves.py](./fetch_cves.py) |
| **Hosted Apify Actor (Pay-Per-Result)** | Scheduled cloud execution in `128 MB` RAM, zero proxy fees, deterministic `snapshot_sha256` diff fingerprints, and direct n8n/Make/MCP API endpoints | [apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff) |
| **Managed Tech-Stack & SBOM Watchlist ($299/mo)** | Security & IT teams needing continuous monitoring across their exact vendor/dependency matrices with curated Slack, PagerDuty, email, and webhook red alerts | [pastlight.dev](https://pastlight.dev/) |

## Official Data Sources

- **CISA KEV Catalog JSON:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **GitHub Global Security Advisories API:** `https://api.github.com/advisories`
- **FIRST.org EPSS v1 API:** `https://api.first.org/data/v1/epss`

## License

MIT — see [LICENSE](./LICENSE).
