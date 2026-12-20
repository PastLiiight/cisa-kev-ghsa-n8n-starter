# Live CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Index

Auto-updated daily snapshot of cross-correlated **CISA Known Exploited Vulnerabilities (KEV)**, **GitHub Reviewed Security Advisories (GHSA)**, and live **FIRST.org EPSS** exploitation probability scores.

- **Featured Advisories:** `15` (`In CISA KEV`: `10`, `GHSA`: `5`, `Known Ransomware`: `0`, `EPSS >= 50%`: `0`)
- **Latest Advisory Publication (UTC):** `2026-12-18T23:13:21Z`
- **Hosted Apify Actor (128 MB, Zero Proxy Cost, MCP & SOC/n8n Ready):** [apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
- **Managed Custom SBOM & Tech-Stack Zero-Day Watchlists:** [pastlight.dev](https://pastlight.dev/)

## Latest 15 CISA KEV & Critical GHSA Vulnerabilities

| Signal | CVE / Advisory | Source | Vendor / Package | EPSS / CVSS | Title | Published | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **KEV / CRITICAL** | [CVE-2026-152079](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | `CISA_KEV` | Acronis: Acronis Backup | `3.5%` / `-` | Acronis Backup OS Command Injection Vulnerability | `2026-12-18` | `baed13c88a7b` |
| **KEV / CRITICAL** | [CVE-2026-146859](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) | `CISA_KEV` | Mitel: MiCollab | `3.4%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `127d8ecfe656` |
| **CRITICAL** | [CVE-2026-143945](https://github.com/advisories/GHSA-x786-6gw9-p85p) | `GITHUB_GHSA` | npm: node (>= 26.0.0, < 26.15.… | `4.8%` / `9.8` | Node.js: V8's JSON parser has a use-after-free | `2026-12-17` | `b5866f70a1e3` |
| **KEV / CRITICAL** | [CVE-2026-155112](https://nvd.nist.gov/vuln/detail/CVE-2026-155112) | `CISA_KEV` | Mitel: MiCollab | `3.2%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `323d56886b45` |
| **KEV / CRITICAL** | [CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) | `CISA_KEV` | Mitel: MiCollab | `3.1%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `4b15801eab09` |
| **HIGH** | [CVE-2026-34583](https://github.com/advisories/GHSA-r86g-382c-jjp2) | `GITHUB_GHSA` | npm: terriajs-server (< 5.0.0-… | `-` / `7.5` | TerriaJS Server allows server-side request forgery throug… | `2026-12-18` | `6a9b5d8abd09` |
| **KEV / CRITICAL** | [CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) | `CISA_KEV` | Mitel: MiCollab and MiVoice | `2.1%` / `-` | Mitel MiCollab and MiVoice Unrestricted Upload of File wi… | `2026-12-18` | `4196dce6506b` |
| **KEV / CRITICAL** | [CVE-2026-146857](https://nvd.nist.gov/vuln/detail/CVE-2026-146857) | `CISA_KEV` | Mitel: MiCollab | `1.6%` / `-` | Mitel MiCollab SQL Injection Vulnerability | `2026-12-18` | `11500ea58938` |
| **HIGH** | [CVE-2026-61657](https://github.com/advisories/GHSA-m257-f4fp-gr9f) | `GITHUB_GHSA` | maven: io.github.ndsev:zserio-ru… | `0.9%` / `7.5` | zserio-runtime: Denial of service via unchecked variable-… | `2026-12-18` | `851aebb2ca8a` |
| **KEV / CRITICAL** | [CVE-2026-155111](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) | `CISA_KEV` | Mitel: MiCollab | `1.6%` / `-` | Mitel MiCollab Initialization of a Resource with an Insec… | `2026-12-18` | `f1ff64f21250` |
| **KEV / CRITICAL** | [CVE-2026-146879](https://nvd.nist.gov/vuln/detail/CVE-2026-146879) | `CISA_KEV` | Mitel: MiCollab | `1.6%` / `-` | Mitel MiCollab Use of Hard-coded Credentials Vulnerability | `2026-12-18` | `693a670fe9aa` |
| **HIGH** | [GHSA-w2xj-4v44-6rqr](https://github.com/advisories/GHSA-w2xj-4v44-6rqr) | `GITHUB_GHSA` | actions: getplumber/plumber (<= 0.… | `-` / `8.8` | plumber: Remote Code Execution and Arbitrary File Read fr… | `2026-12-18` | `374ceeeb6528` |
| **KEV / CRITICAL** | [CVE-2026-152070](https://nvd.nist.gov/vuln/detail/CVE-2026-152070) | `CISA_KEV` | Acronis: Acronis Backup | `0.8%` / `-` | Acronis Backup Improper Authorization Vulnerability | `2026-12-18` | `09f02bddfa9e` |
| **KEV / CRITICAL** | [CVE-2026-155117](https://nvd.nist.gov/vuln/detail/CVE-2026-155117) | `CISA_KEV` | Mitel: MiCollab | `0.6%` / `-` | Mitel MiCollab Untrusted Search Path Vulnerability | `2026-12-18` | `a89b5ddd80a7` |
| **HIGH** | [GHSA-5948-5q78-cvg6](https://github.com/advisories/GHSA-5948-5q78-cvg6) | `GITHUB_GHSA` | pip: pretalx (< 2026.2.0) | `-` / `8.7` | pretalx: Stored Cross-Site Scripting in Organiser Backend | `2026-12-18` | `39e947b39d9f` |

---

Run automated SBOM ecosystem, ransomware-flag, and EPSS threshold alerting via the hosted Apify Actor at [https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff), or request managed SOC/DevSecOps briefings at [https://pastlight.dev/](https://pastlight.dev/).
