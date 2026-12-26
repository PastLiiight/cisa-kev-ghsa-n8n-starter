# Live CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Index

Auto-updated daily snapshot of cross-correlated **CISA Known Exploited Vulnerabilities (KEV)**, **GitHub Reviewed Security Advisories (GHSA)**, and live **FIRST.org EPSS** exploitation probability scores.

- **Featured Advisories:** `15` (`In CISA KEV`: `10`, `GHSA`: `5`, `Known Ransomware`: `0`, `EPSS >= 50%`: `1`)
- **Latest Advisory Publication (UTC):** `2026-12-23T22:00:01Z`
- **Hosted Apify Actor (128 MB, Zero Proxy Cost, MCP & SOC/n8n Ready):** [apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
- **Managed Custom SBOM & Tech-Stack Zero-Day Watchlists:** [pastlight.dev](https://pastlight.dev/)

## Latest 15 CISA KEV & Critical GHSA Vulnerabilities

| Signal | CVE / Advisory | Source | Vendor / Package | EPSS / CVSS | Title | Published | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **KEV / CRITICAL** | [CVE-2026-125615](https://nvd.nist.gov/vuln/detail/CVE-2026-125615) | `CISA_KEV` | Six Apart: Movable Type | `82.5%` / `-` | Six Apart Movable Type OS Command Injection Vulnerability | `2026-12-23` | `9a43f8533473` |
| **KEV / CRITICAL** | [CVE-2026-156441](https://nvd.nist.gov/vuln/detail/CVE-2026-156441) | `CISA_KEV` | Quantum: CatDV | `1.6%` / `-` | Quantum CatDV Server Missing Authentication for Critical… | `2026-12-23` | `142d55e01ff4` |
| **CRITICAL** | [CVE-2026-97386](https://github.com/advisories/GHSA-cj6c-8r52-wgg4) | `GITHUB_GHSA` | pip: AbstractIntegratedModule… | `1.0%` / `9.2` | AbstractIntegratedModule: Pickle loads Security Vulnerabi… | `2026-12-22` | `51d1c7660e35` |
| **KEV / CRITICAL** | [CVE-2026-144980](https://nvd.nist.gov/vuln/detail/CVE-2026-144980) | `CISA_KEV` | Six Apart: Movable Type | `1.3%` / `-` | Six Apart Movable Type Observable Discrepancy Vulnerabili… | `2026-12-23` | `ec5e10b10cd2` |
| **KEV / CRITICAL** | [CVE-2026-156442](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) | `CISA_KEV` | Quantum: CatDV | `1.1%` / `-` | Quantum CatDV Server Improper Neutralization of Special E… | `2026-12-23` | `f785e758bc1d` |
| **HIGH** | [CVE-2026-55560](https://github.com/advisories/GHSA-wm65-64rq-rh8r) | `GITHUB_GHSA` | pip: wsgidav (< 4.3.5) | `0.8%` / `7.4` | WsgiDAV: Intermediate-symlink escape bypasses FilesystemP… | `2026-12-23` | `bc2f1f8f7f0a` |
| **KEV / CRITICAL** | [CVE-2026-138442](https://nvd.nist.gov/vuln/detail/CVE-2026-138442) | `CISA_KEV` | ServiceNow: ServiceNow AI Platform | `3.1%` / `-` | ServiceNow AI Platform Unsafe Reflection Vulnerability | `2026-12-22` | `f4c6e3cfae4d` |
| **KEV / CRITICAL** | [CVE-2026-145459](https://nvd.nist.gov/vuln/detail/CVE-2026-145459) | `CISA_KEV` | Apple: iOS and iPadOS | `1.8%` / `-` | Apple iOS and iPadOS SQL Injection Vulnerability | `2026-12-22` | `079c4d87524d` |
| **HIGH** | [CVE-2026-59261](https://github.com/advisories/GHSA-4pqj-3c56-5fqq) | `GITHUB_GHSA` | npm: openclaw (< 2026.5.28) | `0.2%` / `7.1` | OpenClaw : Workspace dotenv files could override provider… | `2026-12-22` | `714784a8933d` |
| **KEV / CRITICAL** | [CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) | `CISA_KEV` | Mitel: MiCollab | `3.8%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `4b15801eab09` |
| **KEV / CRITICAL** | [CVE-2026-152079](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | `CISA_KEV` | Acronis: Acronis Backup | `3.5%` / `-` | Acronis Backup OS Command Injection Vulnerability | `2026-12-18` | `baed13c88a7b` |
| **HIGH** | [CVE-2026-100597](https://github.com/advisories/GHSA-crg9-c62w-j2p5) | `GITHUB_GHSA` | npm: openclaw (< 2026.7.1) | `0.1%` / `7.8` | OpenClaw : OpenShell filesystem mutations could race path… | `2026-12-22` | `d45b0658fea5` |
| **KEV / CRITICAL** | [CVE-2026-146859](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) | `CISA_KEV` | Mitel: MiCollab | `3.2%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `127d8ecfe656` |
| **KEV / CRITICAL** | [CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) | `CISA_KEV` | Mitel: MiCollab and MiVoice | `2.5%` / `-` | Mitel MiCollab and MiVoice Unrestricted Upload of File wi… | `2026-12-18` | `4196dce6506b` |
| **HIGH** | [CVE-2026-100580](https://github.com/advisories/GHSA-8xxh-v4vc-qvm4) | `GITHUB_GHSA` | npm: openclaw (< 2026.7.1) | `0.3%` / `8.8` | OpenClaw : Cron tool could accept mixed-case command payl… | `2026-12-22` | `1d04251114c6` |

---

Run automated SBOM ecosystem, ransomware-flag, and EPSS threshold alerting via the hosted Apify Actor at [https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff), or request managed SOC/DevSecOps briefings at [https://pastlight.dev/](https://pastlight.dev/).
