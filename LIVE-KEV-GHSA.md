# Live CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Index

Auto-updated daily snapshot of cross-correlated **CISA Known Exploited Vulnerabilities (KEV)**, **GitHub Reviewed Security Advisories (GHSA)**, and live **FIRST.org EPSS** exploitation probability scores.

- **Featured Advisories:** `15` (`In CISA KEV`: `10`, `GHSA`: `5`, `Known Ransomware`: `0`, `EPSS >= 50%`: `2`)
- **Latest Advisory Publication (UTC):** `2026-12-30T00:52:20Z`
- **Hosted Apify Actor (128 MB, Zero Proxy Cost, MCP & SOC/n8n Ready):** [apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
- **Managed Custom SBOM & Tech-Stack Zero-Day Watchlists:** [pastlight.dev](https://pastlight.dev/)

## Latest 15 CISA KEV & Critical GHSA Vulnerabilities

| Signal | CVE / Advisory | Source | Vendor / Package | EPSS / CVSS | Title | Published | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **KEV / CRITICAL** | [CVE-2020-15175](https://nvd.nist.gov/vuln/detail/CVE-2020-15175) | `CISA_KEV` | GLPI Project / Te…: GLPI | `69.9%` / `-` | Teclib GLPI Files or Directories Accessible to External P… | `2026-12-29` | `67995a5e7ab7` |
| **KEV / CRITICAL** | [CVE-2026-52728](https://nvd.nist.gov/vuln/detail/CVE-2026-52728) | `CISA_KEV` | pluginsGLPI: GenericObject | `0.7%` / `-` | pluginsGLPI GenericObject Improper Control of Generation… | `2026-12-29` | `471e7a41fece` |
| **HIGH** | [CVE-2026-162103](https://github.com/advisories/GHSA-fqqw-8w82-9whr) | `GITHUB_GHSA` | npm: html-minifier (<= 5.6.3);… | `-` / `8.1` | HTML Minifier: Template injection through escaped templat… | `2026-12-30` | `b95425638158` |
| **KEV / CRITICAL** | [CVE-2026-149358](https://nvd.nist.gov/vuln/detail/CVE-2026-149358) | `CISA_KEV` | CAREL: boss Supervisors | `-` / `-` | CAREL boss Supervisors Use of Weak Credentials Vulnerabil… | `2026-12-29` | `96b2ee96efa9` |
| **KEV / CRITICAL** | [CVE-2026-139968](https://nvd.nist.gov/vuln/detail/CVE-2026-139968) | `CISA_KEV` | Six Apart: Movable Type | `8.8%` / `-` | Six Apart Movable Type Code Injection Vulnerability | `2026-12-28` | `c3114d944b01` |
| **HIGH** | [CVE-2026-159083](https://github.com/advisories/GHSA-6jp5-wpxx-g65c) | `GITHUB_GHSA` | npm: node-forge (< 1.5.0) | `0.3%` / `7.5` | Forge: Denial of service via many signature checks in cer… | `2026-12-30` | `90b874df1ed5` |
| **KEV / CRITICAL** | [CVE-2026-152654](https://nvd.nist.gov/vuln/detail/CVE-2026-152654) | `CISA_KEV` | SonicWall: SMA1000 Appliances | `2.7%` / `-` | SonicWall SMA1000 Appliances Authentication Bypass Using… | `2026-12-28` | `fec8313c9597` |
| **KEV / CRITICAL** | [CVE-2026-155261](https://nvd.nist.gov/vuln/detail/CVE-2026-155261) | `CISA_KEV` | Rocket Software: Rocket Terminal Emulator | `1.4%` / `-` | Rocket Software Rocket Terminal Emulator Missing Authenti… | `2026-12-28` | `168dcc3d9df1` |
| **HIGH** | [CVE-2026-161284](https://github.com/advisories/GHSA-wh4r-fjr5-fj52) | `GITHUB_GHSA` | npm: node-forge (<= 1.4.5) | `0.3%` / `7.4` | Forge: TLS server certificate verification bypass via ses… | `2026-12-30` | `7de5c4d2ed98` |
| **KEV / CRITICAL** | [CVE-2026-125615](https://nvd.nist.gov/vuln/detail/CVE-2026-125615) | `CISA_KEV` | Six Apart: Movable Type | `82.5%` / `-` | Six Apart Movable Type OS Command Injection Vulnerability | `2026-12-23` | `9a43f8533473` |
| **KEV / CRITICAL** | [CVE-2026-156441](https://nvd.nist.gov/vuln/detail/CVE-2026-156441) | `CISA_KEV` | Quantum: CatDV | `3.0%` / `-` | Quantum CatDV Server Missing Authentication for Critical… | `2026-12-23` | `142d55e01ff4` |
| **HIGH** | [CVE-2026-161286](https://github.com/advisories/GHSA-7v6x-962f-pq9p) | `GITHUB_GHSA` | npm: node-forge (<= 1.4.5) | `0.3%` / `7.4` | Forge: TLS certificate verification bypass when replies a… | `2026-12-30` | `6287545bc274` |
| **KEV / CRITICAL** | [CVE-2026-156442](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) | `CISA_KEV` | Quantum: CatDV | `2.2%` / `-` | Quantum CatDV Server Improper Neutralization of Special E… | `2026-12-23` | `f785e758bc1d` |
| **KEV / CRITICAL** | [CVE-2026-144980](https://nvd.nist.gov/vuln/detail/CVE-2026-144980) | `CISA_KEV` | Six Apart: Movable Type | `1.3%` / `-` | Six Apart Movable Type Observable Discrepancy Vulnerabili… | `2026-12-23` | `ec5e10b10cd2` |
| **HIGH** | [CVE-2026-161287](https://github.com/advisories/GHSA-54mv-5qqw-jjmg) | `GITHUB_GHSA` | npm: node-forge (= 1.4.5) | `0.5%` / `7.5` | Forge: Denial of service via long host names in X.509 nam… | `2026-12-30` | `db5156efc0e4` |

---

Run automated SBOM ecosystem, ransomware-flag, and EPSS threshold alerting via the hosted Apify Actor at [https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff), or request managed SOC/DevSecOps briefings at [https://pastlight.dev/](https://pastlight.dev/).
