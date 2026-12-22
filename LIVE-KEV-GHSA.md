# Live CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Index

Auto-updated daily snapshot of cross-correlated **CISA Known Exploited Vulnerabilities (KEV)**, **GitHub Reviewed Security Advisories (GHSA)**, and live **FIRST.org EPSS** exploitation probability scores.

- **Featured Advisories:** `15` (`In CISA KEV`: `10`, `GHSA`: `5`, `Known Ransomware`: `0`, `EPSS >= 50%`: `0`)
- **Latest Advisory Publication (UTC):** `2026-12-22T00:58:44Z`
- **Hosted Apify Actor (128 MB, Zero Proxy Cost, MCP & SOC/n8n Ready):** [apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff)
- **Managed Custom SBOM & Tech-Stack Zero-Day Watchlists:** [pastlight.dev](https://pastlight.dev/)

## Latest 15 CISA KEV & Critical GHSA Vulnerabilities

| Signal | CVE / Advisory | Source | Vendor / Package | EPSS / CVSS | Title | Published | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **KEV / CRITICAL** | [CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) | `CISA_KEV` | Mitel: MiCollab | `4.1%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `4b15801eab09` |
| **KEV / CRITICAL** | [CVE-2026-152079](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | `CISA_KEV` | Acronis: Acronis Backup | `3.5%` / `-` | Acronis Backup OS Command Injection Vulnerability | `2026-12-18` | `baed13c88a7b` |
| **CRITICAL** | [CVE-2026-143945](https://github.com/advisories/GHSA-x786-6gw9-p85p) | `GITHUB_GHSA` | npm: node (>= 26.0.0, < 26.15.… | `4.8%` / `9.8` | Node.js: V8's JSON parser has a use-after-free | `2026-12-17` | `b5866f70a1e3` |
| **KEV / CRITICAL** | [CVE-2026-146859](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) | `CISA_KEV` | Mitel: MiCollab | `3.4%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `127d8ecfe656` |
| **KEV / CRITICAL** | [CVE-2026-155112](https://nvd.nist.gov/vuln/detail/CVE-2026-155112) | `CISA_KEV` | Mitel: MiCollab | `3.3%` / `-` | Mitel MiCollab OS Command Injection Vulnerability | `2026-12-18` | `323d56886b45` |
| **HIGH** | [CVE-2026-149638](https://github.com/advisories/GHSA-g2p2-75pc-2pm6) | `GITHUB_GHSA` | maven: com.vaadin:vaadin (>= 10.… | `1.2%` / `8.2` | Vaadin Flow does not enforce configured upload limits on… | `2026-12-22` | `4fdd2ef1279b` |
| **KEV / CRITICAL** | [CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) | `CISA_KEV` | Mitel: MiCollab and MiVoice | `2.1%` / `-` | Mitel MiCollab and MiVoice Unrestricted Upload of File wi… | `2026-12-18` | `4196dce6506b` |
| **KEV / CRITICAL** | [CVE-2026-155111](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) | `CISA_KEV` | Mitel: MiCollab | `1.8%` / `-` | Mitel MiCollab Initialization of a Resource with an Insec… | `2026-12-18` | `f1ff64f21250` |
| **HIGH** | [CVE-2026-149205](https://github.com/advisories/GHSA-jqc8-qjfv-5m6r) | `GITHUB_GHSA` | pip: numcodecs (>= 0.17.0, < 0… | `0.7%` / `8.8` | numcodecs: Arbitrary code execution when decoding data wi… | `2026-12-21` | `452c129b6474` |
| **KEV / CRITICAL** | [CVE-2026-146857](https://nvd.nist.gov/vuln/detail/CVE-2026-146857) | `CISA_KEV` | Mitel: MiCollab | `1.6%` / `-` | Mitel MiCollab SQL Injection Vulnerability | `2026-12-18` | `11500ea58938` |
| **KEV / CRITICAL** | [CVE-2026-146879](https://nvd.nist.gov/vuln/detail/CVE-2026-146879) | `CISA_KEV` | Mitel: MiCollab | `1.6%` / `-` | Mitel MiCollab Use of Hard-coded Credentials Vulnerability | `2026-12-18` | `693a670fe9aa` |
| **HIGH** | [CVE-2026-134164](https://github.com/advisories/GHSA-gvwc-5hr5-44p8) | `GITHUB_GHSA` | npm: probe-image-size (<= 7.4.… | `1.2%` / `7.5` | probe-image-size EXIF sub-IFD fan-out blocks the event lo… | `2026-12-21` | `3bd547d83cab` |
| **KEV / CRITICAL** | [CVE-2026-152070](https://nvd.nist.gov/vuln/detail/CVE-2026-152070) | `CISA_KEV` | Acronis: Acronis Backup | `1.1%` / `-` | Acronis Backup Improper Authorization Vulnerability | `2026-12-18` | `09f02bddfa9e` |
| **KEV / CRITICAL** | [CVE-2026-155117](https://nvd.nist.gov/vuln/detail/CVE-2026-155117) | `CISA_KEV` | Mitel: MiCollab | `0.6%` / `-` | Mitel MiCollab Untrusted Search Path Vulnerability | `2026-12-18` | `a89b5ddd80a7` |
| **HIGH** | [CVE-2026-110803](https://github.com/advisories/GHSA-xfv2-cqh5-2wc4) | `GITHUB_GHSA` | maven: com.vaadin:vaadin-server… | `0.3%` / `8.7` | Vaadin Framework 8 session lock leak allows denial of ser… | `2026-12-21` | `f58e78d284bc` |

---

Run automated SBOM ecosystem, ransomware-flag, and EPSS threshold alerting via the hosted Apify Actor at [https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff](https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff), or request managed SOC/DevSecOps briefings at [https://pastlight.dev/](https://pastlight.dev/).
