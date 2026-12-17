from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import time

APIFY_ACTOR_URL = "https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff"
PASTLIGHT_URL = "https://pastlight.dev/"
FETCHER_PATH = pathlib.Path(__file__).resolve().parent / "fetch_cves.py"


def escape_cell(value: object, max_len: int = 80) -> str:
    text = str(value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()
    text = " ".join(text.split())
    if len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text or "-"


def format_epss(score: object) -> str:
    if isinstance(score, (int, float)):
        return f"{score * 100:.1f}%"
    return "-"


def format_cvss(score: object) -> str:
    if isinstance(score, (int, float)):
        return f"{score:.1f}"
    return "-"


def fetch_records(days: int, limit: int, timeout: float, retries: int = 3, retry_delay: float = 3.0) -> list[dict]:
    cmd = [
        sys.executable,
        "-B",
        str(FETCHER_PATH),
        "--days",
        str(days),
        "--limit",
        str(limit),
        "--timeout",
        str(timeout),
        "--json",
    ]
    last_err = ""
    for attempt in range(retries):
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            records = data if isinstance(data, list) else data.get("records") if isinstance(data, dict) else None
            if isinstance(records, list) and len(records) > 0:
                return [row for row in records if isinstance(row, dict)]
            last_err = "empty advisories payload from fetch_cves.py"
        else:
            last_err = (proc.stderr or proc.stdout).strip()[:300]
        if attempt + 1 < retries:
            time.sleep(retry_delay)
    raise RuntimeError(f"failed to fetch CISA KEV / GHSA advisories: {last_err}")


def select_top_records(records: list[dict], top_n: int) -> list[dict]:
    deduped: list[dict] = []
    seen: set[str] = set()
    for row in records:
        key = str(row.get("cve_id") or row.get("advisory_id") or "").strip()
        if not key or key in seen:
            continue
        seen.add(key)
        deduped.append(row)

    kev_rows = [r for r in deduped if bool(r.get("in_cisa_kev"))]
    ghsa_rows = [r for r in deduped if not bool(r.get("in_cisa_kev"))]

    for bucket in (kev_rows, ghsa_rows):
        bucket.sort(key=lambda r: str(r.get("cve_id") or r.get("advisory_id") or ""))
        bucket.sort(key=lambda r: -(r.get("epss_score") if isinstance(r.get("epss_score"), (int, float)) else -1.0))
        bucket.sort(key=lambda r: str(r.get("published_at_utc") or ""), reverse=True)
        bucket.sort(key=lambda r: (not bool(r.get("known_ransomware_use")), str(r.get("severity") or "").lower() != "critical"))

    selected: list[dict] = []
    i_k = 0
    i_g = 0
    while len(selected) < top_n and (i_k < len(kev_rows) or i_g < len(ghsa_rows)):
        if i_k < len(kev_rows):
            selected.append(kev_rows[i_k])
            i_k += 1
        if len(selected) < top_n and i_k < len(kev_rows):
            selected.append(kev_rows[i_k])
            i_k += 1
        if len(selected) < top_n and i_g < len(ghsa_rows):
            selected.append(ghsa_rows[i_g])
            i_g += 1
    return selected[:top_n]


def render_markdown(records: list[dict]) -> str:
    latest_pub = max((str(r.get("published_at_utc") or "") for r in records), default="n/a")
    kev_count = sum(1 for r in records if bool(r.get("in_cisa_kev")))
    ghsa_count = sum(1 for r in records if "GHSA" in str(r.get("source_system") or "").upper())
    ransom_count = sum(1 for r in records if bool(r.get("known_ransomware_use")))
    high_epss_count = sum(
        1 for r in records if isinstance(r.get("epss_score"), (int, float)) and r["epss_score"] >= 0.5
    )

    lines = [
        "# Live CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Index",
        "",
        "Auto-updated daily snapshot of cross-correlated **CISA Known Exploited Vulnerabilities (KEV)**, **GitHub Reviewed Security Advisories (GHSA)**, and live **FIRST.org EPSS** exploitation probability scores.",
        "",
        f"- **Featured Advisories:** `{len(records)}` (`In CISA KEV`: `{kev_count}`, `GHSA`: `{ghsa_count}`, `Known Ransomware`: `{ransom_count}`, `EPSS >= 50%`: `{high_epss_count}`)",
        f"- **Latest Advisory Publication (UTC):** `{latest_pub}`",
        f"- **Hosted Apify Actor (128 MB, Zero Proxy Cost, MCP & SOC/n8n Ready):** [apify.com/zhengheee/cisa-kev-ghsa-cve-diff]({APIFY_ACTOR_URL})",
        f"- **Managed Custom SBOM & Tech-Stack Zero-Day Watchlists:** [pastlight.dev]({PASTLIGHT_URL})",
        "",
        "## Latest 15 CISA KEV & Critical GHSA Vulnerabilities",
        "",
        "| Signal | CVE / Advisory | Source | Vendor / Package | EPSS / CVSS | Title | Published | SHA-256 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for r in records:
        flags: list[str] = []
        if r.get("in_cisa_kev"):
            flags.append("KEV")
        if r.get("known_ransomware_use"):
            flags.append("RANSOMWARE")
        sev = str(r.get("severity") or "").upper()
        if sev:
            flags.append(sev)
        signal_cell = f"**{' / '.join(flags[:2])}**" if flags else "-"

        cve = str(r.get("cve_id") or r.get("advisory_id") or "-").strip()
        url = str(r.get("source_url") or "").strip()
        id_cell = f"[{escape_cell(cve, 24)}]({url})" if url else escape_cell(cve, 24)
        src = escape_cell(r.get("source_system") or "-", 22)
        vendor = escape_cell(r.get("vendor_or_ecosystem") or "-", 18)
        prod = escape_cell(r.get("product_or_package") or "-", 26)
        target = escape_cell(f"{vendor}: {prod}", 42)
        epss_cvss = f"`{format_epss(r.get('epss_score'))}` / `{format_cvss(r.get('cvss_score'))}`"
        title = escape_cell(r.get("title") or "-", 58)
        pub = escape_cell(str(r.get("published_at_utc") or "")[:10], 12)
        sha = str(r.get("snapshot_sha256") or "")[:12] or "-"
        lines.append(
            f"| {signal_cell} | {id_cell} | `{src}` | {target} | {epss_cvss} | {title} | `{pub}` | `{sha}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"Run automated SBOM ecosystem, ransomware-flag, and EPSS threshold alerting via the hosted Apify Actor at [{APIFY_ACTOR_URL}]({APIFY_ACTOR_URL}), or request managed SOC/DevSecOps briefings at [{PASTLIGHT_URL}]({PASTLIGHT_URL}).",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="update_index.py")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--fetch-limit", type=int, default=30)
    parser.add_argument("--top", type=int, default=15)
    parser.add_argument("--timeout", type=float, default=25.0)
    parser.add_argument("--output", default="LIVE-KEV-GHSA.md")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    try:
        records = fetch_records(args.days, args.fetch_limit, args.timeout)
    except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    selected = select_top_records(records, args.top)
    if not selected:
        print("error: zero vulnerability advisories selected", file=sys.stderr)
        return 1

    rendered = render_markdown(selected)
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    previous = output_path.read_text(encoding="utf-8") if output_path.exists() else ""
    if rendered != previous:
        output_path.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"updated {output_path} ({len(selected)} advisories)")
    else:
        print(f"unchanged {output_path} ({len(selected)} advisories)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
