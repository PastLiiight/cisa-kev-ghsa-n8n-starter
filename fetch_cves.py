import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
GITHUB_GHSA_URL = "https://api.github.com/advisories"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
APIFY_ACTOR_URL = "https://apify.com/zhengheee/cisa-kev-ghsa-cve-diff"
PASTLIGHT_URL = "https://pastlight.dev/"
USER_AGENT = "cisa-kev-ghsa-n8n-starter/1.0 (+https://pastlight.dev/)"

ALL_SEVERITIES = ("critical", "high", "medium", "low")


def clean_text(val) -> str:
    if val is None:
        return ""
    return re.sub(r"\s+", " ", str(val)).strip()


def parse_number(val) -> float | None:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def normalize_utc_date(raw) -> str | None:
    text = clean_text(raw)
    if not text:
        return None
    m_ymd = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", text)
    if m_ymd:
        return f"{m_ymd.group(1)}-{m_ymd.group(2)}-{m_ymd.group(3)}T00:00:00Z"
    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def compute_snapshot_sha256(record: dict) -> str:
    canonical = {
        "advisory_id": record["advisory_id"],
        "cve_id": record["cve_id"],
        "source_system": record["source_system"],
        "severity": record["severity"],
        "in_cisa_kev": record["in_cisa_kev"],
        "known_ransomware_use": record["known_ransomware_use"],
        "forensic_triage_required": record["forensic_triage_required"],
        "cvss_score": record["cvss_score"],
        "vendor_or_ecosystem": record["vendor_or_ecosystem"],
        "product_or_package": record["product_or_package"],
        "title": record["title"],
        "required_action_or_patch": record["required_action_or_patch"],
        "published_at_utc": record["published_at_utc"],
        "due_date_utc": record["due_date_utc"],
        "cwes": record["cwes"],
        "source_url": record["source_url"],
    }
    raw = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def request_json(
    url: str,
    timeout: float,
    extra_headers: dict[str, str] | None = None,
    max_attempts: int = 3,
):
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if extra_headers:
        headers.update(extra_headers)
    last_exc: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:260]
            except OSError:
                pass
            if (exc.code == 429 or exc.code >= 500) and attempt < max_attempts:
                time.sleep(0.9 * attempt)
                last_exc = RuntimeError(f"HTTP {exc.code}: {err_body}")
                continue
            raise RuntimeError(f"HTTP {exc.code}: {err_body}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_exc = exc
            if attempt < max_attempts:
                time.sleep(0.9 * attempt)
                continue
            raise RuntimeError(str(exc)) from exc
    raise RuntimeError(str(last_exc or "upstream request failed"))


def extract_primary_url(notes: str, cve_id: str) -> str:
    urls = re.findall(r"https?://[^\s;]+", str(notes or ""))
    for u in urls:
        if "nvd.nist.gov/vuln/detail/" in u:
            return u
    for u in urls:
        if "cisa.gov/news-events/directives/bod-" not in u:
            return u
    if cve_id:
        return f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={urllib.parse.quote(cve_id, safe='')}"
    return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def normalize_kev_entry(entry: dict) -> tuple[dict, str] | None:
    if not isinstance(entry, dict):
        return None
    cve_id = clean_text(entry.get("cveID")).upper()
    if not cve_id:
        return None

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    published_at = normalize_utc_date(entry.get("dateAdded")) or now_iso
    due_date = normalize_utc_date(entry.get("dueDate"))
    ransomware = clean_text(entry.get("knownRansomwareCampaignUse")).lower() == "known"
    forensic = clean_text(entry.get("forensicTriage")).lower() == "yes"
    cwes: list[str] = []
    for c in entry.get("cwes") or []:
        tok = clean_text(c)
        if tok and tok not in cwes:
            cwes.append(tok)

    record = {
        "advisory_id": cve_id,
        "cve_id": cve_id,
        "source_system": "CISA_KEV",
        "severity": "critical",
        "in_cisa_kev": True,
        "known_ransomware_use": ransomware,
        "forensic_triage_required": forensic,
        "cvss_score": None,
        "epss_score": None,
        "epss_percentile": None,
        "vendor_or_ecosystem": clean_text(entry.get("vendorProject")) or "Unknown",
        "product_or_package": clean_text(entry.get("product")) or "Unknown",
        "title": clean_text(entry.get("vulnerabilityName")) or cve_id,
        "required_action_or_patch": clean_text(entry.get("requiredAction"))
        or "Apply vendor mitigations per CISA KEV.",
        "published_at_utc": published_at,
        "due_date_utc": due_date,
        "cwes": cwes,
        "source_url": extract_primary_url(entry.get("notes", ""), cve_id),
    }
    record["snapshot_sha256"] = compute_snapshot_sha256(record)
    haystack = " ".join(
        [
            cve_id,
            record["vendor_or_ecosystem"],
            record["product_or_package"],
            record["title"],
            clean_text(entry.get("shortDescription")),
            record["required_action_or_patch"],
            " ".join(cwes),
        ]
    ).lower()
    return record, haystack


def extract_ghsa_cvss(adv: dict) -> float | None:
    sevs = adv.get("cvss_severities") if isinstance(adv.get("cvss_severities"), dict) else {}
    v4 = sevs.get("cvss_v4") if isinstance(sevs.get("cvss_v4"), dict) else {}
    v3 = sevs.get("cvss_v3") if isinstance(sevs.get("cvss_v3"), dict) else {}
    base = adv.get("cvss") if isinstance(adv.get("cvss"), dict) else {}
    for raw in (v4.get("score"), v3.get("score"), base.get("score")):
        num = parse_number(raw)
        if num is not None and num > 0:
            return num
    return None


def normalize_ghsa_advisory(adv: dict, kev_by_cve: dict[str, dict]) -> tuple[dict, str, str] | None:
    if not isinstance(adv, dict):
        return None
    ghsa_id = clean_text(adv.get("ghsa_id"))
    if not ghsa_id:
        return None

    cve_raw = clean_text(adv.get("cve_id")).upper()
    cve_id = cve_raw or None
    kev_rec = kev_by_cve.get(cve_id) if cve_id else None

    vulns = adv.get("vulnerabilities") if isinstance(adv.get("vulnerabilities"), list) else []
    ecosystem = "other"
    pkg_names: list[str] = []
    patch_hints: list[str] = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        pkg_obj = v.get("package") if isinstance(v.get("package"), dict) else {}
        eco = clean_text(pkg_obj.get("ecosystem")).lower()
        pkg = clean_text(pkg_obj.get("name"))
        if eco and ecosystem == "other":
            ecosystem = eco
        v_range = clean_text(v.get("vulnerable_version_range"))
        patched = clean_text(v.get("first_patched_version"))
        if pkg:
            label = f"{pkg} ({v_range})" if v_range else pkg
            if label not in pkg_names:
                pkg_names.append(label)
        if pkg and patched:
            hint = f"Upgrade {pkg} to >= {patched}"
            if hint not in patch_hints:
                patch_hints.append(hint)

    product_or_package = (
        "; ".join(pkg_names[:3]) + (f" (+{len(pkg_names) - 3})" if len(pkg_names) > 3 else "")
        if pkg_names
        else "Unspecified package"
    )

    sev_raw = clean_text(adv.get("severity")).lower()
    severity = sev_raw if sev_raw in ALL_SEVERITIES else "high"
    if kev_rec and severity != "critical":
        severity = "critical"

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    published_at = (
        normalize_utc_date(adv.get("published_at"))
        or normalize_utc_date(adv.get("updated_at"))
        or now_iso
    )

    cwes: list[str] = []
    for c in adv.get("cwes") or []:
        tok = clean_text(c.get("cwe_id") if isinstance(c, dict) else c)
        if tok and tok not in cwes:
            cwes.append(tok)
    if kev_rec:
        for tok in kev_rec["cwes"]:
            if tok not in cwes:
                cwes.append(tok)

    epss_obj = adv.get("epss") if isinstance(adv.get("epss"), dict) else {}
    epss_score = parse_number(epss_obj.get("percentage"))
    epss_pct = parse_number(epss_obj.get("percentile"))

    if kev_rec:
        prefix = f"{'; '.join(patch_hints[:2])}. " if patch_hints else ""
        action_text = f"{prefix}{kev_rec['required_action_or_patch']}"
    elif patch_hints:
        action_text = "; ".join(patch_hints[:3])
    else:
        action_text = "No patched version published yet; apply vendor mitigations or restrict exposure."

    record = {
        "advisory_id": ghsa_id,
        "cve_id": cve_id,
        "source_system": "CISA_KEV+GITHUB_GHSA" if kev_rec else "GITHUB_GHSA",
        "severity": severity,
        "in_cisa_kev": bool(kev_rec),
        "known_ransomware_use": bool(kev_rec["known_ransomware_use"]) if kev_rec else False,
        "forensic_triage_required": bool(kev_rec["forensic_triage_required"]) if kev_rec else False,
        "cvss_score": extract_ghsa_cvss(adv),
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "vendor_or_ecosystem": ecosystem,
        "product_or_package": product_or_package,
        "title": clean_text(adv.get("summary")) or ghsa_id,
        "required_action_or_patch": action_text,
        "published_at_utc": published_at,
        "due_date_utc": kev_rec["due_date_utc"] if kev_rec else None,
        "cwes": cwes,
        "source_url": clean_text(adv.get("html_url"))
        or f"https://github.com/advisories/{urllib.parse.quote(ghsa_id, safe='')}",
    }
    record["snapshot_sha256"] = compute_snapshot_sha256(record)
    haystack = " ".join(
        [
            ghsa_id,
            cve_id or "",
            ecosystem,
            product_or_package,
            record["title"],
            clean_text(adv.get("description"))[:1200],
            action_text,
            " ".join(cwes),
        ]
    ).lower()
    return record, haystack, ecosystem


def fetch_kev_catalog(timeout: float) -> tuple[list[tuple[dict, str]], dict[str, dict], str]:
    payload = request_json(CISA_KEV_URL, timeout=timeout)
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else []
    items: list[tuple[dict, str]] = []
    by_cve: dict[str, dict] = {}
    for entry in vulns or []:
        parsed = normalize_kev_entry(entry)
        if not parsed:
            continue
        items.append(parsed)
        by_cve[parsed[0]["cve_id"]] = parsed[0]
    version = clean_text(payload.get("catalogVersion")) if isinstance(payload, dict) else ""
    return items, by_cve, version


def fetch_ghsa_advisories(severity: str, ecosystem: str, timeout: float) -> list[dict]:
    params = {"type": "reviewed", "per_page": "100"}
    if severity in ("critical", "high"):
        params["severity"] = severity
    if ecosystem:
        params["ecosystem"] = ecosystem.lower()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"{GITHUB_GHSA_URL}?{urllib.parse.urlencode(params)}"
    payload = request_json(url, timeout=timeout, extra_headers=headers)
    return payload if isinstance(payload, list) else []


def enrich_with_epss(records: list[dict], timeout: float) -> None:
    cves = sorted(
        {
            r["cve_id"]
            for r in records
            if r.get("cve_id") and (r.get("epss_score") is None or r.get("epss_percentile") is None)
        }
    )
    if not cves:
        return
    epss_map: dict[str, tuple[float | None, float | None]] = {}
    for i in range(0, len(cves), 80):
        chunk = ",".join(cves[i : i + 80])
        url = f"{FIRST_EPSS_URL}?cve={urllib.parse.quote(chunk, safe=',')}"
        payload = request_json(url, timeout=timeout)
        rows = payload.get("data") if isinstance(payload, dict) else []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            cve = clean_text(row.get("cve")).upper()
            if cve:
                epss_map[cve] = (parse_number(row.get("epss")), parse_number(row.get("percentile")))
    for rec in records:
        cve = rec.get("cve_id")
        if cve and cve in epss_map:
            score, pct = epss_map[cve]
            if rec["epss_score"] is None and score is not None:
                rec["epss_score"] = score
            if rec["epss_percentile"] is None and pct is not None:
                rec["epss_percentile"] = pct


def merge_buckets(buckets: list[list[dict]], limit: int) -> list[dict]:
    non_empty = [b for b in buckets if b]
    if not non_empty:
        return []
    cursors = [0] * len(non_empty)
    selected: list[dict] = []
    seen: set[str] = set()
    while len(selected) < limit:
        progressed = False
        for idx, bucket in enumerate(non_empty):
            if len(selected) >= limit:
                break
            while cursors[idx] < len(bucket):
                cand = bucket[cursors[idx]]
                cursors[idx] += 1
                key = cand["cve_id"] or cand["advisory_id"]
                if key in seen:
                    continue
                seen.add(key)
                selected.append(cand)
                progressed = True
                break
        if not progressed:
            break
    selected.sort(
        key=lambda r: (r["published_at_utc"], 1 if r["in_cisa_kev"] else 0, r["advisory_id"]),
        reverse=True,
    )
    return selected


def execute_fetch(
    days: int = 30,
    keyword: str = "",
    ecosystem: str = "",
    severity: str = "all",
    only_ransomware: bool = False,
    min_epss: float = 0.0,
    limit: int = 20,
    source: str = "all",
    timeout: float = 20.0,
) -> tuple[list[dict], dict[str, str], str]:
    clamped_days = max(1, min(365, int(days)))
    clamped_limit = max(1, min(100, int(limit)))
    clamped_epss = max(0.0, min(1.0, float(min_epss)))
    kw_lower = clean_text(keyword).lower()
    eco_lower = clean_text(ecosystem).lower()
    allowed_sevs = (severity,) if severity in ("critical", "high") else ("critical", "high")
    cutoff_iso = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=clamped_days)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    need_kev = source in ("all", "kev", "ghsa")
    need_ghsa = source in ("all", "ghsa")
    errors: dict[str, str] = {}

    kev_items: list[tuple[dict, str]] = []
    kev_by_cve: dict[str, dict] = {}
    catalog_version = ""
    raw_ghsa: list[dict] | None = None

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        kev_fut = pool.submit(fetch_kev_catalog, timeout) if need_kev else None
        ghsa_fut = (
            pool.submit(fetch_ghsa_advisories, severity, eco_lower, timeout)
            if need_ghsa
            else None
        )
        if kev_fut:
            try:
                kev_items, kev_by_cve, catalog_version = kev_fut.result()
            except Exception as exc:
                if source in ("all", "kev"):
                    errors["CISA_KEV"] = str(exc)
        if ghsa_fut:
            try:
                raw_ghsa = ghsa_fut.result()
            except Exception as exc:
                errors["GITHUB_GHSA"] = str(exc)

    if not kev_items and raw_ghsa is None and errors:
        raise RuntimeError(f"All vulnerability feeds failed: {json.dumps(errors)}")

    ghsa_records: list[dict] = []
    ghsa_cves: set[str] = set()
    if source in ("all", "ghsa") and isinstance(raw_ghsa, list):
        for adv in raw_ghsa:
            parsed = normalize_ghsa_advisory(adv, kev_by_cve)
            if not parsed:
                continue
            rec, hay, rec_eco = parsed
            if rec["published_at_utc"] < cutoff_iso:
                continue
            if rec["severity"] not in allowed_sevs:
                continue
            if only_ransomware and not rec["known_ransomware_use"]:
                continue
            if eco_lower and rec_eco != eco_lower:
                continue
            if kw_lower and kw_lower not in hay:
                continue
            ghsa_records.append(rec)
            if rec["cve_id"]:
                ghsa_cves.add(rec["cve_id"])

    kev_records: list[dict] = []
    if source in ("all", "kev") and kev_items:
        for rec, hay in kev_items:
            if rec["cve_id"] in ghsa_cves:
                continue
            if rec["published_at_utc"] < cutoff_iso:
                continue
            if rec["severity"] not in allowed_sevs:
                continue
            if only_ransomware and not rec["known_ransomware_use"]:
                continue
            if eco_lower:
                continue
            if kw_lower and kw_lower not in hay:
                continue
            kev_records.append(rec)
        kev_records.sort(key=lambda r: r["published_at_utc"], reverse=True)

    pool_limit = min(150, clamped_limit * 3) if clamped_epss > 0 else clamped_limit
    candidates = merge_buckets([kev_records, ghsa_records], pool_limit)
    try:
        enrich_with_epss(candidates, timeout)
    except Exception as exc:
        errors["FIRST_EPSS"] = str(exc)

    if clamped_epss > 0:
        records = [
            r for r in candidates if r["epss_score"] is not None and r["epss_score"] >= clamped_epss
        ][:clamped_limit]
    else:
        records = candidates[:clamped_limit]

    return records, errors, catalog_version


def escape_cell(text: str, max_len: int = 75) -> str:
    cleaned = clean_text(text).replace("|", "\\|")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned or "-"


def render_markdown(
    records: list[dict],
    days: int,
    keyword: str,
    ecosystem: str,
    severity: str,
    source: str,
    catalog_version: str,
    errors: dict[str, str],
) -> str:
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    kev_hits = sum(1 for r in records if r["in_cisa_kev"])
    rw_hits = sum(1 for r in records if r["known_ransomware_use"])
    lines = [
        "# CISA KEV, GitHub GHSA & EPSS Zero-Day Threat Brief",
        "",
        f"- **Generated (UTC):** `{now_utc}`",
        f"- **Feeds Queried:** `{source}` (CISA KEV `{catalog_version or 'live'}` + GitHub GHSA + FIRST.org EPSS)",
        f"- **Lookback Window:** `{days}` day(s) | **Severity:** `{severity}` | **Ecosystem:** `{ecosystem or 'all'}` | **Keyword:** `{keyword or 'none'}`",
        f"- **Matched Advisories:** `{len(records)}` (`In CISA KEV`: `{kev_hits}`, `Known Ransomware`: `{rw_hits}`)",
        "",
    ]
    if errors:
        lines.append("## Upstream Warnings")
        lines.append("")
        for name, msg in errors.items():
            lines.append(f"- `{name}`: {clean_text(msg)}")
        lines.append("")

    lines.append("## Latest Advisories")
    lines.append("")
    if not records:
        lines.append("No matching vulnerabilities were found for the current filters.")
        lines.append("")
    else:
        lines.append(
            "| Source | ID / CVE | Severity | KEV | Ransomware | EPSS | Vendor / Eco | Product / Pkg | Due (UTC) | Title | Link |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for r in records:
            id_text = (
                f"{r['advisory_id']} ({r['cve_id']})"
                if r["cve_id"] and r["cve_id"] != r["advisory_id"]
                else r["advisory_id"]
            )
            epss_text = f"{r['epss_score'] * 100:.1f}%" if r["epss_score"] is not None else "-"
            due_text = r["due_date_utc"][:10] if r["due_date_utc"] else "-"
            lines.append(
                f"| `{r['source_system']}` "
                f"| `{escape_cell(id_text, 34)}` "
                f"| **{r['severity'].upper()}** "
                f"| {'YES' if r['in_cisa_kev'] else 'no'} "
                f"| {'YES' if r['known_ransomware_use'] else 'no'} "
                f"| `{epss_text}` "
                f"| {escape_cell(r['vendor_or_ecosystem'], 22)} "
                f"| {escape_cell(r['product_or_package'], 34)} "
                f"| `{due_text}` "
                f"| {escape_cell(r['title'], 64)} "
                f"| [view]({r['source_url']}) |"
            )
        lines.append("")

    lines.extend(
        [
            "## Hosted Cloud Actor & Automated n8n / MCP Threat Pipelines",
            "",
            f"Run this unified KEV + GHSA + EPSS feed on demand in `128 MB` cloud containers with zero proxy fees, deterministic `snapshot_sha256` diff tracking, and instant n8n/Make/MCP API endpoints on Apify Store: [{APIFY_ACTOR_URL}]({APIFY_ACTOR_URL})",
            "",
            f"Need a managed **$299/mo Custom SBOM & Tech-Stack Zero-Day Watchlist** (tracking your exact vendors, dependency graphs, and CISA BOD deadlines with Slack, PagerDuty, email, and webhook alerts)? Visit [{PASTLIGHT_URL}]({PASTLIGHT_URL}).",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="fetch_cves.py")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--keyword", default="")
    parser.add_argument("--ecosystem", default="")
    parser.add_argument("--severity", choices=("all", "critical", "high"), default="all")
    parser.add_argument("--ransomware", action="store_true")
    parser.add_argument("--min-epss", type=float, default=0.0)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--source", choices=("all", "kev", "ghsa"), default="all")
    parser.add_argument("--output", default="")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=float, default=20.0)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        records, errors, catalog_version = execute_fetch(
            days=args.days,
            keyword=args.keyword,
            ecosystem=args.ecosystem,
            severity=args.severity,
            only_ransomware=args.ransomware,
            min_epss=args.min_epss,
            limit=args.limit,
            source=args.source,
            timeout=args.timeout,
        )
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    if args.json:
        rendered = json.dumps(records, indent=2, ensure_ascii=False) + "\n"
    else:
        rendered = render_markdown(
            records=records,
            days=max(1, min(365, int(args.days))),
            keyword=clean_text(args.keyword),
            ecosystem=clean_text(args.ecosystem),
            severity=args.severity,
            source=args.source,
            catalog_version=catalog_version,
            errors=errors,
        )

    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
