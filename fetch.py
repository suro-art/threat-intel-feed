"""Hourly threat intel fetcher.

Reads sources.yaml, pulls news (RSS/Atom) and CVE data (NVD API 2.0, CISA KEV),
de-duplicates, and writes:
  data/news/YYYY-MM-DD.json   - all new news items, by fetch day (UTC)
  data/cve/YYYY-MM-DD.json    - all new/updated CVEs, by fetch day (UTC)
  data/latest.json            - rolling window (default 24h) for the AI tool
  state/state.json            - last run time + seen IDs (for dedup)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import feedparser
import requests
import yaml

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
STATE_FILE = ROOT / "state" / "state.json"
UA = "threat-intel-feed/1.0 (+https://github.com)"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

NOW = datetime.now(timezone.utc)
TODAY = NOW.strftime("%Y-%m-%d")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- news

def fetch_news(sources: list[dict]) -> tuple[list[dict], list[str]]:
    items, errors = [], []
    for src in sources:
        try:
            resp = requests.get(src["url"], headers={"User-Agent": UA}, timeout=30)
            resp.raise_for_status()
            feed = feedparser.parse(resp.content)
        except Exception as e:  # one bad feed must not kill the run
            errors.append(f"news:{src['name']}: {e}")
            continue
        for entry in feed.entries:
            link = entry.get("link", "")
            uid = entry.get("id") or link or entry.get("title", "")
            published = None
            for key in ("published_parsed", "updated_parsed"):
                if entry.get(key):
                    published = iso(datetime(*entry[key][:6], tzinfo=timezone.utc))
                    break
            items.append({
                "id": "news:" + hashlib.sha256(uid.encode()).hexdigest()[:16],
                "type": "news",
                "source": src["name"],
                "title": entry.get("title", "").strip(),
                "url": link,
                "published": published,
                "summary": _clean(entry.get("summary", ""))[:2000],
                "tags": [t.get("term") for t in entry.get("tags", []) if t.get("term")],
                "fetched": iso(NOW),
            })
    return items, errors


def _clean(html: str) -> str:
    # Lightweight tag strip; good enough for summaries fed to an LLM.
    import re
    text = re.sub(r"<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", text).strip()


# --------------------------------------------------------------------------- CVE: NVD

def fetch_nvd(cfg: dict, since: datetime) -> tuple[list[dict], list[str]]:
    headers = {"User-Agent": UA}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    delay = 0.7 if "apiKey" in headers else 6.5  # NVD rate limits: 50 vs 5 req / 30s

    params = {
        "lastModStartDate": since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "lastModEndDate": NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    min_cvss = float(cfg.get("min_cvss", 0))
    out, errors = [], []
    while True:
        try:
            r = requests.get(NVD_URL, params=params, headers=headers, timeout=60)
            r.raise_for_status()
            body = r.json()
        except Exception as e:
            errors.append(f"cve:nvd: {e}")
            break
        for v in body.get("vulnerabilities", []):
            c = v["cve"]
            score, severity, vector = _cvss(c.get("metrics", {}))
            if score is not None and score < min_cvss:
                continue
            if score is None and min_cvss > 0:
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            out.append({
                "id": "cve:" + c["id"],
                "type": "cve",
                "source": "NVD",
                "cve_id": c["id"],
                "status": c.get("vulnStatus"),
                "published": c.get("published"),
                "last_modified": c.get("lastModified"),
                "cvss": score,
                "severity": severity,
                "vector": vector,
                "cwe": sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])}),
                "description": desc,
                "references": [ref["url"] for ref in c.get("references", [])][:10],
                "fetched": iso(NOW),
            })
        total = body.get("totalResults", 0)
        params["startIndex"] += body.get("resultsPerPage", 0) or 2000
        if params["startIndex"] >= total:
            break
        time.sleep(delay)
    return out, errors


def _cvss(metrics: dict):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            d = m["cvssData"]
            return d.get("baseScore"), d.get("baseSeverity") or m.get("baseSeverity"), d.get("vectorString")
    return None, None, None


# --------------------------------------------------------------------------- CVE: CISA KEV

def fetch_kev(cfg: dict) -> tuple[list[dict], list[str]]:
    try:
        r = requests.get(cfg["url"], headers={"User-Agent": UA}, timeout=60)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
    except Exception as e:
        return [], [f"cve:cisa_kev: {e}"]
    return [{
        "id": "kev:" + v["cveID"],
        "type": "kev",
        "source": "CISA KEV",
        "cve_id": v["cveID"],
        "vendor": v.get("vendorProject"),
        "product": v.get("product"),
        "title": v.get("vulnerabilityName"),
        "date_added": v.get("dateAdded"),
        "due_date": v.get("dueDate"),
        "ransomware_use": v.get("knownRansomwareCampaignUse"),
        "description": v.get("shortDescription"),
        "required_action": v.get("requiredAction"),
        "fetched": iso(NOW),
    } for v in vulns], []


# --------------------------------------------------------------------------- storage

def append_daily(kind: str, items: list[dict]) -> None:
    if not items:
        return
    path = DATA / kind / f"{TODAY}.json"
    existing = {i["id"]: i for i in load_json(path, [])}
    for i in items:
        existing[i["id"]] = i  # upsert: later CVE updates replace earlier copies
    save_json(path, list(existing.values()))


def build_latest(window_h: int) -> None:
    cutoff = NOW - timedelta(hours=window_h)
    latest = {"generated": iso(NOW), "window_hours": window_h, "news": [], "cve": []}
    for kind in ("news", "cve"):
        for day in range(2 + window_h // 24):
            path = DATA / kind / f"{(NOW - timedelta(days=day)).strftime('%Y-%m-%d')}.json"
            for item in load_json(path, []):
                if datetime.fromisoformat(item["fetched"].replace("Z", "+00:00")) >= cutoff:
                    latest[kind].append(item)
    latest["cve"].sort(key=lambda c: (c.get("type") != "kev", -(c.get("cvss") or 0)))
    latest["counts"] = {k: len(latest[k]) for k in ("news", "cve")}
    save_json(DATA / "latest.json", latest)


def main() -> int:
    cfg = yaml.safe_load((ROOT / "sources.yaml").read_text(encoding="utf-8"))
    settings = cfg.get("settings", {})
    state = load_json(STATE_FILE, {"last_run": None, "seen": {}})

    # NVD window: since last run (15-min overlap), or 24h on first run.
    last = state.get("last_run")
    since = (datetime.fromisoformat(last.replace("Z", "+00:00")) - timedelta(minutes=15)) if last \
        else NOW - timedelta(hours=24)
    since = max(since, NOW - timedelta(days=119))  # NVD max range is 120 days

    errors: list[str] = []
    news, e = fetch_news(cfg.get("news", []))
    errors += e

    cves: list[dict] = []
    cve_cfg = cfg.get("cve", {})
    if cve_cfg.get("nvd", {}).get("enabled"):
        got, e = fetch_nvd(cve_cfg["nvd"], since)
        cves += got
        errors += e
    if cve_cfg.get("cisa_kev", {}).get("enabled"):
        got, e = fetch_kev(cve_cfg["cisa_kev"])
        cves += got
        errors += e

    # Dedup. News & KEV: keep first sighting only. NVD: keep if lastModified changed.
    seen: dict = state.get("seen", {})
    def is_new(item):
        marker = item.get("last_modified") or "1"
        if seen.get(item["id"], {}).get("m") == marker:
            return False
        seen[item["id"]] = {"m": marker, "t": iso(NOW)}
        return True

    new_news = [i for i in news if is_new(i)]
    new_cves = [i for i in cves if is_new(i)]

    # First ever run: don't dump the whole KEV catalog (~1,400+ entries) as "new".
    if not last:
        recent = (NOW - timedelta(days=7)).strftime("%Y-%m-%d")
        new_cves = [c for c in new_cves if c["type"] != "kev" or (c.get("date_added") or "") >= recent]

    append_daily("news", new_news)
    append_daily("cve", new_cves)

    cutoff = iso(NOW - timedelta(days=int(settings.get("dedup_days", 30))))
    state["seen"] = {k: v for k, v in seen.items() if v["t"] >= cutoff or k.startswith("kev:")}
    state["last_run"] = iso(NOW)
    state["last_errors"] = errors
    save_json(STATE_FILE, state)

    build_latest(int(settings.get("latest_window_hours", 24)))

    print(f"[{iso(NOW)}] new news={len(new_news)} new/updated cve={len(new_cves)} errors={len(errors)}")
    for err in errors:
        print("  WARN", err, file=sys.stderr)
    # Fail only if *everything* failed, so partial outages still commit data.
    return 1 if errors and not news and not cves else 0


if __name__ == "__main__":
    sys.exit(main())
