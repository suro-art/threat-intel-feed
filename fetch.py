"""Hourly threat intel fetcher.

Reads sources.yaml, pulls news (RSS/Atom), CVEs (NVD API 2.0, CISA KEV) and
package advisories (OSV.dev), de-duplicates by ID, and writes:
  data/{news,cve,osv}/YYYY-MM-DD.json  - everything new, by fetch day (UTC)
  data/latest.json                     - rolling window for the AI tool
  state/state.json                     - last run time + seen IDs
  state/outbox.json                    - items not yet emailed (digest.py drains it)

Every item is new exactly once: once its ID is seen it is never re-emitted,
even if the source later updates it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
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
OUTBOX_FILE = ROOT / "state" / "outbox.json"
OUTBOX_CAP = 20000  # items can wait up to hold_max_hours (default 24 h) for an email
UA = "threat-intel-feed/1.0 (+https://github.com/suro-art/threat-intel-feed)"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_INDEX = "https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv"
OSV_API = "https://api.osv.dev/v1/vulns/"
SEV_RANK = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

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


def _clean(html: str) -> str:
    text = re.sub(r"<[^>]+>", " ", html or "")
    return re.sub(r"\s+", " ", text).strip()


# ---------------------------------------------------------------- zero-day / exploitation signals
_ITW = [(re.compile(p, re.I), label) for p, label in (
    (r"zero[- ]?days?\b|\b0[- ]?days?\b", "zero-day"),
    (r"exploit\w* (?:\S+ ){0,8}exists? in the wild", "exploit in the wild"),
    (r"exploited in the wild|in[- ]the[- ]wild exploitation|exploitation in the wild", "exploited in the wild"),
    (r"actively exploited|active(?:ly)? exploitation|under active (?:attack|exploitation)", "actively exploited"),
    (r"(?:has|have|had|may have) been exploited|(?:is|are) being (?:actively )?exploited|"
     r"exploited in (?:limited,? |targeted |real-world |ongoing )*attacks|exploited by (?:threat actors|attackers|hackers)",
     "exploited"),
    (r"mass[- ]exploit", "mass exploitation"),
    (r"emergency (?:patch|update|fix|security update)|out[- ]of[- ]band (?:patch|update|security update|fix)",
     "emergency patch"),
    (r"exploitation detected", "exploitation detected"),
)]
# Phrases that contain "zero day" but are not about exploitation.
_ITW_SCRUB = re.compile(r"zero[- ]?day (?:initiative|quest)|zeroday\.cloud|\bZDI\b|zero[- ]?day\.cloud", re.I)
# A signal in the same sentence as a negation ("not aware of ... being exploited") is ignored.
_ITW_NEG = re.compile(r"\b(?:not|no|never|unaware|without|isn't|aren't|hasn't|haven't|wasn't|weren't)\b", re.I)


def exploit_signals(*texts: str | None) -> list[str]:
    text = _ITW_SCRUB.sub(" ", " ".join(t for t in texts if t))
    found = set()
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        hits = {label for rx, label in _ITW if rx.search(sentence)}
        if hits and not _ITW_NEG.search(sentence):
            found |= hits
    return sorted(found)


# --------------------------------------------------------------------------- news

def fetch_news(sources: list[dict], max_age_h: int) -> tuple[list[dict], list[str]]:
    items, errors = [], []
    oldest = NOW - timedelta(hours=max_age_h)
    for src in sources:
        try:
            resp = requests.get(src["url"], headers={"User-Agent": UA}, timeout=30)
            resp.raise_for_status()
            feed = feedparser.parse(resp.content)
            if not feed.entries:
                raise ValueError("feed returned no entries")
        except Exception as e:  # one bad feed must not kill the run
            errors.append(f"news:{src['name']}: {e}")
            continue
        include = re.compile(src["include"], re.I) if src.get("include") else None
        exclude = re.compile(src["exclude"], re.I) if src.get("exclude") else None
        for entry in feed.entries:
            etitle = entry.get("title") or ""
            if (include and not include.search(etitle)) or (exclude and exclude.search(etitle)):
                continue
            published = None
            for key in ("published_parsed", "updated_parsed"):
                if entry.get(key):
                    published = datetime(*entry[key][:6], tzinfo=timezone.utc)
                    break
            if published and published < oldest:
                continue  # archive item, not news
            link = entry.get("link", "")
            uid = entry.get("id") or link or entry.get("title", "")
            summary = _clean(entry.get("summary", ""))
            title = (entry.get("title") or "").strip()
            if not title:  # e.g. Mastodon posts have no title
                title = summary[:140] + ("…" if len(summary) > 140 else "")
            items.append({
                "id": "news:" + hashlib.sha256(uid.encode()).hexdigest()[:16],
                "type": "news",
                "source": src["name"],
                "title": title,
                "url": link,
                "published": iso(published) if published else None,
                "summary": summary[:2000],
                "exploited": exploit_signals(title, summary),
                "tags": [t.get("term") for t in entry.get("tags", []) if t.get("term")],
                "fetched": iso(NOW),
            })
    return items, errors


# --------------------------------------------------------------------------- CVE: NVD

def fetch_nvd(cfg: dict, since: datetime, kev_ids: set[str] | None = None) -> tuple[list[dict], list[str]]:
    """New NVD CVEs with CVSS >= min_cvss, plus any lower-scored (or unscored) CVE that is
    actively exploited: in CISA KEV (NVD's cisaExploitAdd, or kev_ids) or its description
    reports in-the-wild exploitation."""
    kev_ids = kev_ids or set()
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
    # NVD's lastModified feed also re-surfaces old CVEs when they are re-analysed;
    # only CVEs published recently count as "new".
    oldest = iso(NOW - timedelta(days=int(cfg.get("max_age_days", 30))))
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
            if c.get("vulnStatus") == "Rejected":
                continue
            if (c.get("published") or "")[:19] < oldest[:19]:
                continue
            score, severity, vector = _cvss(c.get("metrics", {}))
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            signals = exploit_signals(desc)
            if c.get("cisaExploitAdd") or c["id"] in kev_ids:
                signals = list(dict.fromkeys(signals + ["in CISA KEV"]))
            if min_cvss > 0 and (score is None or score < min_cvss) and not signals:
                continue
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
                "cpes": _cpes(c),
                "description": desc,
                "exploited": signals,
                "references": [ref["url"] for ref in c.get("references", [])][:10],
                "fetched": iso(NOW),
            })
        total = body.get("totalResults", 0)
        params["startIndex"] += body.get("resultsPerPage", 0) or 2000
        if params["startIndex"] >= total:
            break
        time.sleep(delay)
    return out, errors


def _cpes(cve: dict) -> list[str]:
    """Affected 'vendor:product' pairs from NVD's CPE configurations (empty until NVD analyses the CVE)."""
    out = set()
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    parts = m.get("criteria", "").split(":")
                    if len(parts) > 4:
                        out.add(f"{parts[3]}:{parts[4]}")
    return sorted(out)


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


# --------------------------------------------------------------------------- OSV.dev

def fetch_osv(cfg: dict, since: datetime, seen: dict) -> tuple[list[dict], list[str]]:
    ecos = set(cfg.get("ecosystems") or [])
    include_mal = cfg.get("include_malicious", True)
    min_rank = SEV_RANK.get(str(cfg.get("min_severity", "HIGH")).upper(), 3)
    cap = int(cfg.get("max_per_run", 300))
    since_s = iso(since)[:19]

    # modified_id.csv is sorted newest-first: "<modified ts>,<ecosystem>/<id>"
    candidates: list[tuple[str, str]] = []
    try:
        with requests.get(OSV_INDEX, headers={"User-Agent": UA}, timeout=120, stream=True) as r:
            r.raise_for_status()
            for line in r.iter_lines(decode_unicode=True):
                if not line:
                    continue
                ts, _, path = line.partition(",")
                if ts[:19] < since_s:
                    break
                eco, _, vid = path.rpartition("/")
                if ecos and eco not in ecos:
                    continue
                if vid.startswith("MAL-") and not include_mal:
                    continue
                if "osv:" + vid in seen:
                    continue
                candidates.append((eco, vid))
    except Exception as e:
        return [], [f"osv:index: {e}"]

    candidates = list(dict.fromkeys(candidates))
    out, errors = [], []
    sess = requests.Session()
    sess.headers["User-Agent"] = UA
    for n, (eco, vid) in enumerate(candidates):
        if n >= cap:
            errors.append(f"osv: lookup cap {cap} hit, {len(candidates) - cap} skipped")
            break
        try:
            r = sess.get(OSV_API + vid, timeout=30)
            r.raise_for_status()
            v = r.json()
        except Exception as e:
            errors.append(f"osv:{vid}: {e}")
            continue
        if (v.get("published") or "")[:19] < since_s:
            continue  # an old advisory that was merely re-indexed
        malicious = vid.startswith("MAL-")
        sev = ((v.get("database_specific") or {}).get("severity") or "").upper() or None
        if not malicious and SEV_RANK.get(sev or "", 0) < min_rank:
            continue
        pkgs = sorted({a["package"]["name"] for a in v.get("affected", []) if a.get("package", {}).get("name")})
        out.append({
            "id": "osv:" + vid,
            "type": "osv",
            "source": "OSV.dev",
            "osv_id": vid,
            "ecosystem": eco,
            "packages": pkgs[:20],
            "malicious": malicious,
            "severity": "MALICIOUS" if malicious else sev,
            "aliases": v.get("aliases", [])[:10],
            "title": v.get("summary") or _clean(v.get("details", ""))[:200],
            "description": _clean(v.get("details", ""))[:1500],
            "published": v.get("published"),
            "url": f"https://osv.dev/vulnerability/{vid}",
            "fetched": iso(NOW),
        })
    return out, errors


# --------------------------------------------------------------------------- storage

def append_daily(kind: str, items: list[dict]) -> None:
    if not items:
        return
    path = DATA / kind / f"{TODAY}.json"
    existing = {i["id"]: i for i in load_json(path, [])}
    for i in items:
        existing[i["id"]] = i
    save_json(path, list(existing.values()))


def build_latest(window_h: int) -> None:
    cutoff = NOW - timedelta(hours=window_h)
    kinds = ("news", "cve", "osv")
    latest = {"generated": iso(NOW), "window_hours": window_h, **{k: [] for k in kinds}}
    for kind in kinds:
        for day in range(2 + window_h // 24):
            path = DATA / kind / f"{(NOW - timedelta(days=day)).strftime('%Y-%m-%d')}.json"
            for item in load_json(path, []):
                if datetime.fromisoformat(item["fetched"].replace("Z", "+00:00")) >= cutoff:
                    latest[kind].append(item)
    latest["cve"].sort(key=lambda c: (c.get("type") != "kev", -(c.get("cvss") or 0)))
    latest["counts"] = {k: len(latest[k]) for k in kinds}
    # AI analyst briefings (written by assess.py) in the same window, newest first.
    briefings = []
    for day in range(2 + window_h // 24):
        path = DATA / "briefings" / f"{(NOW - timedelta(days=day)).strftime('%Y-%m-%d')}.json"
        briefings += [b for b in load_json(path, []) if b["generated"] >= iso(cutoff)]
    latest["briefings"] = sorted(briefings, key=lambda b: b["generated"], reverse=True)
    save_json(DATA / "latest.json", latest)


def main() -> int:
    cfg = yaml.safe_load((ROOT / "sources.yaml").read_text(encoding="utf-8"))
    settings = cfg.get("settings", {})
    state = load_json(STATE_FILE, {"last_run": None, "seen": {}})
    seen: dict = state.get("seen", {})

    # Look-back: since last run (15-min overlap); 24h on first run (2h for OSV,
    # whose change log is very high volume).
    last = state.get("last_run")
    since = (datetime.fromisoformat(last.replace("Z", "+00:00")) - timedelta(minutes=15)) if last \
        else NOW - timedelta(hours=24)
    since = max(since, NOW - timedelta(days=119))  # NVD max range is 120 days
    osv_since = since if last else NOW - timedelta(hours=2)

    errors: list[str] = []
    news, e = fetch_news(cfg.get("news", []), int(settings.get("news_max_age_hours", 48)))
    errors += e

    # Advisory sources without RSS (see advisories.py).
    import advisories
    adv = cfg.get("advisories", {})
    if adv.get("msrc", {}).get("enabled"):
        got, e = advisories.fetch_msrc(adv["msrc"], since if last else NOW - timedelta(hours=24))
        news += got
        errors += e
    if adv.get("broadcom", {}).get("enabled"):
        got, e = advisories.fetch_broadcom(adv["broadcom"], since if last else NOW - timedelta(days=7))
        news += got
        errors += e
    if adv.get("certin", {}).get("enabled"):
        got, e = advisories.fetch_certin(adv["certin"], int(settings.get("news_max_age_hours", 48)))
        news += got
        errors += e

    cves: list[dict] = []
    cve_cfg = cfg.get("cve", {})
    # KEV first: its CVE IDs let NVD keep exploited CVEs below the CVSS cut-off.
    kev_ids: set[str] = set()
    if cve_cfg.get("cisa_kev", {}).get("enabled"):
        got, e = fetch_kev(cve_cfg["cisa_kev"])
        kev_ids = {k["cve_id"] for k in got}
        cves += got
        errors += e
    if cve_cfg.get("nvd", {}).get("enabled"):
        got, e = fetch_nvd(cve_cfg["nvd"], since, kev_ids)
        cves += got
        errors += e

    osv: list[dict] = []
    if cfg.get("osv", {}).get("enabled"):
        osv, e = fetch_osv(cfg["osv"], osv_since, seen)
        errors += e

    # De-dup by ID only: an item is emitted once, ever (updates are not re-shared).
    def is_new(item):
        if item["id"] in seen:
            return False
        seen[item["id"]] = iso(NOW)
        return True

    new_news = [i for i in news if is_new(i)]
    new_cves = [i for i in cves if is_new(i)]
    new_osv = [i for i in osv if is_new(i)]

    # First ever run: mark the whole KEV catalog as seen but only surface the last 7 days.
    if not last:
        recent = (NOW - timedelta(days=7)).strftime("%Y-%m-%d")
        new_cves = [c for c in new_cves if c["type"] != "kev" or (c.get("date_added") or "") >= recent]

    # Older CVEs re-entering the feed (NVD scored / re-analysed them late): record what
    # changed, from NVD's change history, so the email can say so.
    late_days = int(settings.get("email_late_cve_days", 3))
    if late_days > 0:
        late_cut = iso(NOW - timedelta(days=late_days))[:19]
        late = {c["cve_id"]: c for c in new_cves if c["type"] == "cve" and (c.get("published") or "")[:19] < late_cut}
        if late:
            changes, e = advisories.nvd_changes(set(late), since - timedelta(hours=1))
            errors += e
            for cve_id, text in changes.items():
                late[cve_id]["changes"] = text

    append_daily("news", new_news)
    append_daily("cve", new_cves)
    append_daily("osv", new_osv)

    # Queue for the email digest (drained by digest.py after a successful send).
    outbox = load_json(OUTBOX_FILE, []) + new_news + new_cves + new_osv
    save_json(OUTBOX_FILE, outbox[-OUTBOX_CAP:])

    cutoff = iso(NOW - timedelta(days=int(settings.get("dedup_days", 30))))
    state["seen"] = {k: t for k, t in seen.items() if not k.startswith("news:") or t >= cutoff}
    state["last_run"] = iso(NOW)
    state["last_errors"] = errors
    save_json(STATE_FILE, state)

    build_latest(int(settings.get("latest_window_hours", 24)))

    print(f"[{iso(NOW)}] new news={len(new_news)} cve/kev={len(new_cves)} osv={len(new_osv)} "
          f"outbox={min(len(outbox), OUTBOX_CAP)} errors={len(errors)}")
    for err in errors:
        print("  WARN", err, file=sys.stderr)
    return 1 if errors and not news and not cves and not osv else 0


if __name__ == "__main__":
    sys.exit(main())
