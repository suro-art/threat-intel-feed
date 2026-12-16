"""Vendor / national advisory sources without RSS, plus NVD change history.

- Microsoft Patch Tuesday (MSRC CVRF API): Microsoft's own "Exploited: Yes" and
  "Publicly disclosed" flags, severity and KB numbers, per CVE.
- Broadcom / VMware security advisories (support portal JSON API).
- CERT-In advisories (Indian CERT; HTML list page).
- NVD CVE change history: what changed for older CVEs that re-enter the feed.

All return news-type items (except nvd_changes) so they flow through the same
de-dup, stack matching and digest sections as the RSS feeds.
"""

from __future__ import annotations

import html as htmllib
import os
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from fetch import NOW, UA, _clean, exploit_signals, iso

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
SEV_ORDER = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3}


# --------------------------------------------------------------------------- Microsoft

def fetch_msrc(cfg: dict, since: datetime) -> tuple[list[dict], list[str]]:
    """Microsoft-issued CVEs (CNA = Microsoft) revised since `since` that are exploited,
    publicly disclosed, or rated at least cfg.min_severity (default Critical)."""
    base = "https://api.msrc.microsoft.com/cvrf/v3.0"
    hdr = {"User-Agent": UA, "Accept": "application/json"}
    min_rank = SEV_ORDER.get(cfg.get("min_severity", "Critical"), 0)
    out, errors = [], []
    try:
        ups = requests.get(f"{base}/updates", headers=hdr, timeout=60).json().get("value", [])
    except Exception as e:
        return [], [f"msrc:updates: {e}"]
    since_s = iso(since)[:19]
    docs = [u for u in ups if (u.get("CurrentReleaseDate") or "")[:19] >= since_s
            and (u.get("ID") or "")[:4].isdigit() and int(u["ID"][:4]) >= NOW.year - 1]
    for u in docs:
        try:
            d = requests.get(u["CvrfUrl"], headers=hdr, timeout=120).json()
        except Exception as e:
            errors.append(f"msrc:{u.get('ID')}: {e}")
            continue
        for v in d.get("Vulnerability", []):
            notes = v.get("Notes", [])
            if not any(n.get("Type") == 8 and n.get("Value") == "Microsoft" for n in notes):
                continue  # third-party CVEs (Mariner, Linux, Chrome...) come via NVD/OSV
            revs = [r.get("Date", "") for r in v.get("RevisionHistory", [])]
            changed = max(revs or [""])[:19]
            if changed < since_s:
                continue
            flags = ";".join(t.get("Description", {}).get("Value", "") for t in v.get("Threats", []) if t.get("Type") == 1)
            exploited, disclosed = "Exploited:Yes" in flags, "Publicly Disclosed:Yes" in flags
            sevs = {t.get("Description", {}).get("Value") for t in v.get("Threats", []) if t.get("Type") == 3}
            sev = min((s for s in sevs if s in SEV_ORDER), key=SEV_ORDER.get, default="")
            if not (exploited or disclosed or (sev and SEV_ORDER[sev] <= min_rank)):
                continue
            cve = v.get("CVE")
            title = (v.get("Title") or {}).get("Value", "")
            family = next((n.get("Value") for n in notes if n.get("Type") == 7), "")
            kbs = sorted({(r.get("Description") or {}).get("Value") for r in v.get("Remediations", [])
                          if r.get("Type") == 2 and ((r.get("Description") or {}).get("Value") or "").isdigit()})
            cvss = max((s.get("BaseScore") or 0 for s in v.get("CVSSScoreSets", [])), default=0)
            tag = "EXPLOITED" if exploited else "PUBLICLY DISCLOSED" if disclosed else sev.upper()
            out.append({
                "id": f"msrc:{cve}:{'X' if exploited else ''}{'D' if disclosed else ''}",  # new item if status escalates
                "type": "news",
                "source": "Microsoft Patch Tuesday",
                "title": f"{cve} {title} [{tag}]",
                "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
                "published": changed + "Z",
                "summary": (f"{sev or 'Unrated'} · CVSS {cvss or 'n/a'} · Exploited: {'Yes' if exploited else 'No'} · "
                            f"Publicly disclosed: {'Yes' if disclosed else 'No'} · Product: {family or 'n/a'}"
                            + (f" · KB: {', '.join('KB' + k for k in kbs[:6])}" if kbs else "")
                            + f" · Release: {(d.get('DocumentTitle') or {}).get('Value', u['ID'])}"),
                "exploited": ["exploited (Microsoft)"] if exploited else [],
                "tags": [t for t in ("Microsoft", family) if t],
                "fetched": iso(NOW),
            })
    return out, errors


# --------------------------------------------------------------------------- Broadcom / VMware

def fetch_broadcom(cfg: dict, since: datetime) -> tuple[list[dict], list[str]]:
    url = "https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList"
    names = {"VC": "VMware Cloud Foundation", "VT": "VMware Tanzu", "ES": "Broadcom Enterprise Software",
             "SE": "Symantec Enterprise"}
    out, errors = [], []
    since_s = iso(since)[:19]
    for seg in cfg.get("segments", ["VC"]):
        body = {"pageNumber": 0, "pageSize": 25, "searchVal": "", "segment": seg,
                "sortInfo": {"column": "updated", "order": "DESC"}}
        try:
            r = requests.post(url, json=body, headers={"User-Agent": UA}, timeout=60)
            r.raise_for_status()
            rows = r.json().get("data", {}).get("list", [])
        except Exception as e:
            errors.append(f"broadcom:{seg}: {e}")
            continue
        for a in rows:
            if (a.get("updated") or "")[:19] < since_s:
                continue
            try:
                pub = datetime.strptime(a.get("published", ""), "%d %B %Y").replace(tzinfo=timezone.utc)
            except ValueError:
                pub = NOW
            title = a.get("title") or a.get("documentId")
            out.append({
                "id": f"bcm:{a.get('documentId')}",
                "type": "news",
                "source": f"Broadcom {names.get(seg, seg)} Advisories",
                "title": title,
                "url": a.get("notificationUrl"),
                "published": iso(pub),
                "summary": (f"Severity {a.get('severity', 'n/a')} · CVEs: {a.get('affectedCve') or 'n/a'} · "
                            f"Products: {a.get('supportProducts') or 'n/a'} · Workaround: {a.get('workAround') or 'n/a'}"),
                "exploited": exploit_signals(title),
                "tags": ["Broadcom", "VMware"] if seg == "VC" else ["Broadcom"],
                "fetched": iso(NOW),
            })
    return out, errors


# --------------------------------------------------------------------------- CERT-In

def fetch_certin(cfg: dict, max_age_h: int) -> tuple[list[dict], list[str]]:
    base = "https://www.cert-in.org.in/s2cMainServlet"
    hdr = {"User-Agent": "Mozilla/5.0 (compatible; " + UA + ")"}
    try:
        r = requests.get(base, params={"pageid": "PUBADVLIST02", "year": NOW.year}, headers=hdr, timeout=60)
        r.raise_for_status()
        page = r.content.decode("latin-1")
    except Exception as e:
        return [], [f"certin: {e}"]
    rows = re.findall(r'VLCODE=(CIAD-\d{4}-\d+)"[\s\S]*?\((\w+\s+\d{1,2},\s*\d{4})\)[\s\S]*?<span\s+style="padding-left[^>]*>([^<]+)</span>', page)
    oldest = NOW - timedelta(hours=max_age_h)
    out, errors, seen_codes = [], [], set()
    for code, date_s, title in rows:
        if code in seen_codes:
            continue
        seen_codes.add(code)
        try:
            pub = datetime.strptime(" ".join(date_s.split()), "%B %d, %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if pub < oldest - timedelta(days=1):  # list is date-only; allow a day of slack
            continue
        link = f"{base}?pageid=PUBVLNOTES02&VLCODE={code}"
        summary, cves = "", []
        try:  # detail page: CVE IDs + overview text
            dp = requests.get(link, headers=hdr, timeout=60).content.decode("latin-1")
            txt = _clean(dp)
            cves = list(dict.fromkeys(CVE_RE.findall(txt)))
            k = txt.find("Overview")
            summary = txt[k:k + 500] if k >= 0 else ""
        except Exception as e:
            errors.append(f"certin:{code}: {e}")
        title = htmllib.unescape(title.strip())
        out.append({
            "id": f"certin:{code}",
            "type": "news",
            "source": "CERT-In Advisories",
            "title": f"{code}: {title}",
            "url": link,
            "published": iso(pub),
            "summary": (summary + (" CVEs: " + ", ".join(cves[:30]) if cves else "")).strip(),
            "exploited": exploit_signals(title, summary),
            "tags": ["CERT-In"],
            "fetched": iso(NOW),
        })
        time.sleep(1)
    return out, errors


# --------------------------------------------------------------------------- NVD change history

def nvd_changes(cve_ids: set[str], since: datetime) -> tuple[dict[str, str], list[str]]:
    """{cve_id: 'NVD Initial Analysis: CVSS v3.1 added (9.8); affected products (CPE) added; ...'}
    for the given CVEs, from NVD's change history in [since, now]."""
    if not cve_ids:
        return {}, []
    url = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
    headers = {"User-Agent": UA}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    delay = 0.7 if "apiKey" in headers else 6.5
    params = {"changeStartDate": since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
              "changeEndDate": NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
              "resultsPerPage": 5000, "startIndex": 0}
    events: dict[str, list[dict]] = {}
    errors = []
    while True:
        try:
            r = requests.get(url, params=params, headers=headers, timeout=90)
            r.raise_for_status()
            body = r.json()
        except Exception as e:
            errors.append(f"nvd-history: {e}")
            break
        for c in body.get("cveChanges", []):
            ch = c["change"]
            if ch["cveId"] in cve_ids:
                events.setdefault(ch["cveId"], []).append(ch)
        params["startIndex"] += body.get("resultsPerPage", 0) or 5000
        if params["startIndex"] >= body.get("totalResults", 0):
            break
        time.sleep(delay)
    return {cve: _describe(evs) for cve, evs in events.items()}, errors


def _describe(evs: list[dict]) -> str:
    names = list(dict.fromkeys(e.get("eventName", "Change") for e in evs))
    who = {e.get("sourceIdentifier", "") for e in evs}
    by = "NVD" if who <= {"nvd@nist.gov"} else ", ".join(sorted(w.split("@")[0] for w in who if w)) or "NVD"
    acts: dict[str, list[str]] = {}
    for e in evs:
        for d in e.get("details", []):
            t, a = d.get("type", "field"), (d.get("action") or "Changed").lower()
            label = {"CPE Configuration": "affected products (CPE)", "Reference Type": "reference tags",
                     "CWE": "weakness (CWE)", "Description": "description"}.get(t, t)
            if t.startswith("CVSS"):
                new = re.search(r"\b(AV:\S+)", d.get("newValue") or "")
                old = re.search(r"\b(AV:\S+)", d.get("oldValue") or "")
                label = f"{t} score" + (" re-scored" if a == "changed" else "")
                if a == "changed" and old and new:
                    label += f" ({old.group(1)[:30]}… → {new.group(1)[:30]}…)"
            acts.setdefault(a, [])
            if label not in acts[a]:
                acts[a].append(label)
    parts = [f"{a} {', '.join(ls[:4])}" for a, ls in acts.items()]
    return f"{by} {' + '.join(names)}: " + ("; ".join(parts) if parts else "record updated")
