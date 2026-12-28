"""Email everything in state/outbox.json as one digest, then empty the outbox.

- Nothing in the outbox -> no email.
- Send fails -> outbox is kept and goes out with the next run (nothing lost,
  nothing sent twice).
- If a TECH_STACK secret is set, the email leads with "Affecting your stack" and
  lists everything else as short one-liners. Stack matches are computed in memory
  only and never written to disk.

Config (env vars, from GitHub repo secrets):
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASS
  DIGEST_TO      comma-separated recipients
  DIGEST_FROM    optional, defaults to SMTP_USER
  TECH_STACK     optional, see docs/tech-stack-template.txt

`--dry-run` writes digest_preview.html and leaves the outbox untouched.
"""

from __future__ import annotations

import json
import os
import re
import smtplib
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import stack as stackmod  # noqa: E402
from fetch import exploit_signals  # noqa: E402

OUTBOX_FILE = ROOT / "state" / "outbox.json"
WORK_FILE = ROOT / ".work" / "ai.json"
REPO_URL = "https://github.com/suro-art/threat-intel-feed"
IST = timezone(timedelta(hours=5, minutes=30))

# No truncation: every item is listed in the email (UNLIMITED keeps the slicing code simple).
UNLIMITED = 10**9
MAX_CARDS = UNLIMITED
MAX_ONELINERS = UNLIMITED
MAX_NEWS_PER_SOURCE = 15   # "News & research" keeps a per-source cap (by request)
MAX_STACK_NEWS = UNLIMITED
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
SEV_COLOR = {"CRITICAL": "#b42318", "HIGH": "#c4320a", "MEDIUM": "#b54708", "MODERATE": "#b54708",
             "LOW": "#475467", "MALICIOUS": "#7a2e0e"}
PRIO_COLOR = {"P1": "#b42318", "P2": "#c4320a", "P3": "#b54708", "P4": "#475467"}

e = lambda s: escape(str(s or ""))


# --------------------------------------------------------------------------- item helpers

def _prio(i: dict) -> int:
    return int((i.get("_ai") or {}).get("priority", "P9")[1:])


def _sort_key(i: dict):
    order = {"kev": 0, "osv": 1, "cve": 2}
    return (_prio(i), order.get(i["type"], 3), -(i.get("cvss") or 0))


def _link(i: dict) -> str:
    if i["type"] in ("kev", "cve"):
        return f"https://nvd.nist.gov/vuln/detail/{i['cve_id']}"
    return i.get("url") or ""


def _label(i: dict) -> str:
    if i["type"] == "kev":
        return i["cve_id"]
    if i["type"] == "cve":
        return i["cve_id"]
    return ", ".join(i.get("packages", [])[:2]) if i.get("malicious") else i["osv_id"]


def _tag(i: dict) -> str:
    if i["type"] == "kev":
        return f"EXPLOITED · {i.get('vendor')} {i.get('product')}"
    if i["type"] == "cve":
        return f"CVSS {i.get('cvss')} {i.get('severity') or ''}".strip()
    if i.get("malicious"):
        return f"MALICIOUS · {i.get('ecosystem')}"
    return f"{i.get('severity')} · {i.get('ecosystem')} · {', '.join(i.get('packages', [])[:2])}"


def _desc(i: dict) -> str:
    if i["type"] == "kev":
        return i.get("description") or i.get("title") or ""
    return (i.get("title") if i["type"] == "osv" else None) or i.get("description") or ""


def _tag_color(i: dict) -> str:
    if i["type"] == "kev":
        return "#b42318"
    return SEV_COLOR.get((i.get("severity") or "").upper(), "#475467")


def _when(i: dict) -> str:
    """Publication time in IST, e.g. '16 Dec 2026, 14:05 IST'. Sources give UTC (NVD omits the 'Z')."""
    if i["type"] == "kev":
        d = i.get("date_added")
        try:
            return "added " + datetime.strptime(d, "%Y-%m-%d").strftime("%d %b %Y") if d else ""
        except ValueError:
            return ""
    p = i.get("published")
    if not p:
        return ""
    try:
        dt = datetime.fromisoformat(p.replace("Z", "+00:00")[:32])
    except ValueError:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(IST).strftime("%d %b %Y, %H:%M IST")


def _news_cves(n: dict, limit: int = 4) -> str:
    """CVE IDs named in a news item / vendor advisory (title + summary), e.g. 'CVE-2026-1, CVE-2026-2 +3 more'."""
    ids = list(dict.fromkeys(CVE_RE.findall(f"{n.get('title') or ''} {n.get('summary') or ''}")))
    if not ids:
        return ""
    return ", ".join(ids[:limit]) + (f" +{len(ids) - limit} more" if len(ids) > limit else "")


def _news_cves_html(n: dict) -> str:
    c = _news_cves(n)
    return f' <span style="color:#b54708;font-size:12px;font-weight:600;">{e(c)}</span>' if c else ""


def _is_late(i: dict, cutoff: datetime | None) -> bool:
    """NVD CVE published before `cutoff`: an older CVE that only now (re)entered the feed
    because NVD scored, re-analysed or modified it."""
    if cutoff is None or i["type"] != "cve" or not i.get("published"):
        return False
    try:
        pub = datetime.fromisoformat(i["published"].replace("Z", "+00:00"))
    except ValueError:
        return False
    return (pub if pub.tzinfo else pub.replace(tzinfo=timezone.utc)) < cutoff


def _status_line(i: dict) -> str:
    """'published 08 Dec 2026 · changed 16 Dec 2026, 03:21 IST · What changed: NVD Initial Analysis: added CVSS V3.1 score, ...'"""
    upd = _when({"type": "cve", "published": i.get("last_modified")}) if i.get("last_modified") else ""
    what = i.get("changes") or f"NVD status is now {i.get('status') or 'unknown'} (details not in NVD's change history yet)"
    return (f"published {_when(i)[:11]}" + (f" · changed {upd}" if upd else "") + f" · What changed: {what}")


MAX_TOP = 10
TOP_RANK = {"AI: P1": 0, "Exploited + in your stack": 1, "Exploited": 2,
            "Critical + in your stack": 3, "Critical vendor advisory for your stack": 4}
_CRIT_RE = re.compile(r"\bcritical\b", re.I)


def _top_reason(i: dict, has_stack: bool, cutoff: datetime | None) -> tuple[str] | None:
    """Why an item belongs in "Top priority", or None. Returned as a 1-tuple (rank key)."""
    hits = any("(inferred)" not in h for h in i.get("_hits") or [])  # inferred-only matches don't qualify
    if (i.get("_ai") or {}).get("priority") == "P1":
        return ("AI: P1",)
    exploited = i["type"] == "kev" or bool(i.get("exploited"))
    if i["type"] == "news":
        if exploited and hits:
            return ("Exploited + in your stack",)
        if hits and re.search(r"PSIRT|Advisor", i.get("source", ""), re.I) \
                and _CRIT_RE.search(f"{i.get('title')} {i.get('summary')}"):
            return ("Critical vendor advisory for your stack",)
        return None
    if exploited and hits:
        return ("Exploited + in your stack",)
    if not has_stack and i["type"] == "kev":
        return ("Exploited",)
    if hits and (i.get("cvss") or 0) >= 9.0 and not _is_late(i, cutoff):
        return ("Critical + in your stack",)
    return None


# --------------------------------------------------------------------------- technology groups

MAX_PER_GROUP = UNLIMITED
_FIX_RE = re.compile(r"\b(?:prior to|before|fixed in|upgrade to|update to)\s+(?:version\s+)?v?(\d+(?:\.\d+){1,3}[a-z0-9-]*)", re.I)


def _primary(i: dict) -> str:
    """The technology an item is filed under: first firm (non-inferred) stack match."""
    hits = i.get("_hits") or []
    return next((h for h in hits if "(inferred)" not in h), hits[0] if hits else "Other")


def _groups(items: list[dict]) -> list[tuple[str, list[dict]]]:
    g: dict[str, list[dict]] = {}
    for i in items:
        g.setdefault(_primary(i), []).append(i)
    def rank(kv):
        its = kv[1]
        return ("(inferred)" in kv[0], -sum(1 for i in its if i["type"] == "kev" or i.get("exploited")),
                -max((i.get("cvss") or 0) for i in its), -len(its), kv[0])
    return sorted(((k, sorted(v, key=lambda i: (i["type"] == "news", i["type"] != "kev", -(i.get("cvss") or 0))))
                   for k, v in g.items()), key=rank)


def _sev(i: dict) -> str:
    if i["type"] == "kev":
        return "EXPLOITED"
    s = (i.get("severity") or "").upper()
    if not s and i.get("cvss"):
        c = i["cvss"]
        s = "CRITICAL" if c >= 9 else "HIGH" if c >= 7 else "MEDIUM" if c >= 4 else "LOW"
    return "HIGH" if s == "MODERATE" else s


def _group_summary(its: list[dict]) -> str:
    """e.g. '12 CVEs (3 critical, 9 high) · 1 exploited · max CVSS 9.6 · fixed in 159.0.8154.107 · 15-16 Dec'"""
    vul = [i for i in its if i["type"] != "news"]
    news = len(its) - len(vul)
    sev = {}
    for i in vul:
        s = _sev(i)
        if s and s != "EXPLOITED":
            sev[s] = sev.get(s, 0) + 1
    exp = sum(1 for i in vul if i["type"] == "kev" or i.get("exploited"))
    cvss = max((i.get("cvss") or 0) for i in its)
    fixes: dict[str, int] = {}
    for i in vul:
        for v in _FIX_RE.findall(i.get("description") or ""):
            fixes[v] = fixes.get(v, 0) + 1
    fix = max(fixes, key=lambda v: (fixes[v], [int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", v)])) if fixes else ""
    if fix and fixes[fix] * 2 < len(vul):  # only when most of this technology's CVEs agree
        fix = ""
    days = sorted(d for d in (_when(i)[:6] if i["type"] != "kev" else "" for i in its) if d)
    parts = []
    if vul:
        ids = {i.get("cve_id") or i.get("osv_id") or i["id"] for i in vul}
        parts.append(f"{len(ids)} vulnerabilit{'y' if len(ids) == 1 else 'ies'}"
                     + (" (" + ", ".join(f"{n} {s.lower()}" for s, n in sorted(sev.items(), key=lambda x: SEV_ORDER.get(x[0], 9))) + ")" if sev else ""))
    if exp:
        parts.append(f"{exp} exploited")
    if cvss:
        parts.append(f"max CVSS {cvss}")
    if fix:
        parts.append(f"fixed in {fix}")
    if news:
        parts.append(f"{news} news/advisor{'y' if news == 1 else 'ies'}")
    if days:
        parts.append(days[0] if days[0] == days[-1] else f"{days[0]} – {days[-1]}")
    return " · ".join(parts)


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _ai_html(a: dict | None) -> str:
    return (f'<div style="font-size:12px;color:#344054;margin-top:2px;"><b>AI:</b> {e(a.get("rationale"))} '
            f'<b>Action:</b> {e(a.get("action"))}</div>') if a else ""


def _ai_text(a: dict | None, indent: str = "     ") -> list[str]:
    return [f"{indent}AI [{a['priority']}]: {a['rationale']} Action: {a['action']}"] if a else []


def _group_line_html(i: dict, reason: bool) -> str:
    rs = _pill(i["_top"][0], "#b42318") if reason and i.get("_top") else ""
    a = i.get("_ai")
    prio = _pill(a["priority"], PRIO_COLOR.get(a["priority"], "#475467")) if a else ""
    when = _when(i)
    if i["type"] == "news":
        return (f'<li style="margin-bottom:6px;font-size:13px;">📰 <a href="{e(i["url"])}" style="color:#175cd3;">{e(i["title"])}</a>'
                f'{_news_cves_html(i)}{prio}{rs} <span style="color:#98a2b3;font-size:12px;">· {e(i["source"])}'
                f'{" · " + e(when) if when else ""}</span>{_ai_html(a)}</li>')
    exp = (f' <span style="color:#b42318;font-size:12px;font-weight:600;">Exploitation reported: {e(", ".join(i["exploited"]))}</span>'
           if i.get("exploited") else "")
    ai = _ai_html(a)
    when_html = f' <span style="color:#98a2b3;font-size:12px;">· {e(when)}</span>' if when else ""
    if i.get("_late"):
        when_html = f'<div style="font-size:12px;color:#6941c6;margin-top:2px;">{e(_status_line(i))}</div>'
    return (f'<li style="margin-bottom:6px;font-size:13px;"><a href="{e(_link(i))}" style="color:#101828;font-weight:600;">{e(_label(i))}</a>'
            f' <span style="color:{_tag_color(i)};font-weight:600;">[{e(_tag(i))}]</span>{prio}{rs} '
            f'<span style="color:#475467;">{e(_desc(i)[:140])}</span>{when_html}{exp}{ai}</li>')


def _groups_html(items: list[dict], reason: bool = False, max_groups: int = UNLIMITED) -> list[str]:
    h = []
    gs = _groups(items)
    for label, its in gs[:max_groups]:
        exp = any(i["type"] == "kev" or i.get("exploited") for i in its)
        color = "#b42318" if exp else ("#c4320a" if max((i.get("cvss") or 0) for i in its) >= 9 else "#175cd3")
        h.append(f'<div style="background:#fff;border-left:4px solid {color};padding:10px 12px;margin-bottom:10px;">'
                 f'<div style="font-size:15px;font-weight:700;color:#101828;">{e(label)}</div>'
                 f'<div style="font-size:12px;color:{color};font-weight:600;margin:2px 0 6px;">{e(_group_summary(its))}</div>'
                 '<ul style="margin:0;padding-left:18px;">' + "".join(_group_line_html(i, reason) for i in its[:MAX_PER_GROUP])
                 + "</ul>" + (f'<div style="font-size:12px;color:#667085;margin-top:4px;">+{len(its) - MAX_PER_GROUP} more for {e(label)}'
                              f' (<a href="{REPO_URL}/tree/main/data" style="color:#667085;">data</a>)</div>'
                              if len(its) > MAX_PER_GROUP else "") + "</div>")
    if len(gs) > max_groups:
        h.append(f'<div style="font-size:12px;color:#667085;">+{len(gs) - max_groups} more technologies in the repo data.</div>')
    return h


def _groups_text(items: list[dict], reason: bool = False, max_groups: int = UNLIMITED) -> list[str]:
    t = []
    for label, its in _groups(items)[:max_groups]:
        t.append(f"[{label}] {_group_summary(its)}")
        for i in its[:MAX_PER_GROUP]:
            rs = f" <{i['_top'][0]}>" if reason and i.get("_top") else ""
            if i["type"] == "news":
                t.append(f"   - NEWS: {i['title']}" + (f" [{_news_cves(i)}]" if _news_cves(i) else "")
                         + f"{rs} ({i['source']}; {_when(i)})\n     {i['url']}")
                t += _ai_text(i.get("_ai"))
            else:
                a = i.get("_ai")
                t.append(f"   - {'[' + a['priority'] + '] ' if a else ''}{_label(i)} [{_tag(i)}]{rs} {_desc(i)[:120]}"
                         + (f" ({_when(i)})" if _when(i) and not i.get("_late") else ""))
                if i.get("_late"):
                    t.append(f"     {_status_line(i)}")
                if a:
                    t.append(f"     AI: {a['rationale']} Action: {a['action']}")
        if len(its) > MAX_PER_GROUP:
            t.append(f"   + {len(its) - MAX_PER_GROUP} more")
    return t


def _hits_str(hits: list[str]) -> str:
    return ", ".join(hits[:3]) + (f" +{len(hits) - 3} more" if len(hits) > 3 else "")


def _pill(label: str, color: str) -> str:
    return (f'<span style="background:{color};color:#fff;font-size:11px;padding:1px 6px;'
            f'border-radius:3px;margin-left:6px;white-space:nowrap;">{e(label)}</span>')


# --------------------------------------------------------------------------- HTML blocks

def _h2(title: str) -> str:
    return f'<h2 style="font-size:16px;margin:24px 0 10px;border-bottom:2px solid #101828;padding-bottom:4px;">{title}</h2>'


def _stat(n, label, color):
    return (f'<td style="background:#fff;padding:10px;text-align:center;border:4px solid #f4f5f7;">'
            f'<div style="font-size:22px;font-weight:700;color:{color};">{n}</div>'
            f'<div style="font-size:12px;color:#667085;">{label}</div></td>')


def _card(i: dict) -> str:
    a = i.get("_ai")
    prio = _pill(a["priority"], PRIO_COLOR.get(a["priority"], "#475467")) if a else ""
    rw = _pill("RANSOMWARE", "#b42318") if i.get("ransomware_use") == "Known" else ""
    hits = i.get("_hits") or []
    match = (f'<div style="font-size:12px;color:#175cd3;margin-top:4px;">Matches your stack: {e(_hits_str(hits))}</div>'
             if hits else "")
    ai = (f'<div style="font-size:13px;margin-top:6px;padding:6px 8px;background:#f9fafb;border-radius:4px;">'
          f'<b>AI:</b> {e(a.get("rationale"))}<br><b>Action:</b> {e(a.get("action"))}'
          f'<span style="color:#667085;"> · exploitation: {e(a.get("exploitation"))}</span></div>') if a else ""
    when = _when(i)
    if i["type"] == "kev":
        meta = f"Added to CISA KEV {e(when.removeprefix('added '))} · remediation due {e(i.get('due_date'))}"
    else:
        meta = f"Published {e(when)}" if when else ""
    meta_html = f'<div style="font-size:12px;color:#667085;margin-top:2px;">{meta}</div>' if meta else ""
    if i.get("exploited"):
        meta_html += (f'<div style="font-size:12px;color:#b42318;font-weight:600;margin-top:2px;">'
                      f'Exploitation reported: {e(", ".join(i["exploited"]))}</div>')
    return (f'<div style="background:#fff;border-left:4px solid {_tag_color(i)};padding:10px 12px;margin-bottom:8px;">'
            f'<a href="{e(_link(i))}" style="font-weight:600;color:#101828;">{e(_label(i))}</a>{prio}{rw}'
            f'<span style="color:{_tag_color(i)};font-size:12px;font-weight:600;"> · {e(_tag(i))}</span>{meta_html}'
            f'<div style="font-size:14px;margin-top:4px;">{e(_desc(i)[:400])}</div>{match}{ai}</div>')


def _oneliner(i: dict) -> str:
    a = i.get("_ai")
    prio = f'<b style="color:{PRIO_COLOR.get(a["priority"])};">{a["priority"]}</b> ' if a else ""
    when = _when(i)
    when_html = f' <span style="color:#98a2b3;font-size:12px;">· {e(when)}</span>' if when else ""
    return (f'<li style="margin-bottom:4px;font-size:13px;">{prio}<a href="{e(_link(i))}" style="color:#101828;">'
            f'{e(_label(i))}</a> <span style="color:{_tag_color(i)};">[{e(_tag(i))}]</span> '
            f'<span style="color:#475467;">{e(_desc(i)[:110])}</span>{when_html}{_ai_html(a)}</li>')


def _text_line(i: dict, full: bool) -> list[str]:
    a = i.get("_ai")
    pr = f"[{a['priority']}] " if a else ""
    when = _when(i)
    out = [f"- {pr}{_label(i)} [{_tag(i)}]{' (' + ('published ' if i['type'] != 'kev' else '') + when + ')' if when else ''} "
           f"{_desc(i)[:200 if full else 110]}"]
    if full and i.get("_hits"):
        out.append(f"  Matches your stack: {_hits_str(i['_hits'])}")
    if a:
        out.append(f"  AI: {a['rationale']} Action: {a['action']}")
    return out


def _more(total: int, shown: int) -> str:
    if total <= shown:
        return ""
    return (f'<div style="font-size:12px;margin:6px 0 0;"><a href="{REPO_URL}/tree/main/data" style="color:#667085;">'
            f'+{total - shown} more in the repo</a></div>')


def _news_html(items: list[dict]) -> list[str]:
    by_src: dict[str, list[dict]] = {}
    for n in sorted(items, key=lambda n: n.get("published") or "", reverse=True):
        by_src.setdefault(n["source"], []).append(n)
    h = []
    for src, its in by_src.items():
        h.append(f'<div style="font-weight:600;font-size:14px;margin:14px 0 6px;">{e(src)} '
                 f'<span style="color:#667085;font-weight:400;">({len(its)})</span></div><ul style="margin:0;padding-left:18px;">')
        for n in its[:MAX_NEWS_PER_SOURCE]:
            tag = f' <span style="color:#175cd3;font-size:12px;">[{e(_hits_str(n["_hits"]))}]</span>' if n.get("_hits") else ""
            when = _when(n)
            when_html = f'<br><span style="color:#98a2b3;font-size:12px;">{e(when)}</span>' if when else ""
            a = n.get("_ai")
            prio = _pill(a["priority"], PRIO_COLOR.get(a["priority"], "#475467")) if a else ""
            h.append(f'<li style="margin-bottom:6px;font-size:14px;"><a href="{e(n["url"])}" style="color:#175cd3;">'
                     f'{e(n["title"])}</a>{_news_cves_html(n)}{prio}{tag}{when_html}{_ai_html(a)}</li>')
        h.append("</ul>" + _more(len(its), MAX_NEWS_PER_SOURCE))
    return h


def _news_text(items: list[dict]) -> list[str]:
    t = []
    by_src: dict[str, list[dict]] = {}
    for n in items:
        by_src.setdefault(n["source"], []).append(n)
    for src, its in by_src.items():
        t.append(f"-- {src} ({len(its)})")
        for n in its[:MAX_NEWS_PER_SOURCE]:
            t.append(f"- {n['title']}" + (f" [{_news_cves(n)}]" if _news_cves(n) else "")
                     + (f" ({_when(n)})" if _when(n) else "") + f"\n  {n['url']}")
            t += _ai_text(n.get("_ai"), "  ")
        if len(its) > MAX_NEWS_PER_SOURCE:
            t.append(f"  (+{len(its) - MAX_NEWS_PER_SOURCE} more from {src} in the repo data)")
    return t


# --------------------------------------------------------------------------- build

def build(items: list[dict], ai: dict, stack: stackmod.Stack, late_days: int = 0) -> tuple[str, str, str]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=late_days) if late_days > 0 else None
    by_id = ai.get("by_id", {})
    briefing = ai.get("briefing")
    for i in items:
        if "exploited" not in i and i["type"] in ("news", "cve"):  # items stored before signals existed
            i["exploited"] = exploit_signals(i.get("title"), i.get("summary") or i.get("description"))
        i["_ai"] = by_id.get(i["id"])
        i["_hits"] = stackmod.match(stack, i)
        rel = (i["_ai"] or {}).get("stack_relevance")
        if stack and not i["_hits"] and rel in ("affected", "possibly"):
            i["_hits"] = [f"AI: {rel} ({(i['_ai'].get('affected') or '')[:60]})"]

    vulns = sorted((i for i in items if i["type"] in ("kev", "cve", "osv")), key=_sort_key)
    # Advisory feeds (e.g. MSRC) post one "news" item per CVE; drop those already shown as CVEs.
    vuln_cves = {i.get("cve_id") for i in vulns if i.get("cve_id")}
    by_cve = {}
    for i in vulns:
        if i.get("cve_id"):
            by_cve.setdefault(i["cve_id"], []).append(i)
    for n in items:  # vendor flags (e.g. Microsoft "Exploited: Yes") carry over to the CVE shown instead
        if n["type"] == "news" and n.get("exploited"):
            for c in set(CVE_RE.findall(n.get("title") or "")) & vuln_cves:
                for v in by_cve[c]:
                    v["exploited"] = list(dict.fromkeys((v.get("exploited") or []) + n["exploited"]))
    news = [i for i in items if i["type"] == "news"
            and not (set(CVE_RE.findall(i.get("title") or "")) & vuln_cves)]
    kev = [i for i in vulns if i["type"] == "kev"]
    mal = [i for i in vulns if i.get("malicious")]
    p1 = sum(1 for i in vulns if (i.get("_ai") or {}).get("priority") == "P1")
    stack_total = sum(1 for i in vulns + news if i["_hits"])

    # Top priority: the few items to act on first. Shown at the top and removed from
    # the sections below so nothing is listed twice.
    for i in vulns + news:
        i["_top"] = _top_reason(i, bool(stack), cutoff)
    cand = sorted((i for i in vulns + news if i["_top"]),
                  key=lambda i: (TOP_RANK[i["_top"][0]], i["type"] == "news", {"kev": 0}.get(i["type"], 1),
                                 -(i.get("cvss") or 0)))
    top, top_cves, techs, tech_news, top_more = [], set(), [], set(), 0
    for i in cand:
        # One entry per CVE (skip NVD/news duplicates), grouped by technology: at most
        # MAX_TOP technologies, one news story per technology.
        cves = {i["cve_id"]} if i.get("cve_id") else set(CVE_RE.findall(f"{i.get('title')} {i.get('summary')}"))
        tech = _primary(i)
        if (cves and cves & top_cves) or (i["type"] == "news" and tech in tech_news):
            continue
        if tech not in techs:
            if len(techs) >= MAX_TOP:
                top_more += 1
                continue
            techs.append(tech)
        top.append(i)
        top_cves |= cves
        if i["type"] == "news":
            tech_news.add(tech)
    top_ids = {i["id"] for i in top}
    shown = {i["cve_id"] for i in top if i.get("cve_id")}
    vulns = [i for i in vulns if i["id"] not in top_ids and i.get("cve_id") not in shown]
    news = [n for n in news if n["id"] not in top_ids]

    # Zero-day / actively exploited: every new KEV entry, plus CVEs and news/advisories whose
    # text reports exploitation (see fetch.exploit_signals). Your stack first, then newest.
    zd_vulns = sorted((i for i in vulns if i["type"] == "kev" or i.get("exploited")),
                      key=lambda i: (not i["_hits"], _sort_key(i)))
    zd_news = sorted((n for n in news if n.get("exploited")), key=lambda n: n.get("published") or "", reverse=True)
    zd_news.sort(key=lambda n: not n["_hits"])
    zd_ids = {i["id"] for i in zd_vulns + zd_news}
    zd_stack = sum(1 for i in zd_vulns + zd_news if i["_hits"])
    # Older CVEs whose NVD status changed (late scoring / re-analysis) get their own section,
    # your stack first. Exploited ones stay in the zero-day section above.
    late = sorted((i for i in vulns if i["id"] not in zd_ids and _is_late(i, cutoff)),
                  key=lambda i: (not i["_hits"], _sort_key(i)))
    late_ids = {i["id"] for i in late}
    for i in late:
        i["_late"] = True
    late_mine = [i for i in late if i["_hits"]]
    late_other = [i for i in late if not i["_hits"]]
    vulns_rest = [i for i in vulns if i["id"] not in zd_ids and i["id"] not in late_ids]
    news_rest = [n for n in news if n["id"] not in zd_ids]

    if stack:
        mine = [i for i in vulns_rest if i["_hits"]]
        other = [i for i in vulns_rest if not i["_hits"] and not i.get("malicious")]
        other_mal = [i for i in mal if not i["_hits"]]
        my_news = [n for n in news_rest if n["_hits"]]
        other_news = [n for n in news_rest if not n["_hits"]]
    else:
        mine, other_mal, my_news = [], [], []
        other = [i for i in vulns_rest if not i.get("malicious")]
        other_news = news_rest

    stamp = datetime.now(IST).strftime("%d %b %Y %H:%M IST")
    n_zd = len(zd_vulns) + len(zd_news)
    parts = [f"TOP PRIORITY: {len(techs)} technolog{'y' if len(techs) == 1 else 'ies'}" if top else "",
             f"{n_zd} zero-day/exploited" + (f" ({zd_stack} in your stack)" if zd_stack else "") if n_zd else "",
             f"{stack_total} affecting your stack" if stack else "", f"{p1} P1" if p1 else "",
             f"{len(vulns) - len(kev) - len(mal)} CVE/advisories" if not stack else "",
             f"{len(mal)} malicious pkg" if mal else "",
             f"{len(late)} older CVEs updated" if late else "", f"{len(news)} news" if news else ""]
    subject = f"[Threat Intel] {stamp}: " + ", ".join(p for p in parts if p)

    # ---------------- plain text
    t = [f"Threat Intel Digest, {stamp}", ""]
    if top:
        t.append(f"== TOP PRIORITY: act on these first ({len(top)} items, {len(techs)} technologies) ==")
        t += _groups_text(top, reason=True)
        if top_more:
            t.append(f"- Plus {top_more} more high-priority items in the sections below.")
        t.append("")
    if briefing:
        t += ["== AI analyst briefing ==", briefing["summary"], ""]
        t += [f"{n}. {a}" for n, a in enumerate(briefing.get("top_actions", []), 1)] + [""]
    if n_zd:
        t.append(f"== ZERO-DAY / ACTIVELY EXPLOITED: {n_zd} ==")
        for i in zd_vulns[:MAX_CARDS]:
            t += _text_line(i, full=True)
            if i.get("exploited"):
                t.append(f"  Exploitation reported: {', '.join(i['exploited'])}")
        for n in zd_news[:MAX_STACK_NEWS]:
            t.append(f"- [{', '.join(n['exploited'])}] {n['title']} ({n['source']}"
                     + (f"; {_when(n)}" if _when(n) else "") + ")"
                     + (f" [YOUR STACK: {_hits_str(n['_hits'])}]" if n["_hits"] else "") + f"\n  {n['url']}")
        t.append("")
    if stack:
        t.append(f"== Affecting your stack: {len(mine)} vulnerabilities, {len(my_news)} news, by technology ==")
        t += _groups_text(mine + my_news[:MAX_STACK_NEWS])
        t.append("")
        t.append(f"== Other notable: {len(other)} ==")
        for i in other[:MAX_ONELINERS]:
            t += _text_line(i, full=False)
        if other_mal:
            t.append(f"-- Malicious packages not in your stack: {len(other_mal)}")
            t += [f"- [{m['ecosystem']}] {', '.join(m['packages'][:3])}  {m['url']}" for m in other_mal]
    else:
        t.append(f"== Vulnerabilities: {len(other)} ==")
        for i in other[:MAX_CARDS]:
            t += _text_line(i, full=True)
        if mal:
            t.append(f"== Malicious packages: {len(mal)} ==")
            t += [f"- [{m['ecosystem']}] {', '.join(m['packages'][:3])}  {m['url']}" for m in mal[:MAX_ONELINERS]]
    if late:
        t += ["", f"== Older CVEs with a status change: {len(late)} ==",
              f"(published more than {late_days} days ago; NVD only now scored or updated them)"]
        t += _groups_text(late_mine)
        for i in late_other[:MAX_ONELINERS]:
            t.append(f"- {i['cve_id']} [{_tag(i)}] {_status_line(i)} {_desc(i)[:90]}")
            t += _ai_text(i.get("_ai"), "  ")
    t += ["", "== News & research =="] + _news_text(other_news) + ["", f"Full data: {REPO_URL}/tree/main/data"]
    text = "\n".join(t)

    # ---------------- HTML (all feed content escaped: it is untrusted input)
    second_stat = (_stat(stack_total, "Affecting your stack", "#175cd3") if stack
                   else _stat(len(vulns) - len(kev) - len(mal), "CVEs / advisories", "#c4320a"))
    third_stat = _stat(p1, "P1 (act now)", "#b42318") if by_id else _stat(len(mal), "Malicious pkgs", "#7a2e0e")
    h = [f"""<!doctype html><html><body style="margin:0;padding:0;background:#f4f5f7;">
<div style="max-width:720px;margin:0 auto;padding:24px 16px;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#101828;">
<h1 style="font-size:20px;margin:0 0 4px;">Threat Intel Digest</h1>
<div style="color:#667085;font-size:13px;margin-bottom:16px;">{e(stamp)} · new since last digest</div>
<table role="presentation" style="width:100%;border-collapse:collapse;margin-bottom:20px;"><tr>
{_stat(n_zd, 'Zero-day / exploited', '#b42318')}{second_stat}
{third_stat}{_stat(len(news), 'News', '#344054')}
</tr></table>"""]

    if top:
        h.append('<div style="background:#fef3f2;border:2px solid #b42318;border-radius:8px;padding:12px 14px 6px;margin-bottom:16px;">'
                 f'<div style="font-size:17px;font-weight:700;color:#b42318;margin-bottom:2px;">Top priority: act on these first '
                 f'({len(top)} items in {len(techs)} technolog{"y" if len(techs) == 1 else "ies"})</div>'
                 '<div style="font-size:12px;color:#667085;margin-bottom:10px;">'
                 + ("Exploited items in your stack and critical issues in your stack, grouped by technology."
                    if stack else "Known exploited vulnerabilities.") + '</div>')
        h += _groups_html(top, reason=True)
        if top_more:
            h.append(f'<div style="font-size:12px;color:#667085;margin:4px 0 6px;">Plus {top_more} more high-priority '
                     'items in the sections below.</div>')
        h.append("</div>")

    if briefing:
        acts = "".join(f'<li style="margin-bottom:4px;">{e(a)}</li>' for a in briefing.get("top_actions", []))
        h.append(f"""<div style="background:#fff;border:1px solid #d0d5dd;border-radius:6px;padding:14px 16px;margin-bottom:8px;">
<div style="font-weight:700;font-size:15px;margin-bottom:6px;">AI analyst briefing</div>
<div style="font-size:14px;line-height:1.5;">{e(briefing['summary'])}</div>
{f'<div style="font-weight:600;font-size:13px;margin-top:10px;">Top actions</div><ol style="margin:4px 0 0;padding-left:20px;font-size:14px;">{acts}</ol>' if acts else ''}
<div style="font-size:11px;color:#98a2b3;margin-top:8px;">Generated by {e(briefing.get('model'))}. AI output; verify before acting.</div></div>""")

    if n_zd:
        h.append('<h2 style="font-size:16px;margin:24px 0 10px;border-bottom:2px solid #b42318;color:#b42318;'
                 f'padding-bottom:4px;">Zero-day / actively exploited ({n_zd})</h2>')
        if zd_stack:
            h.append(f'<div style="font-size:13px;font-weight:600;color:#175cd3;margin-bottom:8px;">'
                     f'{zd_stack} of these match your stack and are listed first.</div>')
        h += [_card(i) for i in zd_vulns[:MAX_CARDS]]
        if zd_news:
            h.append('<div style="font-weight:600;font-size:14px;margin:14px 0 6px;">Reported in news &amp; vendor advisories</div>'
                     '<ul style="margin:0;padding-left:18px;">')
            for n in zd_news[:MAX_STACK_NEWS]:
                mine_tag = _pill("YOUR STACK", "#175cd3") if n["_hits"] else ""
                h.append(f'<li style="margin-bottom:8px;font-size:14px;">{_pill(", ".join(n["exploited"]), "#b42318")}{mine_tag} '
                         f'<a href="{e(n["url"])}" style="color:#101828;font-weight:600;">{e(n["title"])}</a>'
                         f'{_news_cves_html(n)}<br><span style="color:#667085;font-size:12px;">{e(n["source"])}'
                         f'{" · " + e(_when(n)) if _when(n) else ""}'
                         f'{" · matches " + e(_hits_str(n["_hits"])) if n["_hits"] else ""}</span>{_ai_html(n.get("_ai"))}</li>')
            h.append("</ul>" + _more(len(zd_news), MAX_STACK_NEWS))

    if stack:
        n_tech = len(_groups(mine + my_news)) if mine or my_news else 0
        h.append(_h2(f"Affecting your stack ({len(mine)} vulnerabilities in {n_tech} technologies)"))
        if zd_stack:
            h.append(f'<div style="font-size:12px;color:#667085;margin-bottom:6px;">'
                     f'Plus {zd_stack} exploited item(s) matching your stack, shown above.</div>')
        if mine or my_news:
            h += _groups_html(mine + my_news[:MAX_STACK_NEWS])
        elif not zd_stack:
            h.append('<div style="font-size:14px;color:#667085;">Nothing new matched your stack this time.</div>')
        if other or other_mal:
            h.append(_h2(f"Other notable ({len(other)})"))
            h.append('<ul style="margin:0;padding-left:18px;">' + "".join(_oneliner(i) for i in other[:MAX_ONELINERS]) + "</ul>")
            h.append(_more(len(other), MAX_ONELINERS))
            if other_mal:
                h.append(f'<div style="font-weight:600;font-size:14px;margin:14px 0 6px;">Malicious packages not in your stack ({len(other_mal)})</div>'
                         '<ul style="margin:0;padding-left:18px;">' + "".join(_oneliner(i) for i in other_mal) + "</ul>")
    else:
        if other:
            h.append(_h2(f"Vulnerabilities ({len(other)})"))
            h += [_card(i) for i in other[:MAX_CARDS]]
            h.append(_more(len(other), MAX_CARDS))
        if mal:
            h.append(_h2(f"Malicious packages ({len(mal)})"))
            h.append('<ul style="margin:0;padding-left:18px;">' + "".join(_oneliner(i) for i in mal[:MAX_ONELINERS]) + "</ul>")
            h.append(_more(len(mal), MAX_ONELINERS))

    if late:
        h.append(_h2(f"Older CVEs with a status change ({len(late)})"))
        h.append(f'<div style="font-size:12px;color:#667085;margin-bottom:8px;">Published more than {late_days} days ago; '
                 'NVD only now scored, re-analysed or updated them, so this is their first appearance here.'
                 + (f' {len(late_mine)} match your stack and are listed first.' if late_mine else '') + '</div>')
        h += _groups_html(late_mine)
        if late_other:
            h.append('<ul style="margin:0;padding-left:18px;">' + "".join(
                f'<li style="margin-bottom:4px;font-size:13px;"><a href="{e(_link(i))}" style="color:#101828;">{e(i["cve_id"])}</a> '
                f'<span style="color:{_tag_color(i)};">[{e(_tag(i))}]</span> <span style="color:#475467;">{e(_desc(i)[:100])}</span>'
                f' <span style="color:#98a2b3;font-size:12px;">· {e(_status_line(i))}</span>{_ai_html(i.get("_ai"))}</li>'
                for i in late_other[:MAX_ONELINERS]) + "</ul>")
            h.append(_more(len(late_other), MAX_ONELINERS))

    if other_news:
        h.append(_h2("News &amp; research"))
        h += _news_html(other_news)

    h.append(f"""<div style="margin-top:28px;font-size:12px;color:#667085;border-top:1px solid #eaecf0;padding-top:12px;">
Generated automatically from <a href="{REPO_URL}" style="color:#667085;">threat-intel-feed</a>.
Each item is sent once; you'll only get an email when something new arrives.</div></div></body></html>""")
    return subject, text, "\n".join(h)


GMAIL_CLIP = 100 * 1024  # Gmail clips HTML bodies over ~102 KB behind "View entire message"


def _compact(html: str) -> str:
    """Shrink the HTML: repeated inline styles become CSS classes in a <style> block
    (supported by Gmail and Outlook), and whitespace between tags is removed."""
    counts: dict[str, int] = {}
    for s in re.findall(r' style="([^"]*)"', html):
        counts[s] = counts.get(s, 0) + 1
    names = {s: f"c{n}" for n, s in enumerate(sorted((s for s, c in counts.items() if c >= 2), key=lambda s: -counts[s]))}
    html = re.sub(r' style="([^"]*)"', lambda m: f' class="{names[m.group(1)]}"' if m.group(1) in names else m.group(0), html)
    css = "".join(f".{c}{{{s}}}" for s, c in names.items())
    html = html.replace("<body", f"<head><meta charset=\"utf-8\"><style>{css}</style></head><body", 1)
    return re.sub(r">\s+<", "><", html)


def _setting(key: str, default: int) -> int:
    try:
        import yaml
        cfg = yaml.safe_load((ROOT / "sources.yaml").read_text(encoding="utf-8")) or {}
        return int((cfg.get("settings") or {}).get(key, default))
    except Exception:
        return default


def _vuln_bar(items: list[dict]) -> list[dict]:
    """Apply the current CVE bar to everything (also items queued before it changed):
    NVD CVEs need CVSS >= cve.nvd.min_cvss or exploitation; OSV advisories need
    osv.min_severity. KEV entries, malicious packages and news always pass."""
    try:
        import yaml
        cfg = yaml.safe_load((ROOT / "sources.yaml").read_text(encoding="utf-8")) or {}
    except Exception:
        return items
    min_cvss = float(((cfg.get("cve") or {}).get("nvd") or {}).get("min_cvss", 0))
    rank = {"LOW": 0, "MODERATE": 1, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_osv = rank.get(str((cfg.get("osv") or {}).get("min_severity", "LOW")).upper(), 0)
    keep = []
    for i in items:
        if i["type"] == "cve" and min_cvss > 0 and (i.get("cvss") or 0) < min_cvss and not i.get("exploited"):
            continue
        if i["type"] == "osv" and not i.get("malicious") and rank.get((i.get("severity") or "").upper(), 0) < min_osv:
            continue
        keep.append(i)
    return keep


def _late_days() -> int:
    return _setting("email_late_cve_days", 3)


def stored_items(query: str, days: int = 14) -> list[dict]:
    """Items stored in data/ over the last `days` days that mention `query` (a case-insensitive
    regex) in their title, description, summary, vendor/product or CPEs. Used by --test with
    RESEND_QUERY to re-send e.g. everything about "Apache Tomcat"."""
    rx = re.compile(query, re.I)
    out, seen = [], set()
    for kind in ("cve", "osv", "news"):
        for d in range(days):
            day = (datetime.now(timezone.utc) - timedelta(days=d)).strftime("%Y-%m-%d")
            path = ROOT / "data" / kind / f"{day}.json"
            if not path.exists():
                continue
            for i in json.loads(path.read_text(encoding="utf-8")):
                blob = " ".join(str(i.get(k) or "") for k in ("title", "description", "summary", "vendor", "product", "cpes"))
                if i["id"] not in seen and rx.search(blob):
                    seen.add(i["id"])
                    out.append(i)
    return out


def main() -> int:
    test = "--test" in sys.argv
    query = os.environ.get("RESEND_QUERY", "").strip()
    if test and query:
        # Re-send: every stored item (last 14 days) matching the query; outbox untouched.
        items = stored_items(query)
    elif test:
        # Test email: last 24h of stored items; the outbox is not read or changed.
        latest = json.loads((ROOT / "data" / "latest.json").read_text(encoding="utf-8"))
        items = latest.get("news", []) + latest.get("cve", []) + latest.get("osv", [])
    else:
        items = json.loads(OUTBOX_FILE.read_text(encoding="utf-8")) if OUTBOX_FILE.exists() else []
    queued = len(items)
    items = _vuln_bar(items)
    if queued != len(items):
        print(f"Dropped {queued - len(items)} queued CVE/advisory item(s) below the CVSS 9 / not-exploited bar.")
        if not test:  # keep the queue clean even when this run holds or sends nothing
            OUTBOX_FILE.write_text(json.dumps(items, ensure_ascii=False) + "\n", encoding="utf-8")
    if not items:
        print("Outbox empty: nothing new, no email sent.")
        return 0

    ai: dict = {}  # AI assessment removed; build() still accepts notes if ever re-added
    stack = stackmod.load()
    subject, text, html = build(items, ai, stack, _late_days())

    # Send only when something needs attention: a zero-day / exploited item (KEV or
    # exploitation reported), anything matching your stack, or a malicious package.
    # Otherwise (plain news, CVEs outside your stack, advisories, older-CVE updates) keep
    # everything queued; it goes out with the next email that has one of those.
    # Safety net: send anyway once the oldest queued item has waited hold_max_hours.
    urgent = sum(1 for i in items if i["type"] == "kev" or i.get("exploited") or i.get("_hits") or i.get("malicious"))
    if not test and not urgent:
        oldest = min((i.get("fetched") or "" for i in items), default="")
        hold_h = _setting("hold_max_hours", _setting("news_hold_max_hours", 24))
        try:
            waited_h = (datetime.now(timezone.utc) - datetime.fromisoformat(oldest.replace("Z", "+00:00"))).total_seconds() / 3600
        except ValueError:
            waited_h = 0
        if hold_h <= 0 or waited_h < hold_h:
            kinds = ", ".join(f"{n} {k}" for k, n in sorted({i["type"]: sum(1 for j in items if j["type"] == i["type"])
                                                              for i in items}.items()))
            print(f"Nothing zero-day/exploited, in your stack or malicious ({kinds}): holding for the next email "
                  f"(oldest waiting {waited_h:.1f} h of max {hold_h} h).")
            return 0
        print(f"Items held for {waited_h:.1f} h (max {hold_h} h): sending now.")

    html = _compact(html)
    attach = None
    if len(html.encode()) > GMAIL_CLIP:
        # Too big for Gmail to show in full: keep the body as is (Gmail shows the top and a
        # "View entire message" link) and also attach the complete digest as a file.
        attach = html
        note = ('<div style="background:#fffaeb;border:1px solid #fec84b;border-radius:6px;padding:8px 12px;'
                'margin-bottom:14px;font-size:13px;">This digest is large. If your mail app cuts it off, open the '
                '<b>attached digest file</b> or click "View entire message" to see every line.</div>')
        html = html.replace('<table role="presentation"', note + '<table role="presentation"', 1)
    if test and query:
        subject = f"[RESEND: {query}] " + subject.replace("[Threat Intel]", "[Threat Intel] last 14 days")
    elif test:
        subject = "[TEST] " + subject.replace("[Threat Intel]", "[Threat Intel] last 24h")
    matched = sum(1 for i in items if i.get("_hits"))
    print(f"Digest built: {len(items)} items, AI notes: {'yes' if ai else 'no'}, "
          f"stack filter: {'on, ' + stack.summary() + f', {matched} items matched' if stack else 'off'}")

    if "--dry-run" in sys.argv:
        (ROOT / "digest_preview.html").write_text(html, encoding="utf-8")
        print(subject)
        print("Dry run: wrote digest_preview.html (outbox untouched)")
        return 0

    host, user, pw = (os.environ.get(k) for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS"))
    split = lambda v: [a.strip() for a in re.split(r"[,;\n]", v or "") if a.strip()]
    to, bcc = split(os.environ.get("DIGEST_TO")), split(os.environ.get("DIGEST_BCC"))
    if not all((host, user, pw)) or not (to or bcc):
        print("::warning::SMTP secrets not configured; digest not sent, items kept in outbox.")
        return 0

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("DIGEST_FROM") or user
    msg["To"] = ", ".join(to) if to else msg["From"]
    if bcc:
        msg["Bcc"] = ", ".join(bcc)  # smtplib delivers to these but strips the header
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    if attach:
        stamp = datetime.now(IST).strftime("%Y-%m-%d_%H%M")
        msg.add_attachment(attach.encode("utf-8"), maintype="text", subtype="html",
                           filename=f"threat-intel-digest_{stamp}_IST.html")

    port = int(os.environ.get("SMTP_PORT") or 587)
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=60) as s:
            s.login(user, pw)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=60) as s:
            s.starttls()
            s.login(user, pw)
            s.send_message(msg)

    if test:
        print(f"TEST email sent ({len(items)} items) to {len(to)} To + {len(bcc)} Bcc recipients; outbox untouched.")
        return 0
    OUTBOX_FILE.write_text("[]\n", encoding="utf-8")  # only after a successful send
    print(f"Sent {len(items)} items to {len(to)} To + {len(bcc)} Bcc recipients; outbox cleared.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
