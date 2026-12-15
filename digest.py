"""Email everything in state/outbox.json as one digest, then empty the outbox.

- Nothing in the outbox -> no email.
- Send fails -> outbox is kept and goes out with the next run (nothing lost,
  nothing sent twice).

Config (env vars, from GitHub repo secrets):
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASS
  DIGEST_TO      comma-separated recipients
  DIGEST_FROM    optional, defaults to SMTP_USER

`--dry-run` writes digest_preview.html and leaves the outbox untouched.
"""

from __future__ import annotations

import json
import os
import smtplib
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUTBOX_FILE = ROOT / "state" / "outbox.json"
BRIEFING_FILE = ROOT / "state" / "briefing.json"
REPO_URL = "https://github.com/suro-art/threat-intel-feed"
IST = timezone(timedelta(hours=5, minutes=30))

MAX_CVE = 25
MAX_OSV = 25
MAX_NEWS_PER_SOURCE = 15
SEV_COLOR = {"CRITICAL": "#b42318", "HIGH": "#c4320a", "MEDIUM": "#b54708", "MODERATE": "#b54708",
             "LOW": "#475467", "MALICIOUS": "#7a2e0e"}

e = lambda s: escape(str(s or ""))


PRIO_COLOR = {"P1": "#b42318", "P2": "#c4320a", "P3": "#b54708", "P4": "#475467"}


def _prio(i: dict) -> int:
    return int((i.get("ai") or {}).get("priority", "P9")[1:])


def _ai_html(i: dict) -> str:
    a = i.get("ai")
    if not a:
        return ""
    return (f'<div style="font-size:13px;margin-top:6px;padding:6px 8px;background:#f9fafb;border-radius:4px;">'
            f'<b>AI:</b> {e(a.get("rationale"))}<br><b>Action:</b> {e(a.get("action"))}'
            f'<span style="color:#667085;"> · exploitation: {e(a.get("exploitation"))}</span></div>')


def _ai_pill(i: dict) -> str:
    p = (i.get("ai") or {}).get("priority")
    return _pill(p, PRIO_COLOR.get(p, "#475467")) if p else ""


def build(items: list[dict], briefing: dict | None = None) -> tuple[str, str, str]:
    kev = sorted((i for i in items if i["type"] == "kev"), key=lambda c: (_prio(c), c.get("date_added") or ""))
    nvd = sorted((i for i in items if i["type"] == "cve"), key=lambda c: (_prio(c), -(c.get("cvss") or 0)))
    osv = [i for i in items if i["type"] == "osv"]
    mal = [i for i in osv if i.get("malicious")]
    adv = sorted((i for i in osv if not i.get("malicious")), key=lambda i: (_prio(i), i.get("severity") != "CRITICAL"))
    p1 = sum(1 for i in items if (i.get("ai") or {}).get("priority") == "P1")
    news = [i for i in items if i["type"] == "news"]
    crit = sum(1 for c in nvd if (c.get("severity") or "").upper() == "CRITICAL")
    by_src: dict[str, list[dict]] = {}
    for n in sorted(news, key=lambda n: n.get("published") or "", reverse=True):
        by_src.setdefault(n["source"], []).append(n)

    stamp = datetime.now(IST).strftime("%d %b %Y %H:%M IST")
    parts = [f"{p1} P1" if p1 else "", f"{len(kev)} KEV" if kev else "", f"{crit} critical CVE" if crit else "",
             f"{len(nvd)} CVE" if nvd and not crit else "", f"{len(mal)} malicious pkg" if mal else "",
             f"{len(news)} news" if news else ""]
    subject = f"[Threat Intel] {stamp}: " + ", ".join(p for p in parts if p)

    # ---------------- plain text
    t = [f"Threat Intel Digest, {stamp}", ""]
    if briefing:
        t += ["== AI analyst briefing ==", briefing["summary"], ""]
        t += [f"{n}. {a}" for n, a in enumerate(briefing.get("top_actions", []), 1)] + [""]
    if kev:
        t.append(f"== Newly exploited (CISA KEV): {len(kev)} ==")
        for c in kev:
            rw = " [RANSOMWARE]" if c.get("ransomware_use") == "Known" else ""
            pr = f"[{c['ai']['priority']}] " if c.get("ai") else ""
            t.append(f"- {pr}{c['cve_id']} {c.get('vendor')} {c.get('product')}{rw}: {c.get('title')} (due {c.get('due_date')})")
            if c.get("ai"):
                t.append(f"  AI: {c['ai']['rationale']} Action: {c['ai']['action']}")
        t.append("")
    if nvd:
        t.append(f"== High/Critical CVEs: {len(nvd)} ==")
        for c in nvd[:MAX_CVE]:
            pr = f"[{c['ai']['priority']}] " if c.get("ai") else ""
            t.append(f"- {pr}{c['cve_id']} [{c.get('cvss')} {c.get('severity')}] {(c.get('description') or '')[:200]}")
            if c.get("ai"):
                t.append(f"  AI: {c['ai']['rationale']} Action: {c['ai']['action']}")
        if len(nvd) > MAX_CVE:
            t.append(f"  ... +{len(nvd) - MAX_CVE} more in repo data/cve/")
        t.append("")
    if mal:
        t.append(f"== Malicious packages (OSV): {len(mal)} ==")
        for m in mal[:MAX_OSV]:
            t.append(f"- [{m['ecosystem']}] {', '.join(m['packages'][:3])}  {m['url']}")
        t.append("")
    if adv:
        t.append(f"== Package advisories (OSV): {len(adv)} ==")
        for a in adv[:MAX_OSV]:
            t.append(f"- {a['osv_id']} [{a.get('severity')}] [{a['ecosystem']}] {', '.join(a['packages'][:3])}: {a.get('title')}")
        t.append("")
    for src, its in by_src.items():
        t.append(f"== {src} ({len(its)}) ==")
        for n in its[:MAX_NEWS_PER_SOURCE]:
            t.append(f"- {n['title']}\n  {n['url']}")
        t.append("")
    t.append(f"Full data: {REPO_URL}/tree/main/data")
    text = "\n".join(t)

    # ---------------- HTML (all feed content escaped: it is untrusted input)
    h = [f"""<!doctype html><html><body style="margin:0;padding:0;background:#f4f5f7;">
<div style="max-width:720px;margin:0 auto;padding:24px 16px;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#101828;">
<h1 style="font-size:20px;margin:0 0 4px;">Threat Intel Digest</h1>
<div style="color:#667085;font-size:13px;margin-bottom:16px;">{e(stamp)} · new since last digest</div>
<table role="presentation" style="width:100%;border-collapse:collapse;margin-bottom:20px;"><tr>
{_stat(len(kev), 'Newly exploited', '#b42318')}{_stat(len(nvd), 'High+ CVEs', '#c4320a')}
{_stat(len(mal), 'Malicious pkgs', '#7a2e0e')}{_stat(len(news), 'News', '#344054')}
</tr></table>"""]

    if briefing:
        acts = "".join(f'<li style="margin-bottom:4px;">{e(a)}</li>' for a in briefing.get("top_actions", []))
        h.append(f"""<div style="background:#fff;border:1px solid #d0d5dd;border-radius:6px;padding:14px 16px;margin-bottom:8px;">
<div style="font-weight:700;font-size:15px;margin-bottom:6px;">AI analyst briefing</div>
<div style="font-size:14px;line-height:1.5;">{e(briefing['summary'])}</div>
{f'<div style="font-weight:600;font-size:13px;margin-top:10px;">Top actions</div><ol style="margin:4px 0 0;padding-left:20px;font-size:14px;">{acts}</ol>' if acts else ''}
<div style="font-size:11px;color:#98a2b3;margin-top:8px;">Generated by {e(briefing.get('model'))}. AI output; verify before acting.</div></div>""")

    if kev:
        h.append(_h2("Newly exploited in the wild (CISA KEV)"))
        for c in kev:
            rw = _pill("RANSOMWARE", "#b42318") if c.get("ransomware_use") == "Known" else ""
            h.append(f"""<div style="background:#fff;border-left:4px solid #b42318;padding:10px 12px;margin-bottom:8px;">
<a href="https://nvd.nist.gov/vuln/detail/{e(c['cve_id'])}" style="font-weight:600;color:#101828;">{e(c['cve_id'])}</a>{_ai_pill(c)}{rw}
<span style="color:#667085;"> · {e(c.get('vendor'))} {e(c.get('product'))}</span>
<div style="font-size:14px;margin-top:4px;">{e(c.get('description'))}</div>{_ai_html(c)}
<div style="font-size:12px;color:#667085;margin-top:4px;">Added {e(c.get('date_added'))} · Remediation due {e(c.get('due_date'))}</div></div>""")

    if nvd:
        h.append(_h2(f"High &amp; critical CVEs ({len(nvd)})"))
        h.append('<table style="width:100%;border-collapse:collapse;background:#fff;font-size:13px;">')
        for c in nvd[:MAX_CVE]:
            h.append(_row(f"https://nvd.nist.gov/vuln/detail/{c['cve_id']}", c["cve_id"],
                          f"{c.get('cvss')} {c.get('severity')}", c.get("severity"),
                          e((c.get("description") or "")[:300]) + _ai_html(c), raw=True, pill=_ai_pill(c)))
        h.append("</table>" + _more(len(nvd), MAX_CVE, "data/cve"))

    if mal:
        h.append(_h2(f"Malicious packages ({len(mal)})"))
        h.append('<table style="width:100%;border-collapse:collapse;background:#fff;font-size:13px;">')
        for m in mal[:MAX_OSV]:
            h.append(_row(m["url"], ", ".join(m["packages"][:3]) or m["osv_id"], m["ecosystem"], "MALICIOUS",
                          (m.get("title") or "")[:200]))
        h.append("</table>" + _more(len(mal), MAX_OSV, "data/osv"))

    if adv:
        h.append(_h2(f"Package advisories ({len(adv)})"))
        h.append('<table style="width:100%;border-collapse:collapse;background:#fff;font-size:13px;">')
        for a in adv[:MAX_OSV]:
            h.append(_row(a["url"], a["osv_id"], f"{a.get('severity')} · {a['ecosystem']}", a.get("severity"),
                          f"<b>{e(', '.join(a['packages'][:3]))}</b>: {e((a.get('title') or '')[:250])}" + _ai_html(a),
                          raw=True, pill=_ai_pill(a)))
        h.append("</table>" + _more(len(adv), MAX_OSV, "data/osv"))

    if by_src:
        h.append(_h2("News &amp; research"))
        for src, its in by_src.items():
            h.append(f'<div style="font-weight:600;font-size:14px;margin:14px 0 6px;">{e(src)} '
                     f'<span style="color:#667085;font-weight:400;">({len(its)})</span></div><ul style="margin:0;padding-left:18px;">')
            for n in its[:MAX_NEWS_PER_SOURCE]:
                h.append(f'<li style="margin-bottom:6px;font-size:14px;"><a href="{e(n["url"])}" style="color:#175cd3;">{e(n["title"])}</a></li>')
            h.append("</ul>" + _more(len(its), MAX_NEWS_PER_SOURCE, "data/news"))

    h.append(f"""<div style="margin-top:28px;font-size:12px;color:#667085;border-top:1px solid #eaecf0;padding-top:12px;">
Generated automatically from <a href="{REPO_URL}" style="color:#667085;">threat-intel-feed</a>.
Each item is sent once; you'll only get an email when something new arrives.</div></div></body></html>""")
    return subject, text, "\n".join(h)


def _stat(n, label, color):
    return (f'<td style="background:#fff;padding:10px;text-align:center;border:4px solid #f4f5f7;">'
            f'<div style="font-size:22px;font-weight:700;color:{color};">{n}</div>'
            f'<div style="font-size:12px;color:#667085;">{label}</div></td>')


def _h2(title):
    return f'<h2 style="font-size:16px;margin:24px 0 10px;border-bottom:2px solid #101828;padding-bottom:4px;">{title}</h2>'


def _pill(label, color):
    return (f'<span style="background:{color};color:#fff;font-size:11px;padding:1px 6px;'
            f'border-radius:3px;margin-left:6px;">{label}</span>')


def _row(url, label, tag, sev, body, raw=False, pill=""):
    col = SEV_COLOR.get((sev or "").upper(), "#475467")
    return (f'<tr style="border-bottom:1px solid #eaecf0;vertical-align:top;">'
            f'<td style="padding:8px;white-space:nowrap;"><a href="{e(url)}" style="color:#101828;font-weight:600;">{e(label)}</a>{pill}<br>'
            f'<span style="color:{col};font-weight:600;">{e(tag)}</span></td>'
            f'<td style="padding:8px;">{body if raw else e(body)}</td></tr>')


def _more(total, shown, path):
    if total <= shown:
        return ""
    return (f'<div style="font-size:12px;margin:6px 0 0;"><a href="{REPO_URL}/tree/main/{path}" style="color:#667085;">'
            f'+{total - shown} more in the repo</a></div>')


def main() -> int:
    items = json.loads(OUTBOX_FILE.read_text(encoding="utf-8")) if OUTBOX_FILE.exists() else []
    if not items:
        print("Outbox empty: nothing new, no email sent.")
        return 0

    briefing = json.loads(BRIEFING_FILE.read_text(encoding="utf-8")) if BRIEFING_FILE.exists() else None
    if briefing and not set(briefing.get("covered_ids", [])) & {i["id"] for i in items}:
        briefing = None  # stale briefing from an earlier batch
    subject, text, html = build(items, briefing)
    print(subject)

    if "--dry-run" in sys.argv:
        (ROOT / "digest_preview.html").write_text(html, encoding="utf-8")
        print("Dry run: wrote digest_preview.html (outbox untouched)")
        return 0

    host, user, pw, to = (os.environ.get(k) for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "DIGEST_TO"))
    if not all((host, user, pw, to)):
        print("::warning::SMTP secrets not configured; digest not sent, items kept in outbox.")
        return 0

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("DIGEST_FROM") or user
    msg["To"] = ", ".join(a.strip() for a in to.split(",") if a.strip())
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")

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

    OUTBOX_FILE.write_text("[]\n", encoding="utf-8")  # only after a successful send
    BRIEFING_FILE.unlink(missing_ok=True)
    print(f"Sent {len(items)} items; outbox cleared.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
