"""Build an HTML + plain-text email digest from stored data and send it via SMTP.

Config (env vars, set as GitHub repo secrets):
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASS
  DIGEST_TO      comma-separated recipients
  DIGEST_FROM    optional, defaults to SMTP_USER
  DIGEST_HOURS   look-back window, default 24

If SMTP settings are missing, or --dry-run is passed, the email is written
to digest_preview.html instead of being sent.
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
DATA = ROOT / "data"
REPO_URL = "https://github.com/suro-art/threat-intel-feed"

MAX_CVE = 25
MAX_NEWS_PER_SOURCE = 10
SEV_COLOR = {"CRITICAL": "#b42318", "HIGH": "#c4320a", "MEDIUM": "#b54708", "LOW": "#475467"}


def load_window(hours: int) -> tuple[list[dict], list[dict]]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    out = {"news": [], "cve": []}
    for kind in out:
        for day in range(2 + hours // 24):
            path = DATA / kind / f"{(now - timedelta(days=day)).strftime('%Y-%m-%d')}.json"
            if not path.exists():
                continue
            for item in json.loads(path.read_text(encoding="utf-8")):
                if datetime.fromisoformat(item["fetched"].replace("Z", "+00:00")) >= cutoff:
                    out[kind].append(item)
    return out["news"], out["cve"]


def build(news: list[dict], cves: list[dict], hours: int) -> tuple[str, str, str]:
    kev = sorted((c for c in cves if c["type"] == "kev"), key=lambda c: c.get("date_added") or "", reverse=True)
    nvd = sorted((c for c in cves if c["type"] == "cve"), key=lambda c: -(c.get("cvss") or 0))
    crit = sum(1 for c in nvd if (c.get("severity") or "").upper() == "CRITICAL")
    by_src: dict[str, list[dict]] = {}
    for n in sorted(news, key=lambda n: n.get("published") or "", reverse=True):
        by_src.setdefault(n["source"], []).append(n)

    date = datetime.now(timezone.utc).strftime("%d %b %Y")
    subject = f"Threat Intel Digest {date}: {len(kev)} KEV, {crit} critical CVEs, {len(news)} news"

    # ---------------- plain text
    t = [f"Threat Intel Digest, last {hours}h ({date})", ""]
    if kev:
        t.append(f"== Newly exploited (CISA KEV): {len(kev)} ==")
        for c in kev:
            rw = " [RANSOMWARE]" if c.get("ransomware_use") == "Known" else ""
            t.append(f"- {c['cve_id']} {c.get('vendor')} {c.get('product')}{rw}: {c.get('title')} (due {c.get('due_date')})")
        t.append("")
    if nvd:
        t.append(f"== High/Critical CVEs: {len(nvd)} (top {min(len(nvd), MAX_CVE)}) ==")
        for c in nvd[:MAX_CVE]:
            t.append(f"- {c['cve_id']} [{c.get('cvss')} {c.get('severity')}] {c.get('description', '')[:200]}")
            t.append(f"  https://nvd.nist.gov/vuln/detail/{c['cve_id']}")
        t.append("")
    for src, items in by_src.items():
        t.append(f"== {src} ==")
        for n in items[:MAX_NEWS_PER_SOURCE]:
            t.append(f"- {n['title']}\n  {n['url']}")
        t.append("")
    t.append(f"Full data: {REPO_URL}/tree/main/data")
    text = "\n".join(t)

    # ---------------- HTML (all feed content escaped: it is untrusted input)
    e = lambda s: escape(str(s or ""))
    h = [f"""<!doctype html><html><body style="margin:0;padding:0;background:#f4f5f7;">
<div style="max-width:720px;margin:0 auto;padding:24px 16px;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#101828;">
<h1 style="font-size:20px;margin:0 0 4px;">Threat Intel Digest</h1>
<div style="color:#667085;font-size:13px;margin-bottom:16px;">{e(date)}, last {hours} hours</div>
<table role="presentation" style="width:100%;border-collapse:collapse;margin-bottom:20px;"><tr>
{_stat(len(kev), 'Newly exploited (KEV)', '#b42318')}{_stat(crit, 'Critical CVEs', '#c4320a')}
{_stat(len(nvd), 'High+ CVEs', '#344054')}{_stat(len(news), 'News items', '#344054')}
</tr></table>"""]

    if kev:
        h.append(_h2("Newly exploited in the wild (CISA KEV)"))
        for c in kev:
            rw = ('<span style="background:#b42318;color:#fff;font-size:11px;padding:1px 6px;'
                  'border-radius:3px;margin-left:6px;">RANSOMWARE</span>') if c.get("ransomware_use") == "Known" else ""
            h.append(f"""<div style="background:#fff;border-left:4px solid #b42318;padding:10px 12px;margin-bottom:8px;">
<a href="https://nvd.nist.gov/vuln/detail/{e(c['cve_id'])}" style="font-weight:600;color:#101828;">{e(c['cve_id'])}</a>{rw}
<span style="color:#667085;"> · {e(c.get('vendor'))} {e(c.get('product'))}</span>
<div style="font-size:14px;margin-top:4px;">{e(c.get('description'))}</div>
<div style="font-size:12px;color:#667085;margin-top:4px;">Added {e(c.get('date_added'))} · Remediation due {e(c.get('due_date'))}</div></div>""")

    if nvd:
        h.append(_h2(f"High &amp; critical CVEs ({len(nvd)}{', top ' + str(MAX_CVE) if len(nvd) > MAX_CVE else ''})"))
        h.append('<table style="width:100%;border-collapse:collapse;background:#fff;font-size:13px;">')
        for c in nvd[:MAX_CVE]:
            col = SEV_COLOR.get((c.get("severity") or "").upper(), "#475467")
            h.append(f"""<tr style="border-bottom:1px solid #eaecf0;vertical-align:top;">
<td style="padding:8px;white-space:nowrap;"><a href="https://nvd.nist.gov/vuln/detail/{e(c['cve_id'])}" style="color:#101828;font-weight:600;">{e(c['cve_id'])}</a><br>
<span style="color:{col};font-weight:600;">{e(c.get('cvss'))} {e(c.get('severity'))}</span></td>
<td style="padding:8px;">{e((c.get('description') or '')[:300])}</td></tr>""")
        h.append("</table>")

    if by_src:
        h.append(_h2("News"))
        for src, items in by_src.items():
            h.append(f'<div style="font-weight:600;font-size:14px;margin:14px 0 6px;">{e(src)} '
                     f'<span style="color:#667085;font-weight:400;">({len(items)})</span></div><ul style="margin:0;padding-left:18px;">')
            for n in items[:MAX_NEWS_PER_SOURCE]:
                h.append(f'<li style="margin-bottom:6px;font-size:14px;"><a href="{e(n["url"])}" style="color:#175cd3;">{e(n["title"])}</a></li>')
            h.append("</ul>")

    h.append(f"""<div style="margin-top:28px;font-size:12px;color:#667085;border-top:1px solid #eaecf0;padding-top:12px;">
Generated automatically from <a href="{REPO_URL}" style="color:#667085;">threat-intel-feed</a> ·
<a href="{REPO_URL}/tree/main/data" style="color:#667085;">full data</a></div></div></body></html>""")
    return subject, text, "\n".join(h)


def _stat(n, label, color):
    return (f'<td style="background:#fff;padding:10px;text-align:center;border:4px solid #f4f5f7;">'
            f'<div style="font-size:22px;font-weight:700;color:{color};">{n}</div>'
            f'<div style="font-size:12px;color:#667085;">{label}</div></td>')


def _h2(title):
    return f'<h2 style="font-size:16px;margin:24px 0 10px;border-bottom:2px solid #101828;padding-bottom:4px;">{title}</h2>'


def main() -> int:
    hours = int(os.environ.get("DIGEST_HOURS") or 24)
    news, cves = load_window(hours)
    subject, text, html = build(news, cves, hours)
    print(subject)

    host, user, pw, to = (os.environ.get(k) for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "DIGEST_TO"))
    if "--dry-run" in sys.argv or not all((host, user, pw, to)):
        (ROOT / "digest_preview.html").write_text(html, encoding="utf-8")
        print("Dry run (SMTP not configured): wrote digest_preview.html")
        return 0 if "--dry-run" in sys.argv else 1

    if not news and not cves:
        print("Nothing new in window; skipping send.")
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
    print("Sent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
