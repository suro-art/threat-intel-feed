# threat-intel-feed

Hourly threat intel collector running on GitHub Actions. It fetches news from RSS/Atom feeds and CVE data from NVD and CISA KEV, then commits the results back into this repo.

## Layout

| Path | Contents |
|---|---|
| `sources.yaml` | **Edit this** to add or remove feeds |
| `data/latest.json` | Rolling last-24h snapshot. **Point your AI tool here** |
| `data/news/YYYY-MM-DD.json` | All new news items, grouped by UTC fetch day |
| `data/cve/YYYY-MM-DD.json` | New CVEs (NVD, CVSS ≥ 7) and new KEV entries |
| `data/osv/YYYY-MM-DD.json` | New OSV.dev malicious-package reports and HIGH/CRITICAL package advisories |
| `state/state.json` | Last run time, de-dup memory, and last errors |
| `state/outbox.json` | Items waiting to be emailed |

## Adding a source

Append an entry under `news:` in `sources.yaml`:

```yaml
  - name: Some Vendor Blog
    url: https://example.com/feed.xml
```

Commit and push the change. The next hourly run picks it up.

## Run now

Open **Actions → Fetch threat intel → Run workflow**, or run `gh workflow run fetch.yml`.

## Optional: NVD API key

Without a key, NVD allows 5 requests per 30 s, which is enough for an hourly delta. To raise the limit, request a free key at <https://nvd.nist.gov/developers/request-an-api-key> and add it as a repo secret named `NVD_API_KEY`.

## Email digest

[`digest.py`](digest.py) runs **hourly**, right after the fetch, in the same workflow. Each email contains only the items that are new since the last email that was sent:

- `fetch.py` adds newly seen items to `state/outbox.json`. An item's ID is recorded the first time it is seen, so the item is never queued again, even if its source updates it later.
- `digest.py` emails the outbox and **empties it only after a successful send**. If a send fails, the items go out with the next run.
- If the outbox is empty, **no email is sent**.

The email has these sections: newly exploited (CISA KEV), high and critical CVEs, malicious packages and package advisories from OSV, then news and research grouped by source.

The workflow needs these repo secrets. They are secrets because this repo is public.

| Secret | Gmail example |
|---|---|
| `SMTP_HOST` | `smtp.gmail.com` |
| `SMTP_PORT` | `587` |
| `SMTP_USER` | your Gmail address |
| `SMTP_PASS` | a Gmail [App Password](https://myaccount.google.com/apppasswords), not your normal password |
| `DIGEST_TO` | recipient(s), comma-separated |
| `DIGEST_FROM` | optional |

To preview the email without sending it, run `python digest.py --dry-run`. This writes `digest_preview.html`.

## Feeding an AI tool

Raw URL: <https://raw.githubusercontent.com/suro-art/threat-intel-feed/main/data/latest.json>

The file is refreshed hourly and contains `news[]` and `cve[]` (KEV entries first, then NVD sorted by CVSS) plus `counts`.
