# threat-intel-feed

Hourly threat intel collector running on GitHub Actions. It fetches news from RSS/Atom feeds and CVE data from NVD and CISA KEV, then commits the results back into this repo.

## Layout

| Path | Contents |
|---|---|
| `sources.yaml` | **Edit this** to add or remove feeds |
| `data/latest.json` | Rolling last-24h snapshot. **Point your AI tool here** |
| `data/news/YYYY-MM-DD.json` | All new news items, grouped by UTC fetch day |
| `data/cve/YYYY-MM-DD.json` | New or updated CVEs (NVD) and new KEV entries |
| `state/state.json` | Last run time, de-dup memory, and last errors |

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

[`digest.py`](digest.py) runs daily at 09:00 IST through `.github/workflows/digest.yml`. It sends an HTML email with three sections: new KEV entries, the top 25 high and critical CVEs, and news grouped by source. If there is no new data, nothing is sent. To send one right away, run `gh workflow run digest.yml` and optionally add `-f hours=72` to cover a longer period.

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
