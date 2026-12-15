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

## Feeding an AI tool

Raw URL: <https://raw.githubusercontent.com/suro-art/threat-intel-feed/main/data/latest.json>

The file is refreshed hourly and contains `news[]` and `cve[]` (KEV entries first, then NVD sorted by CVSS) plus `counts`.
