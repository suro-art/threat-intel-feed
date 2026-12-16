# threat-intel-feed

Threat intel collector (every 15 minutes) running on GitHub Actions. It fetches news from RSS/Atom feeds and CVE data from NVD and CISA KEV, then commits the results back into this repo.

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

Commit and push the change. The next run picks it up.

Sources without RSS are fetched by [`advisories.py`](advisories.py) and toggled under `advisories:` in `sources.yaml`:

| Source | What it adds |
|---|---|
| Microsoft Patch Tuesday (MSRC CVRF API) | Microsoft's own "Exploited: Yes" / "Publicly disclosed" flags, severity and KB numbers for Microsoft-issued CVEs (Critical, exploited or disclosed only) |
| Broadcom / VMware advisories | VMSA advisories for vSphere, ESXi, vCenter and the rest of VMware Cloud Foundation |
| CERT-In advisories | CIAD advisories from the Indian CERT |

Older CVEs that NVD scores or re-analyses late also carry a `changes` field, taken from NVD's change history (for example "NVD Initial Analysis: added CVSS V3.1 score, affected products (CPE)"). The email shows this as "What changed".

## Schedule

Two triggers start the job:

- An external trigger every **15 minutes**. A [cron-job.org](https://cron-job.org) job calls the GitHub API with a fine-grained token that can only run Actions on this repo.
- GitHub's own schedule at **:08, :23, :38 and :53** (UTC), as a backup.

The first job in each window does the work. Any run that starts within 12 minutes of the last one skips itself, so you get at most one digest every 15 minutes, and none when nothing is new.

## Health check

Every run that does work pings [healthchecks.io](https://healthchecks.io) (free). A run where the fetch, commit or email failed sends a failure ping instead. healthchecks.io emails you on a failure ping, or when pings stop arriving because the trigger or GitHub Actions stopped running.

Setup: create a check with period **15 minutes** and grace **2 hours**, then store its ping URL as the `HEALTHCHECK_URL` repo secret. Without the secret the step does nothing.

## Run now

Open **Actions → Fetch threat intel → Run workflow** and tick **force**. From the terminal, run `gh workflow run fetch.yml -f force=true`.

## Optional: NVD API key

Without a key, NVD allows 5 requests per 30 s, which is enough for an hourly delta. To raise the limit, request a free key at <https://nvd.nist.gov/developers/request-an-api-key> and add it as a repo secret named `NVD_API_KEY`.

## Email digest

[`digest.py`](digest.py) runs **every 15 minutes**, right after the fetch, in the same workflow. Each email contains only the items that are new since the last email that was sent:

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
| `DIGEST_TO` | visible recipient(s), comma-separated |
| `DIGEST_BCC` | optional hidden recipient(s), comma-separated |
| `DIGEST_FROM` | optional, e.g. `Threat Intel <alerts@gmail.com>` |

To preview the email without sending it, run `python digest.py --dry-run`. This writes `digest_preview.html`.

## Tech stack filter

Fill in [docs/tech-stack-template.txt](docs/tech-stack-template.txt): keep what you run, delete the rest. It includes a full section for container components. Store the result as the `TECH_STACK` secret (never commit it):

```powershell
Get-Content C:\Users\<you>\tech-stack.txt -Raw | gh secret set TECH_STACK -R suro-art/threat-intel-feed
```

With the secret set, the email opens with **Affecting your stack**: full cards for the CVEs, KEV entries, OSV advisories and news that match your list. Everything else is listed under **Other notable** as one-liners. Matching uses NVD's vendor/product data, the KEV vendor and product fields, OSV package names, and keywords in the CVE text. When an AI key is set, Claude also flags related items the fixed rules missed. Match results stay in memory and are never written to the public repo.

## AI assessment

Before each email, [`assess.py`](assess.py) sends the hour's new vulnerabilities to Claude, along with the hour's news headlines for context. The batch includes every KEV entry, every OSV advisory, and the 40 highest-CVSS NVD CVEs. Claude returns:

- **for each vulnerability:** a priority (`P1` act now, `P2` this week, `P3` scheduled patching, `P4` monitor), an exploitation status (`confirmed` / `likely` / `unlikely` / `unknown`), what is affected, a rationale, and a concrete action.
- **an analyst briefing:** a 3–6 sentence summary plus up to 5 top actions. It appears at the top of the email.

Configure the model, effort, CVE limit and your environment description (`context`) under `ai:` in `sources.yaml`. Filling in `context` makes the priorities fit your stack. This step needs an `ANTHROPIC_API_KEY` repo secret. If the key is missing or the call fails, the email still goes out, just without AI notes.

## Ingesting into your own AI system

Everything lives as JSON in this public repo. Each vulnerability carries its `ai` assessment once one has been made.

| What | URL | Use for |
|---|---|---|
| Rolling 24 h snapshot | `https://raw.githubusercontent.com/suro-art/threat-intel-feed/main/data/latest.json` | Hourly polling: `news[]`, `cve[]`, `osv[]`, `briefings[]`, `counts` |
| Daily files | `.../main/data/{news,cve,osv,briefings}/YYYY-MM-DD.json` | Backfill and history |
| Whole history | `git clone https://github.com/suro-art/threat-intel-feed` | Bulk load or building a RAG index |

Every item has a stable `id` (`news:…`, `cve:CVE-…`, `kev:CVE-…`, `osv:…`), so you can upsert by `id` and re-reading is safe. See [docs/INGEST.md](docs/INGEST.md) for the schema and a polling example.
