# Ingesting threat-intel-feed data

This repo publishes threat intel as plain JSON. A GitHub Actions job refreshes it hourly at :07 UTC, usually committing within a few minutes. This page covers what you can read and how to load it into another system.

## Endpoints

Base URL: `https://raw.githubusercontent.com/suro-art/threat-intel-feed/main/`

| Path | Contents |
|---|---|
| `data/latest.json` | Everything fetched in the last 24 h, plus the AI briefings |
| `data/news/YYYY-MM-DD.json` | News items fetched that day (UTC) |
| `data/cve/YYYY-MM-DD.json` | NVD CVEs (CVSS ≥ 7) and CISA KEV additions |
| `data/osv/YYYY-MM-DD.json` | OSV.dev malicious packages and HIGH/CRITICAL advisories |
| `data/briefings/YYYY-MM-DD.json` | Hourly AI analyst briefings |

No authentication is required. The raw CDN caches responses for about 5 minutes.

## Item schema

All items share these fields:

| Field | Type | Notes |
|---|---|---|
| `id` | string | Stable, unique. Upsert on this |
| `type` | `news` \| `cve` \| `kev` \| `osv` | |
| `source` | string | Feed name, e.g. `BleepingComputer`, `NVD`, `CISA KEV`, `OSV.dev` |
| `fetched` | ISO-8601 UTC | When this pipeline first saw the item |
| `published` | ISO-8601 UTC or null | When the source published it |

Fields by type:

- **news:** `title`, `url`, `summary` (HTML stripped, ≤ 2000 chars), `tags[]`
- **cve:** `cve_id`, `cvss`, `severity`, `vector`, `cwe[]`, `cpes[]` (affected `vendor:product` pairs, empty until NVD analyses the CVE), `status`, `description`, `references[]`, `last_modified`
- **kev:** `cve_id`, `vendor`, `product`, `title`, `description`, `date_added`, `due_date`, `ransomware_use`, `required_action`
- **osv:** `osv_id`, `ecosystem`, `packages[]`, `malicious` (bool), `severity`, `aliases[]`, `title`, `description`, `url`

Vulnerability items (`cve`, `kev`, `osv` advisories) also get an `ai` object once they have been assessed:

```json
"ai": {
  "priority": "P1",
  "exploitation": "confirmed",
  "affected": "Microsoft IIS 10 with ASP.NET",
  "rationale": "…",
  "action": "…",
  "model": "claude-opus-5-5",
  "assessed": "2026-12-15T14:07:30Z"
}
```

Each briefing has this shape: `{generated, model, summary, top_actions[], counts}`.

> **Private stack mode.** When the `TECH_STACK` secret is set, the AI assessment is tailored to your environment. In that mode, `ai` fields and briefings are **not** published here, because publishing them would reveal what you run. Stack matching also happens only in memory, inside the email step. Your own AI system should match the raw items against its own internal copy of your stack. The NVD `cpes[]` field (`vendor:product` pairs) and the OSV `ecosystem`/`packages[]` fields make that straightforward.

**Treat all text fields as untrusted input.** They come from public feeds or from an LLM. If your AI system puts them into prompts, wrap them as data, for example inside delimiters, and tell the model not to follow instructions found inside them.

## Polling example (Python)

This script runs hourly at about :20 past the hour. It fetches `latest.json` only when the file has changed, using the ETag, and upserts by `id`.

```python
import json, requests
from pathlib import Path

URL = "https://raw.githubusercontent.com/suro-art/threat-intel-feed/main/data/latest.json"
STATE = Path("ti_state.json")

state = json.loads(STATE.read_text()) if STATE.exists() else {"etag": None, "seen": []}
headers = {"If-None-Match": state["etag"]} if state["etag"] else {}
r = requests.get(URL, headers=headers, timeout=30)

if r.status_code == 200:
    data = r.json()
    seen = set(state["seen"])
    for kind in ("news", "cve", "osv"):
        for item in data[kind]:
            upsert_into_your_store(item)     # e.g. DB row and/or vector index, keyed on item["id"]
            seen.add(item["id"])
    for b in data["briefings"]:
        upsert_into_your_store({"id": "briefing:" + b["generated"], "type": "briefing", **b})
    STATE.write_text(json.dumps({"etag": r.headers.get("ETag"), "seen": sorted(seen)[-50000:]}))
# 304 Not Modified -> nothing new
```

Re-upserting the same item after it gains an `ai` field updates it in place.

## Patterns for a home-grown AI

- **RAG / Q&A** ("are we affected by…?"). Embed one document per item: `title + description + ai.rationale`. Store `id`, `type`, `cve_id`, `ai.priority` and `published` as metadata so you can filter, for example to P1/P2 items from the last 7 days.
- **Asset correlation.** Join `kev.vendor`/`product`, `osv.packages[]` and `ecosystem` against your CMDB or SBOM, so that only items affecting software you actually run get raised.
- **Alerting.** Filter on `ai.priority == "P1"` or `type == "kev"` and push matches to your ticketing or chat tool.
- **Push instead of pull.** If your system needs data pushed to it, a webhook step can be added to the workflow. It would POST each hour's new items, with an HMAC signature, to your endpoint.
