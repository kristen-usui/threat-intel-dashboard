# PIR-Driven Threat Intel Dashboard

A threat intelligence news dashboard built the way a CTI analyst works. Instead of just listing headlines, it scores public reporting against your **priority intelligence requirements (PIRs)**, flags **collection gaps**, highlights stories **corroborated** by multiple sources, enriches CVEs with **CISA KEV** and **EPSS**, suggests **MITRE ATT&CK and ATLAS** techniques, and turns your triage into a **daily intelligence brief**.

It runs entirely on GitHub for free: a scheduled GitHub Action collects the feeds, and GitHub Pages hosts the dashboard. No server, no API keys.

![Dashboard](docs/screenshot-dashboard.png)

## What makes it different

Most threat intel feed readers aggregate headlines. This one applies the intelligence cycle:

| Feature | Why it matters |
|---|---|
| **PIR scoring** | Each item is matched against your PIRs, and a relevance score (0–10) ranks what matters to *your* organization first. |
| **Collection gaps** | A PIR with no matching reporting in 7 days is flagged, a cue to add sources rather than assume nothing is happening. |
| **Corroboration** | Stories reported by multiple independent sources, or sharing a CVE, are grouped so analysts can tell single-source claims from confirmed reporting. |
| **CVE enrichment** | CVEs found in reporting are checked against the CISA Known Exploited Vulnerabilities catalog (including known ransomware use) and given an EPSS exploitation probability. |
| **Technique suggestions** | Keyword rules suggest ATT&CK and ATLAS techniques, including AI-specific ones like prompt injection and poisoned MCP tools. |
| **Analyst triage** | Mark items Reviewed, Relevant or Escalate and add notes on impact and actions. |
| **Daily brief** | One click builds a Markdown brief with a bottom line up front (BLUF), escalated items grouped by PIR, new KEV entries and collection gaps. |

![Daily brief](docs/screenshot-brief.png)

## How it works

```
GitHub Action (every 4 hours)
  └─ scripts/fetch_feeds.py
       ├─ fetch public RSS/Atom feeds from config/feeds.json
       ├─ normalize, strip tracking parameters, de-duplicate
       ├─ extract CVE IDs → enrich with CISA KEV + FIRST EPSS
       └─ write data/feed.json → commit → GitHub Pages redeploys

Browser (index.html)
  └─ load data/feed.json
       ├─ PIR matching and relevance scoring
       ├─ corroboration clustering and collection-gap detection
       ├─ technique suggestions
       └─ triage, notes and brief (saved in your browser only)
```

The collector uses only the Python standard library, so the Action needs no installs. It keeps a rolling 14-day window and stores only titles, links and short excerpts, with every item linking back to the original publisher.

## Setup

1. **Create a public repo** named `threat-intel-dashboard` and upload everything in this folder.
   - The workflow lives in a hidden `.github` folder, which drag-and-drop uploads often skip. If `.github/workflows/update-feed.yml` doesn't appear in your repo, click **Add file → Create new file**, type `.github/workflows/update-feed.yml` as the name, paste in the file's contents, and commit.
2. **Turn on GitHub Pages**: **Settings → Pages → Deploy from a branch → `main` / `(root)`**.
3. **Run the collector once**: go to the **Actions** tab, select **Update threat intel feed**, and click **Run workflow**. After it finishes (about a minute), the demo data is replaced with live reporting, and it then updates every 4 hours on its own.
   - If the run fails at the commit step with a permissions error, go to **Settings → Actions → General → Workflow permissions**, choose **Read and write permissions**, and run it again.

Until the first run, the dashboard shows clearly labeled **fictional demo data**, so the site works the moment it's published.

## Customize

- **PIRs**: click **Edit PIRs** in the dashboard. Each PIR has a name, a priority (high, medium or low) and keywords. End a keyword with `*` to match variations (`impersonat*` matches *impersonate* and *impersonation*). PIRs are saved in your browser.
- **Sources**: edit `config/feeds.json` to add or remove RSS/Atom feeds. Set `"tier": 1` for primary sources (government advisories, vendor research) and `2` for news. Add `"disabled": true` to pause a source. If a feed fails, the dashboard's **Collection sources** list marks it with the error.
- **Schedule**: change the `cron` line in `.github/workflows/update-feed.yml`.

## Relevance score

| Signal | Points |
|---|---|
| Matched PIRs: high 3, medium 2, low 1 (capped at 5) | up to 5 |
| A mentioned CVE is in CISA KEV (or EPSS ≥ 10%: 1 point) | 2 |
| Corroborated by other sources (1 per extra source) | up to 2 |
| Primary source (tier 1) | 0.5 |
| Published in the last 24 hours | 0.5 |

## Testing with demo data

The `demo/` folder holds fictional feeds (made-up sources, vendors, threat groups and `CVE-2099-*` IDs) for testing the full pipeline offline:

```
python demo/make_fixtures.py
python scripts/fetch_feeds.py --offline demo/fixtures --config demo/feeds.demo.json --demo --now 2026-12-18T20:00:00Z
python -m http.server 8000   # then open http://localhost:8000
```

The dashboard has to be served over HTTP (GitHub Pages or a local server) because browsers block loading `data/feed.json` from a page opened directly as a file.

## Notes and limitations

- Technique tags are keyword-based **suggestions** for triage, not analyst-confirmed mappings.
- Corroboration uses shared CVEs and title similarity, so it can miss stories with very different headlines or occasionally group related but separate stories.
- Publishers change feed URLs occasionally. Check the **Collection sources** panel for failures.
- GitHub pauses scheduled workflows in repos with no activity for 60 days. If updates stop, re-enable the workflow from the Actions tab.

## License

[MIT](LICENSE)
