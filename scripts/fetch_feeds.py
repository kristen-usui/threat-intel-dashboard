#!/usr/bin/env python3
"""
Threat intel feed collector.

Fetches public RSS/Atom feeds listed in config/feeds.json, normalizes and
de-duplicates items, extracts CVE IDs, enriches them with CISA KEV status and
FIRST EPSS scores, and writes data/feed.json for the dashboard.

Uses only the Python standard library, so the GitHub Action needs no installs.

Usage:
  python scripts/fetch_feeds.py                  # live run (used by the Action)
  python scripts/fetch_feeds.py --offline DIR    # test run: read feeds from local files in DIR
"""
import argparse
import hashlib
import html
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "feeds.json"
OUTPUT = ROOT / "data" / "feed.json"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="

RETENTION_DAYS = 14        # how long items stay in the feed
MAX_ITEMS = 800            # hard cap on stored items
SUMMARY_CHARS = 320        # feeds are syndicated; keep only a short excerpt
TIMEOUT = 25
USER_AGENT = "threat-intel-dashboard/1.0 (+https://github.com/)"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


# ---------------------------------------------------------------- helpers
class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    p = _TextExtractor()
    try:
        p.feed(raw)
        text = " ".join(p.parts)
    except Exception:
        text = re.sub(r"<[^>]+>", " ", raw)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def truncate(text: str, n: int) -> str:
    if len(text) <= n:
        return text
    cut = text[:n].rsplit(" ", 1)[0]
    return cut.rstrip(",.;:") + "\u2026"


def parse_date(value: str):
    if not value:
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)          # RFC 822 (RSS)
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))   # ISO 8601 (Atom)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read()


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def child_text(el, *names):
    for c in el:
        if local_name(c.tag) in names and (c.text or "").strip():
            return c.text.strip()
    return ""


# ---------------------------------------------------------------- parsing
def parse_feed(data: bytes, source: dict):
    root = ET.fromstring(data)
    items = []
    entries = [e for e in root.iter() if local_name(e.tag) in ("item", "entry")]
    for e in entries:
        title = strip_html(child_text(e, "title"))
        link = child_text(e, "link")
        if not link:  # Atom: <link href="..." rel="alternate"/>
            for c in e:
                if local_name(c.tag) == "link" and c.get("href") and c.get("rel", "alternate") == "alternate":
                    link = c.get("href")
                    break
        if not title or not link:
            continue
        raw_summary = child_text(e, "description", "summary", "content", "encoded")
        published = parse_date(child_text(e, "pubDate", "published", "updated", "date"))
        items.append({
            "title": title,
            "link": link.strip(),
            "summary": truncate(strip_html(raw_summary), SUMMARY_CHARS),
            "published": published,
            "source": source["name"],
            "tier": source.get("tier", 2),
        })
    return items


TRACKING = ("utm_", "fbclid", "gclid", "mc_cid", "mc_eid")


def clean_link(link: str) -> str:
    """Remove tracking parameters but otherwise keep the publisher's URL as-is."""
    parts = urllib.parse.urlsplit(link.strip())
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if not k.lower().startswith(TRACKING)]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment))


def normalize_link(link: str) -> str:
    """Drop tracking parameters so the same story isn't stored twice."""
    parts = urllib.parse.urlsplit(link)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query) if not k.lower().startswith(TRACKING)]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc.lower(), parts.path.rstrip("/"), urllib.parse.urlencode(query), ""))


# ---------------------------------------------------------------- enrichment
def load_kev(offline_dir):
    try:
        raw = (offline_dir / "kev.json").read_bytes() if offline_dir else http_get(KEV_URL)
        data = json.loads(raw)
        kev = {}
        for v in data.get("vulnerabilities", []):
            kev[v["cveID"].upper()] = {
                "dateAdded": v.get("dateAdded", ""),
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            }
        return kev, None
    except Exception as exc:  # keep going without KEV rather than failing the run
        return {}, f"{type(exc).__name__}: {exc}"


def load_epss(cves, offline_dir):
    scores, error = {}, None
    cves = sorted(cves)
    if offline_dir:
        try:
            data = json.loads((offline_dir / "epss.json").read_text())
            for row in data.get("data", []):
                scores[row["cve"].upper()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except FileNotFoundError:
            pass
        return scores, None
    for i in range(0, len(cves), 50):
        batch = ",".join(cves[i:i + 50])
        try:
            data = json.loads(http_get(EPSS_URL + batch))
            for row in data.get("data", []):
                scores[row["cve"].upper()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
    return scores, error


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", type=Path, help="read feeds, kev.json and epss.json from this folder instead of the network")
    ap.add_argument("--demo", action="store_true", help="mark the output as demo data")
    ap.add_argument("--now", help="override the current time (ISO 8601), for reproducible tests")
    ap.add_argument("--config", type=Path, default=CONFIG, help="feed list to use (default: config/feeds.json)")
    args = ap.parse_args()

    now = parse_date(args.now) if args.now else datetime.now(timezone.utc)
    config = json.loads(args.config.read_text())
    feeds = [f for f in config["feeds"] if not f.get("disabled")]

    existing = {}
    if OUTPUT.exists() and not args.offline:
        try:
            prev = json.loads(OUTPUT.read_text())
            if not prev.get("demo"):
                existing = {i["id"]: i for i in prev.get("items", [])}
        except (json.JSONDecodeError, KeyError):
            existing = {}

    statuses, fresh = [], []
    for f in feeds:
        try:
            if args.offline:
                slug = re.sub(r"[^a-z0-9]+", "-", f["name"].lower()).strip("-")
                data = (args.offline / f"{slug}.xml").read_bytes()
            else:
                data = http_get(f["url"])
            items = parse_feed(data, f)
            fresh.extend(items)
            statuses.append({"name": f["name"], "ok": True, "count": len(items)})
        except Exception as exc:
            statuses.append({"name": f["name"], "ok": False, "count": 0, "error": f"{type(exc).__name__}: {exc}"[:200]})
            print(f"WARN {f['name']}: {exc}", file=sys.stderr)

    cutoff = now - timedelta(days=RETENTION_DAYS)
    merged = dict(existing)
    for it in fresh:
        pub = it["published"] or now
        if pub < cutoff or pub > now + timedelta(days=1):
            continue
        key = normalize_link(it["link"])
        iid = hashlib.sha1(key.encode()).hexdigest()[:16]
        cves = sorted({c.upper() for c in CVE_RE.findall(it["title"] + " " + it["summary"])})
        prev = merged.get(iid, {})
        merged[iid] = {
            "id": iid,
            "title": it["title"],
            "link": clean_link(it["link"]),
            "summary": it["summary"],
            "source": it["source"],
            "tier": it["tier"],
            "published": pub.isoformat().replace("+00:00", "Z"),
            "first_seen": prev.get("first_seen") or now.isoformat().replace("+00:00", "Z"),
            "cves": cves,
        }

    items = [i for i in merged.values() if parse_date(i["published"]) and parse_date(i["published"]) >= cutoff]
    items.sort(key=lambda i: i["published"], reverse=True)
    items = items[:MAX_ITEMS]

    all_cves = {c for i in items for c in i["cves"]}
    kev, kev_error = load_kev(args.offline)
    epss, epss_error = load_epss(all_cves, args.offline)
    cve_info = {}
    for c in sorted(all_cves):
        info = {}
        if c in kev:
            info["kev"] = True
            info["kev_added"] = kev[c]["dateAdded"]
            info["ransomware"] = kev[c]["ransomware"]
        if c in epss:
            info.update(epss[c])
        cve_info[c] = info

    kev_recent = []
    recent_cutoff = (now - timedelta(days=RETENTION_DAYS)).date().isoformat()
    for c, v in kev.items():
        if v["dateAdded"] >= recent_cutoff:
            kev_recent.append({"cve": c, **v})
    kev_recent.sort(key=lambda v: (v["dateAdded"], v["cve"]), reverse=True)

    out = {
        "generated": now.isoformat().replace("+00:00", "Z"),
        "demo": bool(args.demo),
        "retention_days": RETENTION_DAYS,
        "sources": statuses,
        "enrichment": {"kev_ok": kev_error is None, "kev_error": kev_error, "epss_error": epss_error},
        "items": items,
        "cve_info": cve_info,
        "kev_recent": kev_recent[:60],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    ok = sum(s["ok"] for s in statuses)
    print(f"Wrote {len(items)} items from {ok}/{len(statuses)} sources; {len(all_cves)} CVEs ({sum(1 for v in cve_info.values() if v.get('kev'))} in KEV).")
    if ok == 0:
        sys.exit(1)  # every source failed: fail the Action so it's visible


if __name__ == "__main__":
    main()
