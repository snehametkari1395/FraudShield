"""Public threat feeds: lists of known phishing and malware links.

- OpenPhish community feed: free, no account.
- URLhaus (abuse.ch): free, but needs an Auth-Key since October 2026
  (URLHAUS_API_KEY). Skipped when no key is set.

Each refresh replaces that source's entries. Messages are matched by exact
link, and by host name unless the host is a big shared platform (Google
Docs, GitHub, Dropbox...), where one bad file says nothing about the others.
"""

import hashlib
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, func, select

from app.config import _env
from app.db import SessionLocal
from app.models import FeedEntryRecord

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
MAX_BYTES = 5_000_000
MAX_ENTRIES = 20_000
USER_AGENT = "FraudShield threat-feed updater"

# Hosts where anyone can upload content: a listed link there marks one file, not the whole site.
SHARED_HOSTS = {
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "github.com", "raw.githubusercontent.com", "gist.github.com",
    "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms",
    "sharepoint.com", "bit.ly", "tinyurl.com", "t.co", "ipfs.io", "cloudflare-ipfs.com",
    "discord.com", "cdn.discordapp.com", "pastebin.com", "wetransfer.com", "we.tl", "linktr.ee",
    "notion.site", "canva.com", "www.canva.com", "forms.office.com", "web.archive.org",
}


def normalise(url: str) -> str:
    """Lower-case scheme and host, drop the fragment and a trailing slash."""
    parts = urlsplit(url.strip())
    path = parts.path.rstrip("/") or ""
    query = f"?{parts.query}" if parts.query else ""
    return f"{(parts.hostname or '').casefold()}{path}{query}"


def url_key(url: str) -> str:
    return hashlib.sha256(normalise(url).encode("utf-8")).hexdigest()


def _host(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").casefold()
    except ValueError:
        return ""


def _download(url: str, headers: dict | None = None, method: str = "GET") -> bytes:
    with httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": USER_AGENT, **(headers or {})}) as client:
        with client.stream(method, url) as response:
            response.raise_for_status()
            chunks, size = [], 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ValueError("Feed is larger than expected.")
                chunks.append(chunk)
    return b"".join(chunks)


def parse_openphish(text: str) -> list[dict]:
    return [
        {"url": line.strip(), "threat": "phishing"}
        for line in text.splitlines()
        if re.match(r"^https?://", line.strip())
    ]


def parse_urlhaus(payload: dict) -> list[dict]:
    if payload.get("query_status") != "ok":
        raise ValueError(f"URLhaus answered: {payload.get('query_status', 'unknown error')}")
    return [
        {"url": item["url"], "threat": item.get("threat") or "malware"}
        for item in payload.get("urls", [])
        if isinstance(item, dict) and str(item.get("url", "")).startswith(("http://", "https://"))
        and item.get("url_status") != "offline"
    ]


def _store(source: str, entries: list[dict]) -> int:
    rows, seen = [], set()
    now = datetime.now(timezone.utc)
    for entry in entries[:MAX_ENTRIES]:
        url = entry["url"][:2048]
        key, host = url_key(url), _host(url)
        if not host or key in seen:
            continue
        seen.add(key)
        rows.append(FeedEntryRecord(source=source, url=url, url_key=key, host=host,
                                    threat=entry["threat"][:60], fetched_at=now))
    with SessionLocal() as session:
        session.execute(delete(FeedEntryRecord).where(FeedEntryRecord.source == source))
        session.add_all(rows)
        session.commit()
    return len(rows)


def refresh_feeds() -> list[dict]:
    """Download every available feed. One failing feed never stops the others."""
    results = []
    try:
        count = _store("OpenPhish", parse_openphish(_download(OPENPHISH_URL).decode("utf-8", "replace")))
        results.append({"source": "OpenPhish", "ok": True, "entries": count, "detail": ""})
    except (httpx.HTTPError, ValueError) as error:
        results.append({"source": "OpenPhish", "ok": False, "entries": 0, "detail": error.__class__.__name__})

    key = _env("URLHAUS_API_KEY")
    if not key:
        results.append({"source": "URLhaus", "ok": False, "entries": 0,
                        "detail": "Needs a free Auth-Key from auth.abuse.ch in URLHAUS_API_KEY"})
    else:
        try:
            import json

            payload = json.loads(_download(URLHAUS_URL, headers={"Auth-Key": key}))
            count = _store("URLhaus", parse_urlhaus(payload))
            results.append({"source": "URLhaus", "ok": True, "entries": count, "detail": ""})
        except (httpx.HTTPError, ValueError) as error:
            results.append({"source": "URLhaus", "ok": False, "entries": 0, "detail": error.__class__.__name__})
    return results


def feed_status() -> list[dict]:
    with SessionLocal() as session:
        rows = session.execute(
            select(FeedEntryRecord.source, func.count(), func.max(FeedEntryRecord.fetched_at))
            .group_by(FeedEntryRecord.source)
        ).all()
    return [{"source": source, "entries": count, "updated": updated} for source, count, updated in rows]


def feed_hits(urls: list[str]) -> list[dict]:
    """Feed entries matching these links: exact link, or same host unless it's a shared platform."""
    if not urls:
        return []
    keys = {url_key(url): url for url in urls}
    hosts = {_host(url): url for url in urls}
    hosts = {host: url for host, url in hosts.items() if host and host not in SHARED_HOSTS
             and not any(host.endswith("." + shared) for shared in SHARED_HOSTS)}
    with SessionLocal() as session:
        exact = session.scalars(select(FeedEntryRecord).where(FeedEntryRecord.url_key.in_(list(keys)))).all()
        by_host = session.scalars(select(FeedEntryRecord).where(FeedEntryRecord.host.in_(list(hosts)))).all() if hosts else []
    hits, seen = [], set()
    for record, match in [(r, "link") for r in exact] + [(r, "host") for r in by_host]:
        url = keys.get(record.url_key) if match == "link" else hosts.get(record.host)
        if url and (url, record.source) not in seen:
            seen.add((url, record.source))
            hits.append({"url": url, "source": record.source, "threat": record.threat, "match": match})
    return hits
