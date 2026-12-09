import html
import logging
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.news import NewsArticle
from app.models.news_source_status import NewsSourceStatus

logger = logging.getLogger("sentinelsoc.news")

NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("GBHackers", "https://gbhackers.com/feed/"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("Security Affairs", "https://securityaffairs.com/feed"),
    ("SANS Internet Storm Center", "https://isc.sans.edu/rssfeed.xml"),
    ("Google Project Zero", "https://projectzero.google/feed.xml"),
]

_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


def _text(value: str | None) -> str:
    if not value:
        return ""
    value = html.unescape(value)
    value = _TAG_RE.sub(" ", value)
    return _SPACE_RE.sub(" ", value).strip()


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value.strip())
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (TypeError, ValueError):
            return None


def _category(title: str, description: str, categories: list[str]) -> str:
    text = f"{title} {description} {' '.join(categories)}".lower()
    rules = [
        ("Security Advisories", ("security advisory", "advisory")),
        ("Threat Intelligence", ("threat intelligence", "campaign", "indicator", "iocs")),
        ("Malware and Ransomware", ("ransomware", "malware", "trojan", "botnet")),
        ("Data Breaches", ("data breach", "breach", "leaked", "exposed data")),
        ("Phishing and Scams", ("phishing", "scam", "sms fraud", "social engineering")),
        ("Exploit Developments", ("exploit development", "proof of concept", "poc", "weaponized")),
        ("Cyberattacks", ("attack", "hacking", "intrusion", "compromise")),
        ("Vulnerability Disclosures", ("vulnerability", "cve-", "patch", "zero-day", "zeroday")),
        ("Security Research", ("research", "project zero", "analysis", "disclosure")),
        ("Industry News", ("enterprise", "organization", "company", "government")),
    ]
    for category, terms in rules:
        if any(term in text for term in terms):
            return category
    return "General Cybersecurity"


def _child_text(parent, tag: str) -> str:
    if parent is None:
        return ""
    if "}" in tag:
        return _text(parent.find(tag).text if parent.find(tag) is not None else None)
    result = parent.find(tag)
    if result is not None:
        return _text(result.text)
    for child in parent:
        local = child.tag.rsplit("}", 1)[-1]
        if local == tag:
            return _text(child.text)
    return ""


def _rss_items(root) -> list[dict]:
    items = []
    channel = root.find(".//channel")
    candidates = channel.findall("item") if channel is not None else root.findall(".//{*}entry")
    for item in candidates:
        title = _child_text(item, "title")
        link = _child_text(item, "link")
        if not link:
            link_node = item.find("link")
            if link_node is not None:
                link = (link_node.attrib.get("href") or "").strip()
        description = _child_text(item, "description") or _child_text(item, "summary")
        if not description:
            description = _child_text(item, "content")
        guid = _child_text(item, "guid") or _child_text(item, "id") or link
        pub = _child_text(item, "pubDate") or _child_text(item, "published") or _child_text(item, "updated")
        categories = [
            _text(node.text)
            for node in item.findall("category")
            if node.text
        ]
        image_url = ""
        for child in item:
            local = child.tag.rsplit("}", 1)[-1]
            if local in {"thumbnail", "content"}:
                image_url = child.attrib.get("url") or ""
                if image_url:
                    break
            if local == "enclosure":
                image_url = child.attrib.get("url") or ""
                if image_url:
                    break
        items.append({
            "title": title,
            "link": link,
            "description": description,
            "guid": guid,
            "pubDate": pub,
            "categories": categories,
            "image_url": image_url,
        })
    return items


async def refresh_news(db: Session) -> dict:
    collected = 0
    updated = 0
    failed = []

    timeout = settings.REQUEST_TIMEOUT_SECONDS
    async with httpx.AsyncClient(follow_redirects=True) as client:
        for publisher, feed_url in NEWS_FEEDS:
            status = db.query(NewsSourceStatus).filter(
                NewsSourceStatus.publisher == publisher
            ).first()
            if status is None:
                status = NewsSourceStatus(publisher=publisher, feed_url=feed_url)
                db.add(status)
            status.last_attempt_at = datetime.now(timezone.utc)
            status.records_collected = 0
            status.error_message = None
            try:
                response = await client.get(
                    feed_url,
                    headers={"Accept": "application/rss+xml, application/atom+xml, application/xml"},
                    timeout=timeout,
                )
                response.raise_for_status()
                root = ElementTree.fromstring(response.content)
                items = _rss_items(root)
                for item in items:
                    title = item["title"].strip()
                    url = item["link"].strip()
                    if not title or not url:
                        continue
                    external_id = item["guid"].strip() or url
                    description = item["description"].strip()
                    published_at = _parse_date(item["pubDate"])
                    category = _category(title, description, item["categories"])

                    existing = db.query(NewsArticle).filter(NewsArticle.external_id == external_id).first()
                    if existing:
                        changed = False
                        if existing.description != description:
                            existing.description = description
                            changed = True
                        if existing.summary != description[:500]:
                            existing.summary = description[:500]
                            changed = True
                        if item["image_url"] and existing.image_url != item["image_url"]:
                            existing.image_url = item["image_url"][:2000]
                            changed = True
                        if changed:
                            updated += 1
                        continue

                    db.add(NewsArticle(
                        external_id=external_id[:1000],
                        title=title[:500],
                        description=description[:5000],
                        summary=description[:500],
                        publisher=publisher,
                        category=category,
                        url=url[:2000],
                        image_url=item["image_url"][:2000] if item["image_url"] else None,
                        published_at=published_at,
                    ))
                    collected += 1
                    status.records_collected += 1
                status.last_success_at = datetime.now(timezone.utc)
                db.commit()
            except Exception as exc:
                db.rollback()
                logger.exception("News feed refresh failed for %s", publisher)
                status.error_message = str(exc)
                db.commit()
                failed.append({"publisher": publisher, "error": str(exc)})

    return {
        "status": "completed" if not failed else "partial",
        "collected": collected,
        "updated": updated,
        "failed": failed,
    }
