"""Shared phishing intelligence and conservative email-scam signals.

The app downloads a maintained public phishing-domain feed and an opt-in
community report feed. Community reports are warnings only; only the
maintained public feed can automatically quarantine a message. No message
body, subject, mailbox address, or attachment is shared.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode, urlsplit


PHISHING_DOMAINS_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
PHISHING_SHA256_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/checksums/"
    "master/phishing-domains-ACTIVE.txt.sha256"
)
COMMUNITY_REPORTS_URL = (
    "https://raw.githubusercontent.com/thdev-afk/NetZeroMail/main/"
    "threat_intel/community_reports.json"
)
NETZERO_REPORT_URL = "https://github.com/thdev-afk/NetZeroMail/issues/new"
REPORT_MARKER = "<!-- netzero-scam-report:v1 -->"
MAX_DOMAIN_FEED_BYTES = 20 * 1024 * 1024
MAX_COMMUNITY_FEED_BYTES = 2 * 1024 * 1024
MAX_DOMAINS = 1_000_000
MAX_REPORTS = 50_000
FEED_REFRESH_SECONDS = 12 * 60 * 60

_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\[\]{}\"']{1,2048}")
_URGENCY_WORDS = (
    "urgent", "immediately", "within 24 hours", "final notice",
    "account suspended", "account locked", "unusual activity",
    "action required", "verify now", "limited access",
)
_CREDENTIAL_WORDS = (
    "password", "sign in", "sign-in", "log in", "login",
    "verify your account", "confirm your account", "security code",
    "one-time code", "one time code", "bank details", "card number",
    "social security", "payment information",
)
_FINANCIAL_WORDS = (
    "wire transfer", "gift card", "crypto", "cryptocurrency",
    "payment overdue", "invoice attached", "update billing",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(value: str) -> str:
    """Return a normalized public hostname from a domain or URL."""
    raw = html.unescape(str(value or "")).strip().strip("'\"<>[](){}.,;")
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return ""
    else:
        raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in raw:
            raw = raw.rsplit("@", 1)[-1]
        if raw.startswith("[") and "]" in raw:
            raw = raw[1:raw.index("]")]
        elif raw.count(":") == 1:
            raw = raw.rsplit(":", 1)[0]

    host = raw.rstrip(".").casefold()
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    try:
        host = host.encode("idna").decode("ascii").casefold()
    except UnicodeError:
        return ""
    labels = host.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return ""
    if labels[-1] in {"local", "localhost", "test", "invalid", "example"}:
        return ""
    return host


def normalize_http_url(value: str) -> tuple[str, str]:
    """Return (safe display URL, normalized host); reject non-web schemes."""
    raw = html.unescape(str(value or "")).strip().strip("<>\"'")
    raw = raw.rstrip(".,;:!?)]}")
    if raw.lower().startswith("www."):
        raw = "https://" + raw
    if not raw.lower().startswith(("http://", "https://")):
        return "", ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
            return "", ""
        if parsed.username or parsed.password:
            return "", ""
        domain = normalize_domain(parsed.hostname)
        if not domain:
            return "", ""
        return raw[:2048], domain
    except (ValueError, UnicodeError):
        return "", ""


def domain_matches(host: str, entries: set[str]) -> str | None:
    """Match an exact feed domain or a real subdomain boundary."""
    candidate = normalize_domain(host)
    if not candidate:
        return None
    labels = candidate.split(".")
    for index in range(len(labels)):
        test = ".".join(labels[index:])
        if test in entries:
            return test
    return None


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._active_href = None
        self._active_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.casefold() == "a":
            self._active_href = dict(attrs).get("href", "")
            self._active_text = []

    def handle_data(self, data):
        if self._active_href is not None:
            self._active_text.append(data)

    def handle_endtag(self, tag):
        if tag.casefold() == "a" and self._active_href is not None:
            self.links.append((self._active_href, "".join(self._active_text).strip()))
            self._active_href = None
            self._active_text = []


def extract_message_links(message) -> tuple[list[dict], str]:
    """Extract web links from non-attachment body parts, never attachment bytes."""
    candidates: list[tuple[str, str]] = []
    text_parts: list[str] = []
    try:
        parts = message.walk() if message.is_multipart() else [message]
    except Exception:
        parts = [message]

    for part in parts:
        try:
            if part.is_multipart():
                continue
            if part.get_content_disposition() == "attachment" or part.get_filename():
                continue
            content_type = (part.get_content_type() or "").casefold()
            if content_type not in {"text/plain", "text/html"}:
                continue
            try:
                value = part.get_content()
                if not isinstance(value, str):
                    value = str(value or "")
            except Exception:
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                value = payload.decode(charset, errors="replace")
            value = value[:500_000]
            text_parts.append(value)
            if content_type == "text/html":
                parser = _LinkParser()
                try:
                    parser.feed(value)
                    candidates.extend(parser.links)
                except Exception:
                    pass
            candidates.extend((match.group(0), "") for match in _URL_RE.finditer(value))
        except Exception:
            continue

    result = []
    seen = set()
    for raw_url, anchor_text in candidates:
        clean_url, domain = normalize_http_url(raw_url)
        if not clean_url or not domain:
            continue
        key = clean_url.casefold()
        if key in seen:
            continue
        seen.add(key)
        result.append({
            "url": clean_url,
            "domain": domain,
            "anchor_text": str(anchor_text or "")[:250],
        })
        if len(result) >= 100:
            break
    return result, "\n".join(text_parts)[:500_000]


class ThreatIntel:
    """Local cache for public phishing domains and unverified community reports."""

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.cache_file = self.data_dir / "threat-intel-cache.json"
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._domains: set[str] = set()
        self._community: dict[str, int] = {}
        self._updated_at = ""
        self._last_attempt = 0.0
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._load_cache()

    @property
    def public_domain_count(self) -> int:
        with self._lock:
            return len(self._domains)

    @property
    def community_domain_count(self) -> int:
        with self._lock:
            return len(self._community)

    @property
    def updated_at(self) -> str:
        with self._lock:
            return self._updated_at

    def _load_cache(self):
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
            domains = data.get("public_domains", [])
            community = data.get("community_reports", [])
            self._domains = {
                normalize_domain(item) for item in domains[:MAX_DOMAINS]
                if isinstance(item, str)
            } - {""}
            self._community = {}
            for item in community[:MAX_REPORTS]:
                if not isinstance(item, dict):
                    continue
                domain = normalize_domain(item.get("domain", ""))
                if domain:
                    self._community[domain] = min(1_000_000, max(
                        self._community.get(domain, 0),
                        int(item.get("reports", 1) or 1),
                    ))
            self._updated_at = str(data.get("updated_at", ""))[:80]
        except (OSError, ValueError, TypeError, AttributeError):
            self._domains = set()
            self._community = {}
            self._updated_at = ""

    def _atomic_cache(self, data: dict):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        temp = self.cache_file.with_name(self.cache_file.name + ".tmp")
        temp.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")
        temp.replace(self.cache_file)

    @staticmethod
    def _download(url: str, max_bytes: int) -> bytes:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "NetZeroMail/1.0 phishing-intelligence",
                "Accept": "text/plain, application/json, */*",
                "Cache-Control": "no-cache",
            },
        )
        context = ssl.create_default_context()
        with urllib.request.urlopen(request, timeout=25, context=context) as response:
            length = response.headers.get("Content-Length")
            if length and int(length) > max_bytes:
                raise ValueError("Threat-intelligence feed exceeds the size limit.")
            data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("Threat-intelligence feed exceeds the size limit.")
        return data

    def refresh(self, force: bool = False) -> dict:
        """Download and checksum-verify the public feed; keep old cache on errors."""
        if not self._refresh_lock.acquire(blocking=False):
            return {"updated": False, "status": "A threat-intelligence update is already running."}
        try:
            self._last_attempt = time.time()
            with self._lock:
                try:
                    previous = datetime.fromisoformat(self._updated_at.replace("Z", "+00:00")).timestamp()
                except Exception:
                    previous = 0.0
                if not force and previous and time.time() - previous < FEED_REFRESH_SECONDS:
                    return {"updated": False, "status": "Threat intelligence is up to date."}

            checksum_bytes = self._download(PHISHING_SHA256_URL, 4096)
            checksum_match = re.search(rb"\b([0-9a-fA-F]{64})\b", checksum_bytes)
            if not checksum_match:
                raise ValueError("The public phishing feed checksum file was not valid.")
            expected_hash = checksum_match.group(1).decode("ascii").lower()
            feed_bytes = self._download(PHISHING_DOMAINS_URL, MAX_DOMAIN_FEED_BYTES)
            actual_hash = hashlib.sha256(feed_bytes).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError("The public phishing-domain feed failed its SHA-256 check.")

            text_feed = feed_bytes.decode("utf-8-sig", errors="replace")
            domains = set()
            for line in text_feed.splitlines():
                candidate = line.strip()
                if not candidate or candidate.startswith(("#", "!", ";")):
                    continue
                domain = normalize_domain(candidate)
                if domain:
                    domains.add(domain)
                    if len(domains) >= MAX_DOMAINS:
                        break
            if len(domains) < 10:
                raise ValueError("The downloaded phishing-domain feed contained too few valid domains.")

            community = []
            try:
                community_bytes = self._download(COMMUNITY_REPORTS_URL, MAX_COMMUNITY_FEED_BYTES)
                community_data = json.loads(community_bytes.decode("utf-8-sig"))
                if int(community_data.get("version", 0)) == 1:
                    for item in community_data.get("reports", [])[:MAX_REPORTS]:
                        if not isinstance(item, dict) or item.get("status", "unverified") != "unverified":
                            continue
                        domain = normalize_domain(item.get("domain", ""))
                        if domain and domain not in domains:
                            community.append({
                                "domain": domain,
                                "reports": min(1_000_000, max(1, int(item.get("reports", 1) or 1))),
                            })
            except Exception:
                # Community feed is supplemental. Keep the last cached version
                # if it is temporarily unavailable or malformed.
                with self._lock:
                    community = [{"domain": d, "reports": n} for d, n in self._community.items()]

            timestamp = utc_now()
            cache = {
                "version": 1,
                "updated_at": timestamp,
                "public_feed": "Phishing.Database active domains",
                "public_feed_sha256": actual_hash,
                "public_domains": sorted(domains),
                "community_reports": community,
            }
            self._atomic_cache(cache)
            with self._lock:
                self._domains = domains
                self._community = {item["domain"]: item["reports"] for item in community}
                self._updated_at = timestamp
            return {
                "updated": True,
                "status": f"Updated phishing intelligence ({len(domains):,} public domains; {len(community):,} community reports).",
                "public_domains": len(domains),
                "community_reports": len(community),
            }
        finally:
            self._refresh_lock.release()

    def start_refresh(self, callback=None, force: bool = False):
        def worker():
            try:
                result = self.refresh(force=force)
            except Exception as exc:
                result = {"updated": False, "status": f"Threat-intelligence update failed: {str(exc)[:260]}"}
            if callback:
                try:
                    callback(result)
                except Exception:
                    pass
        thread = threading.Thread(target=worker, name="NetZeroThreatIntelUpdate", daemon=True)
        thread.start()
        return thread

    def check_url(self, url: str) -> dict:
        clean_url, domain = normalize_http_url(url)
        if not domain:
            return {"status": "unknown", "domain": "", "reason": ""}
        with self._lock:
            public_match = domain_matches(domain, self._domains)
            if public_match:
                return {
                    "status": "confirmed",
                    "domain": domain,
                    "matched_domain": public_match,
                    "reason": "This website is listed in the active public phishing-domain feed.",
                }
            community_count = self._community.get(domain)
            if community_count is None:
                labels = domain.split(".")
                for index in range(1, len(labels)):
                    community_count = self._community.get(".".join(labels[index:]), 0)
                    if community_count:
                        break
            if community_count:
                return {
                    "status": "community",
                    "domain": domain,
                    "reports": community_count,
                    "reason": f"This domain has {community_count} unverified community report(s).",
                }
        return {"status": "clear", "domain": domain, "reason": ""}

    def analyze_message(self, message) -> dict:
        links, body = extract_message_links(message)
        reasons = []
        public_matches = []
        community_matches = []
        for link in links:
            result = self.check_url(link["url"])
            if result["status"] == "confirmed":
                public_matches.append({
                    "domain": link["domain"],
                    "matched_domain": result.get("matched_domain", ""),
                    "url": link["url"],
                })
            elif result["status"] == "community":
                community_matches.append({
                    "domain": link["domain"],
                    "reports": result.get("reports", 1),
                    "url": link["url"],
                })

        if public_matches:
            reasons.append("A link matches the maintained public phishing-domain feed.")
        if community_matches:
            reasons.append("A link matches a community report that has not yet been independently confirmed.")

        link_domains = {item["domain"] for item in links}
        for link in links:
            anchor = str(link.get("anchor_text", "")).strip()
            if not anchor:
                continue
            display_domain = normalize_domain(anchor)
            if display_domain and display_domain != link["domain"] and not link["domain"].endswith("." + display_domain):
                reasons.append("A displayed website name does not match the actual link destination.")
                break

        folded = body.casefold()
        has_urgency = any(term in folded for term in _URGENCY_WORDS)
        has_credentials = any(term in folded for term in _CREDENTIAL_WORDS)
        has_financial = any(term in folded for term in _FINANCIAL_WORDS)
        if links and has_urgency and (has_credentials or has_financial):
            reasons.append("The message combines a link, urgent language, and a request involving account or payment information.")

        if links and any(domain.startswith("xn--") or ".xn--" in domain for domain in link_domains):
            reasons.append("A link uses an internationalized domain name; check the spelling carefully.")

        try:
            sender = parseaddr(str(message.get("From", "")))[1].rsplit("@", 1)[-1].casefold()
            reply_to = parseaddr(str(message.get("Reply-To", "")))[1].rsplit("@", 1)[-1].casefold()
            if sender and reply_to and sender != reply_to and links:
                reasons.append("The Reply-To domain differs from the sender domain.")
        except Exception:
            pass

        if public_matches:
            level = "confirmed"
        elif community_matches:
            level = "community"
        elif reasons:
            level = "suspicious"
        else:
            level = "clear"

        return {
            "level": level,
            "reasons": reasons[:8],
            "links": links[:30],
            "public_matches": public_matches[:20],
            "community_matches": community_matches[:20],
            "analyzed_at": utc_now(),
        }


def build_report_issue_url(domains: list[str]) -> str:
    """Create a user-reviewed GitHub issue containing domains only."""
    safe_domains = sorted({
        normalize_domain(value) for value in domains if normalize_domain(value)
    })[:10]
    if not safe_domains:
        raise ValueError("No valid website domains were found to report.")
    title_domain = safe_domains[0]
    body = (
        REPORT_MARKER + "\n\n"
        "## Reported domains\n"
        + "".join(f"- {domain}\n" for domain in safe_domains)
        + "\n## Privacy\n"
        "Submitted from NetZero Mail as a user-selected suspected-scam report. "
        "This report contains website domains only; it does not include email "
        "content, subject lines, sender addresses, recipient addresses, or files.\n"
    )
    query = urlencode({
        "title": f"[NetZero Mail community scam report] {title_domain}",
        "body": body,
    })
    return NETZERO_REPORT_URL + "?" + query
