import hashlib
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ReconAdapterDefinition:
    name: str
    phase: str
    passive: bool


class ReconAdapterRegistry:
    def __init__(self):
        self._adapters = {}

    def register(self, adapter):
        self._adapters[adapter.name] = adapter

    def get(self, name):
        return self._adapters.get(name)

    def names(self):
        return sorted(self._adapters)


class PolicyRangeAdapter:
    name = "policy_range"
    phase = "policy"
    passive = True

    DOMAIN_PATTERN = re.compile(
        r"(?<![A-Za-z0-9.-])"
        r"(?:\*\.)?(?=[A-Za-z0-9.-]{1,253}(?:\b|/))"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z]{2,63}",
        re.UNICODE,
    )
    URL_PATTERN = re.compile(
        r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s<>\"]*)?",
        re.IGNORECASE,
    )

    def extract(self, policy_text):
        if not isinstance(policy_text, str) or not policy_text.strip():
            return {"domains": [], "urls": [], "excluded": [], "sources": []}
        lines = policy_text.splitlines()
        excluded = []
        in_exclusions = False
        for line in lines:
            lowered = line.casefold()
            if any(word in lowered for word in ("out of scope", "excluded", "غير داخل النطاق", "مستبعد")):
                in_exclusions = True
            if in_exclusions:
                excluded.extend(
                    match.group(0) for match in self.DOMAIN_PATTERN.finditer(line)
                )
                if not line.strip():
                    in_exclusions = False
        domains = sorted(
            set(match.group(0).lower() for match in self.DOMAIN_PATTERN.finditer(policy_text))
        )
        urls = sorted(
            set(match.group(0).rstrip(".,;)") for match in self.URL_PATTERN.finditer(policy_text))
        )
        safe_urls = []
        for url in urls:
            parsed = urlsplit(url)
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                safe_urls.append(url)
        return {
            "domains": domains,
            "urls": safe_urls,
            "excluded": sorted(set(excluded)),
            "sources": [],
        }


class PublicSourceResearchAdapter:
    name = "public_source_research"
    phase = "passive_research"
    passive = True

    def __init__(self, page_capture=None):
        self.page_capture = page_capture

    def analyze(self, url, text):
        digest = hashlib.sha256(
            (text or "").encode("utf-8")
        ).hexdigest()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("مصدر السلبية يجب أن يكون HTTP أو HTTPS.")
        return {
            "url": url,
            "sha256": digest,
            "length": len(text or ""),
            "provenance": {
                "source_type": "public_page",
                "captured_via": "Playwright",
                "source_url": url,
            },
        }
