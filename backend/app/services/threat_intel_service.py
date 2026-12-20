import ipaddress
import logging
import os
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

load_dotenv()


class ThreatIntelService:
    def __init__(self):
        self.enabled = os.getenv(
            "ENABLE_THREAT_INTEL", "false"
        ).strip().lower() in {"1", "true", "yes"}

        self.abuseipdb_key = os.getenv(
            "ABUSEIPDB_API_KEY", ""
        ).strip()

        self.urlhaus_key = os.getenv(
            "URLHAUS_AUTH_KEY", ""
        ).strip()

        self.timeout = (5, 15)
        self.max_indicators = 5

    @staticmethod
    def is_public_ip(value):
        try:
            address = ipaddress.ip_address(value)
            return address.is_global
        except ValueError:
            return False

    @staticmethod
    def is_public_domain(value):
        domain = value.strip().lower().rstrip(".")

        if not domain or "." not in domain:
            return False

        blocked_suffixes = (
            ".localhost",
            ".local",
            ".internal",
            ".test",
            ".invalid",
        )

        if domain == "localhost" or domain.endswith(blocked_suffixes):
            return False

        try:
            address = ipaddress.ip_address(domain)
            return address.is_global
        except ValueError:
            return True

    def lookup_ip(self, ip):
        if not self.abuseipdb_key or not self.is_public_ip(ip):
            return None

        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={
                    "Key": self.abuseipdb_key,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": ip,
                    "maxAgeInDays": 90,
                },
                timeout=self.timeout,
            )

            response.raise_for_status()
            data = response.json().get("data", {})

            return {
                "provider": "AbuseIPDB",
                "indicator_type": "ip",
                "indicator": ip,
                "abuse_confidence_score": data.get(
                    "abuseConfidenceScore", 0
                ),
                "total_reports": data.get("totalReports", 0),
                "is_public": data.get("isPublic"),
                "country_code": data.get("countryCode"),
                "domain": data.get("domain"),
                "last_reported_at": data.get("lastReportedAt"),
            }

        except (requests.RequestException, ValueError, TypeError):
            logger.warning(
                "AbuseIPDB lookup failed for an IP indicator.",
                exc_info=True,
            )
            return None

    def lookup_urlhaus_url(self, url):
        if not self.urlhaus_key:
            return None

        try:
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                headers={"Auth-Key": self.urlhaus_key},
                data={"url": url},
                timeout=self.timeout,
            )

            response.raise_for_status()
            data = response.json()

            return {
                "provider": "URLhaus",
                "indicator_type": "url",
                "indicator": url,
                "query_status": data.get("query_status"),
                "url_status": data.get("url_status"),
                "threat": data.get("threat"),
                "tags": data.get("tags") or [],
                "date_added": data.get("date_added"),
            }

        except (requests.RequestException, ValueError, TypeError):
            logger.warning(
                "URLhaus URL lookup failed.",
                exc_info=True,
            )
            return None

    def lookup_urlhaus_host(self, domain):
        if not self.urlhaus_key or not self.is_public_domain(domain):
            return None

        try:
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                headers={"Auth-Key": self.urlhaus_key},
                data={"host": domain},
                timeout=self.timeout,
            )

            response.raise_for_status()
            data = response.json()

            return {
                "provider": "URLhaus",
                "indicator_type": "domain",
                "indicator": domain,
                "query_status": data.get("query_status"),
                "url_count": data.get("url_count", 0),
                "blacklists": data.get("blacklists") or {},
            }

        except (requests.RequestException, ValueError, TypeError):
            logger.warning(
                "URLhaus host lookup failed.",
                exc_info=True,
            )
            return None

    def enrich(self, string_info):
        result = {
            "enabled": self.enabled,
            "providers": {
                "AbuseIPDB": "not_configured",
                "URLhaus": "not_configured",
            },
            "results": [],
        }

        if not self.enabled:
            return result

        if self.abuseipdb_key:
            result["providers"]["AbuseIPDB"] = "configured"

        if self.urlhaus_key:
            result["providers"]["URLhaus"] = "configured"

        if not isinstance(string_info, dict):
            return result

        iocs = string_info.get("iocs", [])

        if not isinstance(iocs, list):
            return result

        ip_indicators = []
        url_indicators = []
        domain_indicators = []

        for item in iocs:
            if not isinstance(item, dict):
                continue

            indicator_type = item.get("type")
            value = item.get("value")

            if not isinstance(value, str) or not value.strip():
                continue

            value = value.strip()

            if indicator_type == "ip" and value not in ip_indicators:
                ip_indicators.append(value)

            elif indicator_type == "url" and value not in url_indicators:
                url_indicators.append(value)

            elif indicator_type == "domain" and value not in domain_indicators:
                domain_indicators.append(value)

        for ip in ip_indicators[:self.max_indicators]:
            if not self.is_public_ip(ip):
                continue

            lookup = self.lookup_ip(ip)
            if lookup is not None:
                result["results"].append(lookup)

        for url in url_indicators[:self.max_indicators]:
            parsed = urlparse(url)

            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue

            if not self.is_public_domain(parsed.hostname):
                continue

            lookup = self.lookup_urlhaus_url(url)
            if lookup is not None:
                result["results"].append(lookup)

        for domain in domain_indicators[:self.max_indicators]:
            if not self.is_public_domain(domain):
                continue

            lookup = self.lookup_urlhaus_host(domain)
            if lookup is not None:
                result["results"].append(lookup)

        return result


threat_intel_service = ThreatIntelService()
