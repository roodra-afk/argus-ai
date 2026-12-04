import os
import logging

import requests
from dotenv import load_dotenv


logger = logging.getLogger(__name__)


class VirusTotalService:

    def __init__(self):
        load_dotenv()

        self.api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        self.base_url = "https://www.virustotal.com/api/v3"
        self.timeout = (5, 15)

    def get_status(self):
        return {
            "service": "VirusTotal Service",
            "status": "ready" if self.is_configured() else "not_configured"
        }

    def is_configured(self):
        return bool(self.api_key)

    def get_headers(self):
        return {
            "x-apikey": self.api_key
        }

    def get(self, endpoint):
        return requests.get(
            f"{self.base_url}{endpoint}",
            headers=self.get_headers(),
            timeout=self.timeout
        )

    def lookup_file(self, sha256):

        if not self.is_configured():
            logger.info("VirusTotal API key not configured.")
            return None

        try:
            response = self.get(f"/files/{sha256}")

            if response.status_code != 200:
                logger.warning(
                    "VirusTotal lookup failed with HTTP %s.",
                    response.status_code
                )
                return None

            payload = response.json()
            data = payload.get("data", {}).get("attributes", {})

            stats = data.get("last_analysis_stats") or {}

            detections = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)

            return {
                "detections": detections,
                "suspicious": suspicious,
                "undetected": undetected,
                "total_engines": sum(stats.values()),
                "sha256": data.get("sha256", sha256),
                "times_submitted": data.get("times_submitted", 0),
                "first_submission": data.get("first_submission_date"),
                "last_analysis": data.get("last_analysis_date"),
                "reputation": data.get("reputation", 0),
                "tags": data.get("tags", []),
                "magic": data.get("magic", "Unknown")
            }

        except requests.exceptions.Timeout:
            logger.warning("VirusTotal request timed out.")
            return None

        except requests.exceptions.RequestException as exc:
            logger.warning("VirusTotal network error: %s", exc)
            return None

        except (ValueError, TypeError, AttributeError, KeyError) as exc:
            logger.warning("Invalid VirusTotal response: %s", exc)
            return None


virustotal_service = VirusTotalService()
