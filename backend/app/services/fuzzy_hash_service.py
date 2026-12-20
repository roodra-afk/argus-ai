import logging

import tlsh

logger = logging.getLogger(__name__)


class FuzzyHashService:
    def get_status(self):
        return {
            "service": "Fuzzy Hash Service",
            "status": "ready",
        }

    def generate(self, data):
        if not isinstance(data, bytes):
            return None

        if not data:
            return None

        try:
            fuzzy_hash = tlsh.hash(data)

            if not fuzzy_hash or fuzzy_hash == "TNULL":
                return None

            return fuzzy_hash

        except Exception:
            logger.exception("TLSH generation failed.")
            return None

    def compare(self, first_hash, second_hash):
        if not first_hash or not second_hash:
            return None

        try:
            distance = tlsh.diff(first_hash, second_hash)

            if distance < 0:
                return None

            return distance

        except Exception:
            logger.exception("TLSH comparison failed.")
            return None


fuzzy_hash_service = FuzzyHashService()
