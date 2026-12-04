import logging
from pathlib import Path

import yara

logger = logging.getLogger(__name__)

RULES_DIRECTORY = (
    Path(__file__).resolve().parent.parent
    / "core"
    / "yara_rules"
)


class YARAService:

    def __init__(self, rules_directory=RULES_DIRECTORY):
        self.rules_directory = Path(rules_directory)
        self.rules = None
        self.last_error = None

    def get_status(self):
        self.load_rules()

        return {
            "service": "YARA Service",
            "status": "ready" if self.rules else "not_configured",
            "rules_loaded": self.rules is not None,
            "error": self.last_error,
        }

    def load_rules(self):
        rule_files = sorted(
            path for path in self.rules_directory.iterdir()
            if path.is_file()
            and path.suffix.lower() in {".yar", ".yara"}
        ) if self.rules_directory.exists() else []

        if not rule_files:
            self.rules = None
            self.last_error = "No YARA rule files found."
            return False

        sources = {
            f"rule_{index}": str(path)
            for index, path in enumerate(rule_files)
        }

        try:
            self.rules = yara.compile(filepaths=sources)
            self.last_error = None
            return True

        except yara.Error as exc:
            self.rules = None
            self.last_error = str(exc)
            logger.exception("Failed to compile YARA rules.")
            return False

    def scan_bytes(self, data):
        if not isinstance(data, bytes):
            return {
                "scanned": False,
                "matches": [],
                "error": "Input must be bytes.",
            }

        if not data:
            return {
                "scanned": False,
                "matches": [],
                "error": "Cannot scan empty data.",
            }

        if self.rules is None and not self.load_rules():
            return {
                "scanned": False,
                "matches": [],
                "error": self.last_error,
            }

        try:
            yara_matches = self.rules.match(data=data)

            matches = []

            for match in yara_matches:
                matched_strings = []

                for item in match.strings:
                    for instance in item.instances:
                        matched_strings.append({
                            "identifier": item.identifier,
                            "offset": instance.offset,
                            "data": instance.matched_data.hex(),
                        })

                matches.append({
                    "rule": match.rule,
                    "namespace": match.namespace,
                    "tags": list(match.tags),
                    "meta": dict(match.meta),
                    "strings": matched_strings,
                })

            return {
                "scanned": True,
                "match_count": len(matches),
                "matches": matches,
                "error": None,
            }

        except yara.Error as exc:
            logger.exception("YARA scan failed.")

            return {
                "scanned": False,
                "matches": [],
                "error": str(exc),
            }


yara_service = YARAService()
