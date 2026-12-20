class BehavioralCorrelationService:

    BEHAVIORS = {
        "process_injection": {
            "name": "Process Injection",
            "description": (
                "Evidence suggests possible process injection "
                "or remote process memory manipulation."
            ),
            "severity": "high",
        },
        "execution": {
            "name": "Payload Execution",
            "description": (
                "Evidence suggests possible execution through "
                "command interpreters or script hosts."
            ),
            "severity": "high",
        },
        "persistence": {
            "name": "Persistence",
            "description": (
                "Evidence suggests possible mechanisms for "
                "maintaining execution across system restarts."
            ),
            "severity": "high",
        },
        "credential_access": {
            "name": "Credential Access",
            "description": (
                "Evidence suggests possible access to credentials "
                "or sensitive authentication material."
            ),
            "severity": "critical",
        },
        "evasion": {
            "name": "Defense Evasion",
            "description": (
                "Evidence suggests possible anti-analysis or "
                "defense evasion behavior."
            ),
            "severity": "high",
        },
        "network_communication": {
            "name": "Network Communication",
            "description": (
                "Evidence suggests possible external network "
                "communication or download activity."
            ),
            "severity": "medium",
        },
    }

    CATEGORY_ALIASES = {
        "anti_debugging": "evasion",
        "defense_evasion": "evasion",
        "network": "network_communication",
        "command_execution": "execution",
    }

    def get_status(self):
        return {
            "service": "Behavioral Correlation Service",
            "status": "ready",
        }

    def normalize_category(self, category):
        if not isinstance(category, str):
            return None

        category = category.lower().strip()

        return self.CATEGORY_ALIASES.get(category, category)

    def get_pe_evidence(self, pe_info):
        evidence = {}

        if not isinstance(pe_info, dict):
            return evidence

        for item in pe_info.get("api_categories") or []:
            if not isinstance(item, dict):
                continue

            category = self.normalize_category(
                item.get("category")
            )

            apis = item.get("apis") or []

            if category and isinstance(apis, list):
                evidence.setdefault(category, []).extend(
                    api for api in apis if isinstance(api, str)
                )

        packer = pe_info.get("packer") or {}

        if isinstance(packer, dict) and packer.get("detected"):
            reasons = packer.get("reasons") or ["Packer detected"]

            if isinstance(reasons, list):
                evidence.setdefault("evasion", []).extend(
                    value for value in reasons
                    if isinstance(value, str)
                )

        return evidence

    def get_string_evidence(self, string_info):
        evidence = {}

        if not isinstance(string_info, dict):
            return evidence

        for item in string_info.get("suspicious_findings") or []:
            if not isinstance(item, dict):
                continue

            category = self.normalize_category(
                item.get("category")
            )

            indicators = item.get("indicators") or []

            if category and isinstance(indicators, list):
                evidence.setdefault(category, []).extend(
                    value for value in indicators
                    if isinstance(value, str)
                )

        network_indicators = []

        for field in ("urls", "ip_addresses", "domains"):
            values = string_info.get(field) or []

            if isinstance(values, list):
                network_indicators.extend(
                    value for value in values
                    if isinstance(value, str)
                )

        # Also consume the structured IOC representation.
        for item in string_info.get("iocs") or []:
            if not isinstance(item, dict):
                continue

            if item.get("type") in {"url", "ip", "domain"}:
                value = item.get("value")

                if isinstance(value, str):
                    network_indicators.append(value)

        if network_indicators:
            evidence.setdefault(
                "network_communication", []
            ).extend(network_indicators)

        registry_paths = string_info.get("registry_paths") or []

        if isinstance(registry_paths, list):
            evidence.setdefault("persistence", []).extend(
                value for value in registry_paths
                if isinstance(value, str)
            )

        return evidence

    def get_yara_evidence(self, yara_info):
        evidence = {}

        if not isinstance(yara_info, dict):
            return evidence

        for match in yara_info.get("matches") or []:
            if not isinstance(match, dict):
                continue

            metadata = match.get("meta") or {}

            if not isinstance(metadata, dict):
                continue

            category = self.normalize_category(
                metadata.get("category")
            )

            rule = match.get("rule")

            if category and isinstance(rule, str):
                evidence.setdefault(category, []).append(rule)

        return evidence

    def get_mitre_evidence(self, mitre_info):
        evidence = {}

        if not isinstance(mitre_info, list):
            return evidence

        technique_categories = {
            "T1055": "process_injection",
            "T1059": "execution",
            "T1547.001": "persistence",
            "T1053.005": "persistence",
            "T1543.003": "persistence",
            "T1003.001": "credential_access",
        }

        for technique in mitre_info:
            if not isinstance(technique, dict):
                continue

            name = technique.get("name")
            technique_id = technique.get("technique")

            if not isinstance(name, str):
                continue

            label = (
                f"{technique_id}: {name}"
                if isinstance(technique_id, str)
                else name
            )

            category = technique_categories.get(technique_id)

            if category is None:
                name_lower = name.lower()

                if "process injection" in name_lower:
                    category = "process_injection"
                elif "credential" in name_lower:
                    category = "credential_access"
                elif "persistence" in name_lower:
                    category = "persistence"
                elif "execution" in name_lower:
                    category = "execution"
                elif "evasion" in name_lower:
                    category = "evasion"

            if category:
                evidence.setdefault(category, []).append(label)

        return evidence

    def get_summary(self, event):
        pe_evidence = self.get_pe_evidence(
            getattr(event, "pe_info", None)
        )

        string_evidence = self.get_string_evidence(
            getattr(event, "string_info", None)
        )

        yara_evidence = self.get_yara_evidence(
            getattr(event, "yara_info", None)
        )

        mitre_evidence = self.get_mitre_evidence(
            getattr(event, "mitre_info", None)
        )

        sources = {
            "pe": pe_evidence,
            "strings": string_evidence,
            "yara": yara_evidence,
        }

        findings = []

        for category, behavior in self.BEHAVIORS.items():
            matched_sources = []
            indicators = list(mitre_evidence.get(category) or [])

            for source_name, source_evidence in sources.items():
                matches = source_evidence.get(category) or []

                if not matches:
                    continue

                matched_sources.append(source_name)
                indicators.extend(matches)

            if len(matched_sources) < 2:
                continue

            unique_indicators = list(dict.fromkeys(indicators))

            confidence = (
                "High"
                if len(matched_sources) >= 3
                else "Medium"
            )

            findings.append({
                "category": category,
                "name": behavior["name"],
                "severity": behavior["severity"],
                "confidence": confidence,
                "sources": matched_sources,
                "indicators": unique_indicators,
                "description": behavior["description"],
            })

        return {
            "findings": findings,
            "total": len(findings),
            "sources_analyzed": list(sources.keys()) + ["mitre"],
        }


behavioral_correlation_service = BehavioralCorrelationService()
