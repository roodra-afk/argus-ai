
class RiskService:

    PROCESS_INJECTION_APIS = {
        "VirtualAlloc",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "ReadProcessMemory",
        "CreateRemoteThread",
        "NtCreateThreadEx",
    }

    def get_status(self):
        return {
            "service": "Risk Service",
            "status": "ready",
        }

    def calculate_score(self, event):
        return self.get_summary(event)["score"]

    def calculate_verdict(self, score):
        if score >= 50:
            return "Malicious"

        if score >= 20:
            return "Suspicious"

        return "Benign"

    def get_summary(self, event):
        breakdown = []
        evidence_categories = set()

        def add_finding(indicator, points, evidence, category):
            if points <= 0:
                return

            breakdown.append({
                "indicator": indicator,
                "points": points,
                "evidence": evidence,
            })
            evidence_categories.add(category)

        # 1. File validation warnings
        raw_warnings = getattr(event, "validation_warnings", None)

        if isinstance(raw_warnings, (list, tuple, set)):
            warnings = list(dict.fromkeys(
                warning.strip()
                for warning in raw_warnings
                if isinstance(warning, str) and warning.strip()
            ))
        else:
            warnings = []

        if warnings:
            add_finding(
                "File validation warnings",
                10,
                warnings,
                "validation",
            )

        # 2. Normalize PE information
        pe_info = getattr(event, "pe_info", None)

        if not isinstance(pe_info, dict):
            pe_info = {}

        raw_suspicious_apis = pe_info.get("suspicious_apis")

        if not isinstance(raw_suspicious_apis, (list, tuple, set)):
            raw_suspicious_apis = []

        suspicious_apis = sorted({
            api.strip()
            for api in raw_suspicious_apis
            if isinstance(api, str) and api.strip()
        })

        # 3. Suspicious API imports and process injection
        injection_apis = sorted(
            set(suspicious_apis) & self.PROCESS_INJECTION_APIS
        )

        if len(injection_apis) >= 2:
            # Avoid double-counting the same imports.
            add_finding(
                "Process injection API combination",
                20,
                injection_apis,
                "api",
            )

        elif suspicious_apis:
            points = min(len(suspicious_apis) * 5, 15)

            add_finding(
                "Suspicious API imports",
                points,
                suspicious_apis,
                "api",
            )

        # 4. High entropy
        entropy_info = getattr(event, "entropy_info", None)

        if not isinstance(entropy_info, dict):
            entropy_info = {}

        entropy = entropy_info.get("entropy", 0)

        if (
            isinstance(entropy, (int, float))
            and not isinstance(entropy, bool)
            and 0 <= entropy <= 8
            and entropy >= 7.2
        ):
            add_finding(
                "High file entropy",
                15,
                [f"Entropy: {entropy}"],
                "entropy",
            )

        # 5. Packer detection
        packer = pe_info.get("packer") or {}

        if not isinstance(packer, dict):
            packer = {}

        if packer.get("detected", False):
            reasons = packer.get("reasons") or [
                "Packer indicators detected"
            ]

            add_finding(
                "Packer indicators",
                15,
                reasons,
                "packer",
            )

        # 6. RWX section detection
        sections = pe_info.get("sections") or []
        rwx_sections = []

        for section in sections:
            if not isinstance(section, dict):
                continue

            permissions = section.get("permissions") or {}

            if not isinstance(permissions, dict):
                continue

            if all(
                permissions.get(permission, False)
                for permission in ("read", "write", "execute")
            ):
                rwx_sections.append(section.get("name", "Unknown"))

        if rwx_sections:
            add_finding(
                "Read-write-execute section",
                15,
                rwx_sections,
                "rwx",
            )

        # 7. YARA rule matches
        yara_info = getattr(event, "yara_info", None)

        if not isinstance(yara_info, dict):
            yara_info = {}

        yara_matches = yara_info.get("matches") or []

        severity_points = {
            "critical": 30,
            "high": 20,
            "medium": 10,
            "low": 5,
        }

        yara_evidence = []
        seen_rules = set()
        yara_points = 0

        for match in yara_matches:
            if not isinstance(match, dict):
                continue

            rule_name = match.get("rule")

            if not isinstance(rule_name, str) or not rule_name:
                continue

            if rule_name in seen_rules:
                continue

            seen_rules.add(rule_name)

            metadata = match.get("meta") or {}

            if not isinstance(metadata, dict):
                metadata = {}

            severity = metadata.get("severity", "unknown")

            if not isinstance(severity, str):
                severity = "unknown"

            points = severity_points.get(severity.lower(), 0)

            if points:
                yara_points += points

                yara_evidence.append({
                    "rule": rule_name,
                    "severity": severity,
                    "points": points,
                    "category": metadata.get("category", "unknown"),
                })

        if yara_points:
            add_finding(
                "YARA rule matches",
                min(yara_points, 30),
                yara_evidence,
                "yara",
            )

        # 8. VirusTotal file detections
        vt_info = getattr(event, "virustotal_info", None)

        if not isinstance(vt_info, dict):
            vt_info = {}

        detections = vt_info.get("detections") or 0

        if (
            isinstance(detections, int)
            and not isinstance(detections, bool)
            and detections > 0
        ):
            if detections >= 20:
                points = 60
            elif detections >= 10:
                points = 40
            elif detections >= 5:
                points = 20
            elif detections >= 2:
                points = 10
            else:
                points = 5

            add_finding(
                "VirusTotal detections",
                points,
                [
                    f"{detections} detections "
                    f"out of {vt_info.get('total_engines', 'unknown')} engines"
                ],
                "virustotal",
            )

        # 9. Verified threat intelligence
        threat_info = getattr(event, "threat_intel_info", None)

        if not isinstance(threat_info, dict):
            threat_info = {}

        threat_results = threat_info.get("results") or []
        threat_evidence = []
        threat_points = 0
        seen_indicators = set()

        for result in threat_results:
            if not isinstance(result, dict):
                continue

            provider = result.get("provider")
            indicator = result.get("indicator")
            indicator_type = result.get("indicator_type")

            # Validate provider before constructing the deduplication key.
            if provider not in ("AbuseIPDB", "URLhaus"):
                continue

            if (
                not isinstance(indicator, str)
                or not indicator.strip()
                or not isinstance(indicator_type, str)
            ):
                continue

            indicator = indicator.strip()

            indicator_key = (
                provider,
                indicator_type,
                indicator.lower(),
            )

            if indicator_key in seen_indicators:
                continue

            # AbuseIPDB: accept valid IP confidence scores from 50 to 100.
            if provider == "AbuseIPDB" and indicator_type == "ip":
                confidence_score = result.get(
                    "abuse_confidence_score"
                )

                if (
                    isinstance(confidence_score, bool)
                    or not isinstance(confidence_score, (int, float))
                    or not 0 <= confidence_score <= 100
                    or confidence_score < 50
                ):
                    continue

                seen_indicators.add(indicator_key)
                threat_points += 10

                threat_evidence.append({
                    "provider": provider,
                    "indicator_type": indicator_type,
                    "indicator": indicator,
                    "abuse_confidence_score": confidence_score,
                })

            # URLhaus: only count confirmed query matches.
            elif provider == "URLhaus":
                query_status = result.get("query_status")

                if query_status != "ok":
                    continue

                if indicator_type == "url":
                    seen_indicators.add(indicator_key)
                    threat_points += 10

                    threat_evidence.append({
                        "provider": provider,
                        "indicator_type": indicator_type,
                        "indicator": indicator,
                        "query_status": query_status,
                        "url_status": result.get("url_status"),
                    })

                elif indicator_type == "domain":
                    url_count = result.get("url_count", 0)

                    if (
                        isinstance(url_count, int)
                        and not isinstance(url_count, bool)
                        and url_count > 0
                    ):
                        seen_indicators.add(indicator_key)
                        threat_points += 10

                        threat_evidence.append({
                            "provider": provider,
                            "indicator_type": indicator_type,
                            "indicator": indicator,
                            "query_status": query_status,
                            "url_count": url_count,
                        })

        if threat_points:
            add_finding(
                "Verified threat intelligence matches",
                min(threat_points, 20),
                threat_evidence,
                "threat_intelligence",
            )

        # 10. Final score and confidence
        raw_score = sum(
            item["points"] for item in breakdown
        )

        score = min(raw_score, 100)

        category_count = len(evidence_categories)

        if category_count >= 3:
            confidence = "High"
        elif category_count == 2:
            confidence = "Medium"
        else:
            confidence = "Low"

        return {
            "score": score,
            "verdict": self.calculate_verdict(score),
            "confidence": confidence,
            "breakdown": breakdown,
        }


risk_service = RiskService()
