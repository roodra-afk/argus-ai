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
        warnings = getattr(event, "validation_warnings", None) or []

        if warnings:
            add_finding(
                "File validation warnings",
                10,
                list(dict.fromkeys(warnings)),
                "validation",
            )

        pe_info = getattr(event, "pe_info", None) or {}
        suspicious_apis = sorted(
            set(pe_info.get("suspicious_apis") or [])
        )

        # 2. Suspicious API imports
        if suspicious_apis:
            points = min(len(suspicious_apis) * 5, 15)

            add_finding(
                "Suspicious API imports",
                points,
                suspicious_apis,
                "api",
            )

        # 3. Process injection API combinations
        injection_apis = sorted(
            set(suspicious_apis) & self.PROCESS_INJECTION_APIS
        )

        if len(injection_apis) >= 2:
            add_finding(
                "Process injection API combination",
                20,
                injection_apis,
                "process_injection",
            )

        # 4. High entropy
        entropy_info = getattr(event, "entropy_info", None) or {}

        entropy = entropy_info.get("entropy", 0)

        if isinstance(entropy, (int, float)) and entropy >= 7.2:
            add_finding(
                "High file entropy",
                15,
                [f"Entropy: {entropy}"],
                "entropy",
            )

        # 5. Packer detection
        packer = pe_info.get("packer") or {}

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
            permissions = section.get("permissions") or {}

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
        yara_info = getattr(event, "yara_info", None) or {}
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

        # 8. VirusTotal detections
        vt_info = getattr(event, "virustotal_info", None) or {}
        detections = vt_info.get("detections") or 0

        if isinstance(detections, int) and detections > 0:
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

        raw_score = sum(item["points"] for item in breakdown)
        score = min(raw_score, 100)

        # Confidence reflects the number of independent evidence categories.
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
