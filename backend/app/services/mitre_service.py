from app.core.mitre_mapping import MITRE_MAPPING


class MITREService:
    PROCESS_INJECTION_APIS = {
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtCreateThreadEx",
    }

    EXECUTION_INDICATORS = {
        "powershell",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
    }

    CREDENTIAL_INDICATORS = {
        "mimikatz",
        "sekurlsa",
        "minidumpwritedump",
    }

    def get_status(self):
        return {
            "service": "MITRE Service",
            "status": "ready",
        }

    @staticmethod
    def _decode_api(value):
        if isinstance(value, bytes):
            return value.decode(errors="ignore")
        if isinstance(value, str):
            return value
        return None

    def _get_imports(self, pe):
        imports = set()

        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in getattr(entry, "imports", []) or []:
                api = self._decode_api(getattr(imp, "name", None))
                if api:
                    imports.add(api)

        return imports

    @staticmethod
    def _get_string_indicators(string_info):
        indicators = set()

        if not isinstance(string_info, dict):
            return indicators

        for field in ("suspicious_findings",):
            for finding in string_info.get(field) or []:
                if not isinstance(finding, dict):
                    continue

                for value in finding.get("indicators") or []:
                    if isinstance(value, str):
                        indicators.add(value.lower())

        for field in ("registry_paths",):
            for value in string_info.get(field) or []:
                if isinstance(value, str):
                    indicators.add(value.lower())

        return indicators

    def _build_result(self, technique_id, evidence, sources):
        metadata = MITRE_MAPPING[technique_id]

        return {
            "technique": technique_id,
            "name": metadata["name"],
            "tactics": metadata["tactics"],
            "confidence": "Medium" if len(sources) > 1 else "Low",
            "assessment": "Potential",
            "evidence": sorted(set(evidence)),
            "evidence_sources": sorted(set(sources)),
            "reference": metadata["reference"],
        }

    def get_summary(self, pe, string_info=None):
        imports = self._get_imports(pe)
        import_lookup = {api.lower(): api for api in imports}
        indicators = self._get_string_indicators(string_info)

        results = []

        # Multiple related imported APIs provide stronger static evidence.
        injection_apis = sorted(
            api for api in imports
            if api.lower() in {
                value.lower()
                for value in self.PROCESS_INJECTION_APIS
            }
        )

        if len(injection_apis) >= 2:
            results.append(
                self._build_result(
                    "T1055",
                    injection_apis,
                    ["pe_imports"],
                )
            )

        execution_strings = sorted(
            value for value in indicators
            if value in self.EXECUTION_INDICATORS
        )

        execution_apis = sorted(
            api for api in imports
            if api.lower() in {
                "winexec",
                "shellexecutea",
                "shellexecutew",
                "createprocessa",
                "createprocessw",
            }
        )

        if execution_strings or execution_apis:
            results.append(
                self._build_result(
                    "T1059",
                    execution_strings + execution_apis,
                    (
                        (["strings"] if execution_strings else [])
                        + (["pe_imports"] if execution_apis else [])
                    ),
                )
            )

        registry_indicators = sorted(
            value for value in indicators
            if (
                "currentversion\\run" in value
                or "currentversion\\runonce" in value
            )
        )

        if registry_indicators:
            results.append(
                self._build_result(
                    "T1547.001",
                    registry_indicators,
                    ["strings"],
                )
            )

        scheduled_task_indicators = sorted(
            value for value in indicators
            if "schtasks" in value
        )

        if scheduled_task_indicators:
            results.append(
                self._build_result(
                    "T1053.005",
                    scheduled_task_indicators,
                    ["strings"],
                )
            )

        service_apis = sorted(
            api for api in imports
            if api.lower() in {
                "createservicea",
                "createservicew",
            }
        )

        service_strings = sorted(
            value for value in indicators
            if "sc create" in value
        )

        if service_apis or service_strings:
            results.append(
                self._build_result(
                    "T1543.003",
                    service_apis + service_strings,
                    (
                        (["pe_imports"] if service_apis else [])
                        + (["strings"] if service_strings else [])
                    ),
                )
            )

        has_lsass = any("lsass.exe" in value for value in indicators)
        credential_evidence = sorted(
            value for value in indicators
            if value in self.CREDENTIAL_INDICATORS
        )

        minidump_api = import_lookup.get("minidumpwritedump")

        if has_lsass and (credential_evidence or minidump_api):
            evidence = credential_evidence + ["lsass.exe"]
            sources = ["strings"]

            if minidump_api:
                evidence.append(minidump_api)
                sources.append("pe_imports")

            results.append(
                self._build_result(
                    "T1003.001",
                    evidence,
                    sources,
                )
            )

        return results


mitre_service = MITREService()
