import re
import ipaddress


class StringService:
    SUSPICIOUS_PATTERNS = {
        "process_injection": [
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "NtCreateThreadEx",
        ],
        "execution": [
            "powershell",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
        ],
        "persistence": [
            "CurrentVersion\\Run",
            "CurrentVersion\\RunOnce",
            "schtasks",
            "sc create",
        ],
        "credential_access": [
            "mimikatz",
            "sekurlsa",
            "lsass.exe",
            "sam.save",
        ],
        "evasion": [
            "VirtualProtect",
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtSetInformationThread",
        ],
    }

    def get_status(self):
        return {
            "service": "String Service",
            "status": "ready"
        }

    def extract_strings(self, file):
        data = file.file.read()
        file.file.seek(0)

        pattern = rb"[\x20-\x7E]{4,}"
        matches = re.findall(pattern, data)

        return [
            match.decode(errors="ignore")
            for match in matches
        ]

    def extract_urls(self, strings):
        pattern = r"https?://[^\s\"'<>]+"
        urls = set()

        for string in strings:
            for url in re.findall(pattern, string, re.IGNORECASE):
                urls.add(url.rstrip(".,;:!?)\"]}"))

        return sorted(urls)

    def extract_ip_addresses(self, strings):
        pattern = (
            r"(?<![\w.])"
            r"(?:\d{1,3}\.){3}\d{1,3}"
            r"(?![\w.])"
        )

        addresses = set()

        for string in strings:
            for candidate in re.findall(pattern, string):
                try:
                    address = ipaddress.ip_address(candidate)

                    if address.version == 4:
                        addresses.add(str(address))

                except ValueError:
                    continue

        return sorted(addresses)

    def extract_domains(self, strings):
        pattern = (
            r"(?i)\b"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}\b"
        )

        domains = set()

        for string in strings:
            for candidate in re.findall(pattern, string):
                domain = candidate.lower().rstrip(".")

                if domain not in {
                    "example.com",
                    "example.org",
                    "example.net",
                    "localhost.localdomain",
                }:
                    domains.add(domain)

        return sorted(domains)

    def extract_registry_paths(self, strings):
        pattern = (
            r"(?i)\b"
            r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
            r"HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|"
            r"HKLM|HKCU|HKCR|HKU|HKCC)"
            r"\\[^\r\n\"<>|]{2,}"
        )

        paths = set()

        for string in strings:
            for path in re.findall(pattern, string):
                paths.add(path.rstrip(".,;"))

        return sorted(paths)

    def detect_suspicious_strings(self, strings):
        findings = []

        for category, indicators in self.SUSPICIOUS_PATTERNS.items():
            matched = set()

            for string in strings:
                lower_string = string.lower()

                for indicator in indicators:
                    if indicator.lower() in lower_string:
                        matched.add(indicator)

            if matched:
                findings.append({
                    "category": category,
                    "indicators": sorted(matched),
                })

        return findings

    def get_summary(self, file):
        strings = self.extract_strings(file)

        return {
            "strings_count": len(strings),
            "urls": self.extract_urls(strings),
            "ip_addresses": self.extract_ip_addresses(strings),
            "domains": self.extract_domains(strings),
            "registry_paths": self.extract_registry_paths(strings),
            "suspicious_findings": self.detect_suspicious_strings(
                strings
            ),
        }


string_service = StringService()
