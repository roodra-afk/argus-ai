
import pefile

from app.core.suspicious_sections import SUSPICIOUS_SECTIONS
from app.core.suspicious_apis import SUSPICIOUS_APIS
from app.core.packer_signatures import PACKER_SIGNATURES
from app.core.api_categories import API_CATEGORIES


MACHINE_TYPES = {
    0x14C: "x86",
    0x8664: "x64",
}


class PEService:

    def get_status(self):
        return {
            "service": "PE Service",
            "status": "ready"
        }

    def load_pe(self, file):
        try:
            data = file.file.read()
            return pefile.PE(data=data)
        finally:
            file.file.seek(0)

    def get_machine_type(self, pe):
        machine = pe.FILE_HEADER.Machine
        return MACHINE_TYPES.get(machine, hex(machine))

    def get_section_count(self, pe):
        return len(pe.sections)

    def get_summary(self, pe):
        return {
            "architecture": self.get_machine_type(pe),
            "section_count": self.get_section_count(pe),
            "sections": self.get_sections(pe),
            "entry_point": self.get_entry_point(pe),
            "dlls": self.get_imported_dlls(pe),
            "suspicious_apis": self.get_suspicious_apis(pe),
            "api_categories": self.get_import_classifications(pe),
            "packer": self.detect_packer(pe)
        }

    def get_entry_point(self, pe):
        return hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)

    def decode_name(self, value):
        if isinstance(value, bytes):
            return value.decode("ascii", errors="replace").strip("\x00")
        return str(value)

    def get_imported_dlls(self, pe):
        dlls = []

        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return dlls

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dlls.append(self.decode_name(entry.dll))

        return sorted(set(dlls), key=str.lower)

    def get_imported_apis(self, pe):
        apis = []

        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return apis

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    apis.append(self.decode_name(imp.name))
                else:
                    apis.append(f"ordinal_{imp.ordinal}")

        return apis

    def get_suspicious_apis(self, pe):
        imported_apis = self.get_imported_apis(pe)

        suspicious = {
            api for api in imported_apis
            if api.lower() in {
                item.lower() for item in SUSPICIOUS_APIS
            }
        }

        return sorted(suspicious, key=str.lower)

    def get_import_classifications(self, pe):
        imported_apis = {
            api.lower(): api
            for api in self.get_imported_apis(pe)
        }

        classifications = []

        for category, indicators in API_CATEGORIES.items():
            matched = sorted(
                {
                    imported_apis[api.lower()]
                    for api in indicators
                    if api.lower() in imported_apis
                },
                key=str.lower
            )

            if matched:
                classifications.append({
                    "category": category,
                    "apis": matched,
                })

        return classifications

    def get_section_name(self, section):
        return self.decode_name(section.Name).strip()

    def calculate_entropy(self, section):
        try:
            return round(section.get_entropy(), 2)
        except (ValueError, TypeError):
            return 0.0

    def get_permissions(self, section):
        characteristics = section.Characteristics

        return {
            "read": bool(characteristics & 0x40000000),
            "write": bool(characteristics & 0x80000000),
            "execute": bool(characteristics & 0x20000000),
        }

    def analyze_section(self, section):
        findings = []

        entropy = self.calculate_entropy(section)
        permissions = self.get_permissions(section)
        name = self.get_section_name(section).lower()

        if name in SUSPICIOUS_SECTIONS:
            findings.append("Suspicious section name")

        if entropy >= 7.5:
            findings.append("High entropy section")

        if (
            permissions["read"]
            and permissions["write"]
            and permissions["execute"]
        ):
            findings.append("RWX section")

        elif permissions["write"] and permissions["execute"]:
            findings.append("Writable executable section")

        return findings

    def detect_packer(self, pe):
        reasons = []

        for section in pe.sections:
            name = self.get_section_name(section).lower()
            normalized_name = name.lstrip(".")
            entropy = self.calculate_entropy(section)
            permissions = self.get_permissions(section)

            packer = (
                PACKER_SIGNATURES.get(name)
                or PACKER_SIGNATURES.get(normalized_name)
            )

            if packer:
                reasons.append(
                    f"Known packer section: {packer}"
                )

            if (
                entropy >= 7.3
                and permissions["execute"]
            ):
                reasons.append(
                    f"High entropy executable section: {name}"
                )

        imports = self.get_imported_apis(pe)

        return {
            "detected": bool(reasons),
            "reason_count": len(reasons),
            "import_count": len(imports),
            "reasons": reasons
        }

    def get_sections(self, pe):
        sections = []

        for section in pe.sections:
            sections.append({
                "name": self.get_section_name(section),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": self.calculate_entropy(section),
                "permissions": self.get_permissions(section),
                "findings": self.analyze_section(section)
            })

        return sections


pe_service = PEService()
