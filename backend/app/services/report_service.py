
from xml.sax.saxutils import escape
from datetime import datetime
from pathlib import Path

from reportlab.platypus import SimpleDocTemplate, Paragraph
from reportlab.lib.styles import getSampleStyleSheet


class ReportService:
    def __init__(self):
        self.reports_dir = (
            Path(__file__).resolve().parents[2] / "reports"
        )
        self.reports_dir.mkdir(
            parents=True,
            exist_ok=True
        )

    def get_status(self):
        return {
            "service": "Report Service",
            "status": "ready"
        }

    def get_report_path(self, sha256):
        return self.reports_dir / f"{sha256}.pdf"

    def add_heading(self, story, styles, title):
        story.append(
            Paragraph(
                escape(title),
                styles["Heading2"]
            )
        )
        story.append(
            Paragraph("", styles["BodyText"])
        )

    def add_field(self, story, styles, label, value):
        story.append(
            Paragraph(
                f"<b>{escape(str(label))}:</b> "
                f"{escape(str(value))}",
                styles["BodyText"]
            )
        )

    def add_api_analysis_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Imported API Behavior Analysis"
        )

        pe_info = getattr(event, "pe_info", None) or {}
        api_categories = pe_info.get("api_categories") or []
        suspicious_apis = pe_info.get("suspicious_apis") or []

        self.add_field(
            story,
            styles,
            "Suspicious APIs",
            len(suspicious_apis)
        )

        self.add_field(
            story,
            styles,
            "Behavior Categories",
            len(api_categories)
        )

        if not api_categories:
            self.add_field(
                story,
                styles,
                "Result",
                "No categorized API behavior indicators detected."
            )
            return

        for category in api_categories:
            name = category.get("category", "Unknown")
            apis = category.get("apis") or []

            self.add_field(
                story,
                styles,
                name.replace("_", " ").title(),
                ", ".join(str(api) for api in apis)
                if apis else "No APIs listed"
            )

        self.add_field(
            story,
            styles,
            "Interpretation",
            "Imported APIs indicate capabilities that a program "
            "may use. Their presence alone does not prove that "
            "the behavior was executed or that the file is malicious."
        )

    def add_yara_section(self, story, styles, event):
        self.add_heading(story, styles, "YARA Analysis")

        yara_info = getattr(event, "yara_info", None) or {}

        if not yara_info.get("scanned", False):
            self.add_field(
                story, styles, "Status",
                yara_info.get("error") or "YARA scan unavailable"
            )
            return

        matches = yara_info.get("matches") or []

        self.add_field(story, styles, "Status", "Scan completed")
        self.add_field(story, styles, "Rules Matched", len(matches))

        if not matches:
            self.add_field(
                story, styles, "Result",
                "No YARA rules matched this file."
            )
            return

        for index, match in enumerate(matches, start=1):
            metadata = match.get("meta") or {}

            self.add_field(
                story, styles, f"Match {index}",
                match.get("rule", "Unknown rule")
            )
            self.add_field(
                story, styles, "Severity",
                metadata.get("severity", "Unknown")
            )
            self.add_field(
                story, styles, "Category",
                metadata.get("category", "Unknown")
            )
            self.add_field(
                story, styles, "Description",
                metadata.get("description", "Not provided")
            )

            matched_strings = match.get("strings") or []

            if matched_strings:
                evidence = [
                    f"{item.get('identifier', 'Unknown')} "
                    f"at offset {item.get('offset', 'Unknown')}"
                    for item in matched_strings
                ]
                self.add_field(
                    story, styles, "Matched Evidence",
                    "; ".join(evidence)
                )

    def add_similarity_section(self, story, styles, event):
        self.add_heading(
            story, styles,
            "Fuzzy Hash & Similarity Analysis"
        )

        fuzzy_hash = getattr(event, "fuzzy_hash", None)
        similarity_info = (
            getattr(event, "similarity_info", None) or {}
        )

        if not fuzzy_hash:
            self.add_field(
                story, styles, "TLSH Status",
                "Fuzzy hash unavailable. "
                "The file may be too small or unsuitable for TLSH."
            )
            return

        self.add_field(story, styles, "TLSH Hash", fuzzy_hash)

        if not similarity_info.get("available", False):
            self.add_field(
                story, styles, "Similarity Status",
                similarity_info.get(
                    "message",
                    "No similarity comparison available."
                )
            )
            return

        matches = similarity_info.get("matches") or []

        self.add_field(
            story, styles, "Comparison Status", "Completed"
        )
        self.add_field(
            story, styles, "Similar Files Found", len(matches)
        )

        if not matches:
            self.add_field(
                story, styles, "Result",
                "No previously analyzed files with valid "
                "fuzzy hashes were found."
            )
            return

        for index, match in enumerate(matches, start=1):
            self.add_field(
                story, styles, f"Match {index}",
                match.get("filename", "Unknown")
            )
            self.add_field(
                story, styles, "SHA256",
                match.get("sha256", "Unknown")
            )
            self.add_field(
                story, styles, "TLSH Distance",
                match.get("distance", "Unknown")
            )

        self.add_field(
            story, styles, "Interpretation",
            "Lower TLSH distance indicates greater structural "
            "similarity. Similarity does not prove that files "
            "belong to the same malware family."
        )
        self.add_field(
            story, styles, "Risk Scoring",
            "Fuzzy similarity is informational only and does "
            "not directly affect the risk score or verdict."
        )

    def add_string_analysis_section(self, story, styles, event):
        self.add_heading(story, styles, "String Analysis")

        string_info = getattr(event, "string_info", None) or {}

        self.add_field(
            story, styles, "Extracted Strings",
            string_info.get("strings_count", 0)
        )

        sections = [
            ("URLs", "urls"),
            ("IP Addresses", "ip_addresses"),
            ("Domains", "domains"),
            ("Registry Paths", "registry_paths"),
        ]

        for label, key in sections:
            values = string_info.get(key) or []
            self.add_field(
                story, styles, label,
                "; ".join(str(value) for value in values)
                if values else "None found"
            )

        findings = string_info.get("suspicious_findings") or []

        self.add_field(
            story, styles, "Suspicious Categories", len(findings)
        )

        if not findings:
            self.add_field(
                story, styles, "Result",
                "No suspicious string indicators detected."
            )
            return

        for finding in findings:
            category = finding.get("category", "Unknown")
            indicators = finding.get("indicators") or []

            self.add_field(
                story, styles,
                category.replace("_", " ").title(),
                ", ".join(str(item) for item in indicators)
                if indicators else "No indicators listed"
            )

        self.add_field(
            story, styles, "Interpretation",
            "Extracted strings and suspicious indicators are "
            "investigation leads, not proof of malicious behavior."
        )

    def add_behavioral_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Behavioral Correlation Analysis"
        )

        findings = (
            getattr(event, "behavioral_findings", None) or []
        )

        self.add_field(
            story, styles, "Correlated Behaviors", len(findings)
        )

        if not findings:
            self.add_field(
                story, styles, "Result",
                "No correlated behavioral findings detected. "
                "Findings require indicators from at least two "
                "analysis sources."
            )
            return

        for index, finding in enumerate(findings, start=1):
            if not isinstance(finding, dict):
                continue

            self.add_field(
                story, styles, f"Finding {index}",
                finding.get("name", "Unknown behavior")
            )

            self.add_field(
                story, styles, "Category",
                finding.get("category", "Unknown")
            )

            self.add_field(
                story, styles, "Severity",
                finding.get("severity", "Unknown")
            )

            self.add_field(
                story, styles, "Confidence",
                finding.get("confidence", "Unknown")
            )

            sources = finding.get("sources") or []
            self.add_field(
                story, styles, "Evidence Sources",
                ", ".join(str(source) for source in sources)
                if sources else "None listed"
            )

            indicators = finding.get("indicators") or []
            self.add_field(
                story, styles, "Matched Indicators",
                "; ".join(str(item) for item in indicators)
                if indicators else "None listed"
            )

            self.add_field(
                story, styles, "Explanation",
                finding.get("description", "Not provided")
            )

        self.add_field(
            story, styles, "Interpretation",
            "Correlated findings combine indicators from multiple "
            "analysis modules. They suggest possible behavior but "
            "do not prove that the behavior was executed."
        )

    def generate(self, event):
        styles = getSampleStyleSheet()

        output_path = self.get_report_path(event.sha256)
        doc = SimpleDocTemplate(str(output_path))
        story = []

        story.append(
            Paragraph(
                "Argus AI Malware Analysis Report",
                styles["Heading1"]
            )
        )
        story.append(Paragraph("", styles["BodyText"]))

        self.add_heading(story, styles, "Executive Summary")
        self.add_field(story, styles, "Filename", event.filename)
        self.add_field(
            story, styles, "Risk Score",
            f"{event.risk_score}/100"
        )
        self.add_field(story, styles, "Verdict", event.verdict)

        self.add_heading(story, styles, "File Information")
        self.add_field(story, styles, "SHA256", event.sha256)
        self.add_field(
            story, styles, "File Size",
            f"{event.file_size:,} bytes"
        )
        self.add_field(
            story, styles, "Detected Type", event.detected_type
        )
        self.add_field(story, styles, "MIME Type", event.mime_type)

        if event.pe_info:
            self.add_heading(story, styles, "PE Analysis")
            self.add_field(
                story, styles, "Architecture",
                event.pe_info["architecture"]
            )
            self.add_field(
                story, styles, "Sections",
                event.pe_info["section_count"]
            )
            self.add_field(
                story, styles, "Entry Point",
                event.pe_info["entry_point"]
            )

        self.add_api_analysis_section(story, styles, event)
        self.add_yara_section(story, styles, event)
        self.add_similarity_section(story, styles, event)
        self.add_string_analysis_section(story, styles, event)
        self.add_behavioral_section(story, styles, event)

        self.add_heading(story, styles, "VirusTotal")

        if event.virustotal_info:
            self.add_field(
                story, styles, "Detections",
                f"{event.virustotal_info['detections']} / "
                f"{event.virustotal_info['total_engines']}"
            )
            self.add_field(
                story, styles, "Reputation",
                event.virustotal_info["reputation"]
            )
            self.add_field(
                story, styles, "Times Submitted",
                event.virustotal_info["times_submitted"]
            )
        else:
            self.add_field(
                story, styles, "Status",
                "No VirusTotal data available"
            )

        self.add_heading(story, styles, "Digital Signature")

        if event.signature_info:
            self.add_field(
                story, styles, "Signed",
                "Yes" if event.signature_info["signed"] else "No"
            )
        else:
            self.add_field(story, styles, "Status", "Unknown")

        self.add_heading(story, styles, "MITRE ATT&CK")

        if event.mitre_info:
            for technique in event.mitre_info:
                self.add_field(
                    story, styles,
                    technique["technique"],
                    technique["name"]
                )
        else:
            self.add_field(
                story, styles, "Techniques",
                "No mapped techniques"
            )

        self.add_heading(story, styles, "Recommendations")

        if event.verdict == "Malicious":
            recommendation = (
                "Immediately isolate and investigate this file."
            )
        elif event.verdict == "Suspicious":
            recommendation = (
                "Perform additional dynamic analysis before execution."
            )
        else:
            recommendation = (
                "No immediate indicators of malicious behavior "
                "were found."
            )

        self.add_field(
            story, styles, "Recommendation", recommendation
        )

        if (
            event.signature_info
            and event.signature_info["signed"]
        ):
            self.add_field(
                story, styles, "Digital Signature",
                "File is digitally signed."
            )

        if (
            event.pe_info
            and event.pe_info["packer"]["detected"]
        ):
            self.add_field(
                story, styles, "Packer",
                "Possible packer detected. "
                "Consider deeper inspection."
            )

        if (
            event.virustotal_info
            and event.virustotal_info["detections"] > 0
        ):
            self.add_field(
                story, styles, "VirusTotal",
                f"Detected by "
                f"{event.virustotal_info['detections']} "
                f"security vendors."
            )

        story.append(Paragraph("", styles["BodyText"]))
        story.append(
            Paragraph(
                "<b>Generated by:</b> Argus AI",
                styles["BodyText"]
            )
        )
        story.append(
            Paragraph(
                f"<b>Generated:</b> "
                f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                styles["BodyText"]
            )
        )

        doc.build(story)
        return output_path


report_service = ReportService()
