
from xml.sax.saxutils import escape
from datetime import datetime, timezone
from pathlib import Path
import re

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    PageBreak,
    Table,
    TableStyle,
    KeepTogether,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch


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
            "status": "ready",
        }

    def get_report_path(self, sha256):
        safe_hash = re.sub(
            r"[^a-zA-Z0-9_-]",
            "_",
            str(sha256 or "unknown")
        )

        return self.reports_dir / f"{safe_hash}.pdf"

    # ---------------------------------------------------------
    # Shared helpers
    # ---------------------------------------------------------

    def as_dict(self, value):
        return value if isinstance(value, dict) else {}

    def as_list(self, value):
        return value if isinstance(value, (list, tuple)) else []

    def get_event_value(self, event, key, default=None):
        return getattr(event, key, default)

    def safe_text(self, value, default="Unknown"):
        if value is None:
            value = default

        if isinstance(value, (dict, list, tuple, set)):
            value = str(value)

        return escape(str(value))

    def add_heading(self, story, styles, title):
        story.append(
            Paragraph(
                self.safe_text(title),
                styles["Heading2"]
            )
        )

    def add_subheading(self, story, styles, title):
        story.append(
            Paragraph(
                self.safe_text(title),
                styles["Heading3"]
            )
        )

    def add_field(self, story, styles, label, value):
        story.append(
            Paragraph(
                f"<b>{self.safe_text(label)}:</b> "
                f"{self.safe_text(value)}",
                styles["BodyText"]
            )
        )

    def add_bullet_list(self, story, styles, values):
        values = self.as_list(values)

        if not values:
            self.add_field(
                story,
                styles,
                "Result",
                "None available"
            )
            return

        for value in values:
            story.append(
                Paragraph(
                    f"&bull; {self.safe_text(value)}",
                    styles["BodyText"]
                )
            )

    def add_table(self, story, data):
        if not data:
            return

        table = Table(
            data,
            colWidths=[2 * inch, 4.8 * inch],
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263445")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("LEADING", (0, 0), (-1, -1), 11),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DCE5")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                    colors.white,
                    colors.HexColor("#F3F6F9")
                ]),
            ])
        )

        story.append(table)
        story.append(Spacer(1, 10))

    # ---------------------------------------------------------
    # Executive summary
    # ---------------------------------------------------------

    def add_executive_summary(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Executive Summary"
        )

        score = self.get_event_value(event, "risk_score", 0)
        verdict = self.get_event_value(event, "verdict", "Unknown")

        try:
            score = max(0, min(int(score), 100))
        except (TypeError, ValueError):
            score = 0

        self.add_field(
            story, styles, "Risk Score", f"{score}/100"
        )
        self.add_field(
            story, styles, "Verdict", verdict
        )

        if verdict == "Malicious":
            interpretation = (
                "The analysis identified evidence that meets the "
                "current malicious classification threshold. "
                "Investigate and contain the file."
            )
        elif verdict == "Suspicious":
            interpretation = (
                "The analysis identified suspicious indicators. "
                "Further investigation is recommended before "
                "allowing the file to execute."
            )
        elif verdict == "Benign":
            interpretation = (
                "The analysis did not identify sufficient evidence "
                "to classify the file as suspicious or malicious. "
                "This does not guarantee that the file is safe."
            )
        else:
            interpretation = (
                "The available analysis did not provide a recognized "
                "verdict."
            )

        self.add_field(
            story, styles, "Assessment", interpretation
        )

        self.add_field(
            story, styles, "Filename",
            self.get_event_value(event, "filename", "Unknown")
        )

    # ---------------------------------------------------------
    # File information
    # ---------------------------------------------------------

    def add_file_information(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "File Information"
        )

        fields = [
            ("Filename", self.get_event_value(event, "filename")),
            ("SHA256", self.get_event_value(event, "sha256")),
            ("File Size", self.get_event_value(event, "file_size")),
            ("Detected Type", self.get_event_value(event, "detected_type")),
            ("MIME Type", self.get_event_value(event, "mime_type")),
            ("Source", self.get_event_value(event, "source")),
        ]

        for label, value in fields:
            if label == "File Size" and isinstance(value, int):
                value = f"{value:,} bytes"

            self.add_field(story, styles, label, value)

    # ---------------------------------------------------------
    # PE and imported API analysis
    # ---------------------------------------------------------

    def add_api_analysis_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Imported API Behavior Analysis"
        )

        pe_info = self.as_dict(
            self.get_event_value(event, "pe_info")
        )

        api_categories = self.as_list(
            pe_info.get("api_categories")
        )

        suspicious_apis = self.as_list(
            pe_info.get("suspicious_apis")
        )

        self.add_field(
            story, styles, "Suspicious APIs",
            len(suspicious_apis)
        )

        self.add_field(
            story, styles, "Behavior Categories",
            len(api_categories)
        )

        if not api_categories:
            self.add_field(
                story, styles, "Result",
                "No categorized API behavior indicators detected."
            )
            return

        for category in api_categories:
            if not isinstance(category, dict):
                continue

            name = category.get("category", "Unknown")
            apis = self.as_list(category.get("apis"))

            self.add_field(
                story,
                styles,
                str(name).replace("_", " ").title(),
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

    def add_pe_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Portable Executable Analysis"
        )

        pe_info = self.as_dict(
            self.get_event_value(event, "pe_info")
        )

        if not pe_info:
            self.add_field(
                story, styles, "Status",
                "PE analysis information unavailable."
            )
            return

        for key, label in [
            ("architecture", "Architecture"),
            ("section_count", "Section Count"),
            ("entry_point", "Entry Point"),
        ]:
            self.add_field(
                story,
                styles,
                label,
                pe_info.get(key, "Unknown")
            )

        sections = self.as_list(pe_info.get("sections"))

        if sections:
            self.add_subheading(
                story, styles, "PE Sections"
            )

            for section in sections:
                if not isinstance(section, dict):
                    continue

                self.add_field(
                    story,
                    styles,
                    section.get("name", "Unknown Section"),
                    section.get("permissions", "Unknown permissions")
                )

    # ---------------------------------------------------------
    # YARA analysis
    # ---------------------------------------------------------

    def add_yara_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "YARA Analysis"
        )

        yara_info = self.as_dict(
            self.get_event_value(event, "yara_info")
        )

        if not yara_info.get("scanned", False):
            self.add_field(
                story,
                styles,
                "Status",
                yara_info.get("error") or "YARA scan unavailable"
            )
            return

        matches = self.as_list(
            yara_info.get("matches")
        )

        self.add_field(
            story, styles, "Status", "Scan completed"
        )

        self.add_field(
            story, styles, "Rules Matched", len(matches)
        )

        if not matches:
            self.add_field(
                story, styles, "Result",
                "No YARA rules matched this file."
            )
            return

        for index, match in enumerate(matches, start=1):
            if not isinstance(match, dict):
                continue

            metadata = self.as_dict(
                match.get("meta")
            )

            self.add_subheading(
                story, styles, f"Match {index}"
            )

            self.add_field(
                story, styles, "Rule",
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

            matched_strings = self.as_list(
                match.get("strings")
            )

            for item in matched_strings:
                if not isinstance(item, dict):
                    continue

                self.add_field(
                    story,
                    styles,
                    "Matched Evidence",
                    (
                        f"{item.get('identifier', 'Unknown')} "
                        f"at offset {item.get('offset', 'Unknown')}"
                    )
                )

    # ---------------------------------------------------------
    # Fuzzy hash analysis
    # ---------------------------------------------------------

    def add_similarity_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Fuzzy Hash & Similarity Analysis"
        )

        fuzzy_hash = self.get_event_value(
            event, "fuzzy_hash"
        )

        similarity_info = self.as_dict(
            self.get_event_value(event, "similarity_info")
        )

        if not fuzzy_hash:
            self.add_field(
                story, styles, "TLSH Status",
                "Fuzzy hash unavailable. The file may be too small "
                "or unsuitable for TLSH."
            )
            return

        self.add_field(
            story, styles, "TLSH Hash", fuzzy_hash
        )

        if not similarity_info.get("available", False):
            self.add_field(
                story,
                styles,
                "Similarity Status",
                similarity_info.get(
                    "message",
                    "No similarity comparison available."
                )
            )
            return

        matches = self.as_list(
            similarity_info.get("matches")
        )

        self.add_field(
            story, styles, "Comparison Status", "Completed"
        )

        self.add_field(
            story, styles, "Similar Files Found", len(matches)
        )

        for index, match in enumerate(matches, start=1):
            if not isinstance(match, dict):
                continue

            self.add_subheading(
                story, styles, f"Similar File {index}"
            )

            self.add_field(
                story, styles, "Filename",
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
            story,
            styles,
            "Interpretation",
            "Lower TLSH distance indicates greater structural "
            "similarity. Similarity does not prove that files "
            "belong to the same malware family."
        )

        self.add_field(
            story,
            styles,
            "Risk Scoring",
            "Fuzzy similarity is informational only and does "
            "not directly affect the risk score or verdict."
        )

    # ---------------------------------------------------------
    # String analysis
    # ---------------------------------------------------------

    def add_string_analysis_section(self, story, styles, event):
        self.add_heading(
            story, styles, "String Analysis"
        )

        string_info = self.as_dict(
            self.get_event_value(event, "string_info")
        )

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
            values = self.as_list(
                string_info.get(key)
            )

            self.add_field(
                story,
                styles,
                label,
                "; ".join(str(value) for value in values)
                if values else "None found"
            )

        findings = self.as_list(
            string_info.get("suspicious_findings")
        )

        self.add_field(
            story, styles, "Suspicious Categories",
            len(findings)
        )

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            category = finding.get("category", "Unknown")
            indicators = self.as_list(
                finding.get("indicators")
            )

            self.add_field(
                story,
                styles,
                str(category).replace("_", " ").title(),
                ", ".join(str(item) for item in indicators)
                if indicators else "No indicators listed"
            )

        self.add_field(
            story,
            styles,
            "Interpretation",
            "Extracted strings and suspicious indicators are "
            "investigation leads, not proof of malicious behavior."
        )

    # ---------------------------------------------------------
    # IOC extraction
    # ---------------------------------------------------------

    def add_ioc_section(self, story, styles, event):
        self.add_heading(
            story, styles, "IOC Extraction"
        )

        string_info = self.as_dict(
            self.get_event_value(event, "string_info")
        )

        file_hashes = self.as_dict(
            string_info.get("file_hashes")
        )

        iocs = self.as_list(
            string_info.get("iocs")
        )

        for algorithm in ("md5", "sha1", "sha256"):
            self.add_field(
                story,
                styles,
                algorithm.upper(),
                file_hashes.get(algorithm, "Unavailable")
            )

        self.add_field(
            story, styles, "Total Extracted IOCs", len(iocs)
        )

        if not iocs:
            self.add_field(
                story, styles, "Result",
                "No structured IOCs extracted."
            )
            return

        for ioc_type in (
            "url", "ip", "domain", "md5", "sha1", "sha256"
        ):
            values = [
                str(item.get("value"))
                for item in iocs
                if isinstance(item, dict)
                and item.get("type") == ioc_type
                and item.get("value")
            ]

            if values:
                self.add_field(
                    story,
                    styles,
                    ioc_type.upper(),
                    "; ".join(values)
                )

        self.add_field(
            story,
            styles,
            "Interpretation",
            "Extracted indicators are unverified investigation leads. "
            "Their presence alone does not establish malicious activity."
        )

    # ---------------------------------------------------------
    # Threat intelligence
    # ---------------------------------------------------------

    def add_threat_intel_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Threat Intelligence Enrichment"
        )

        intel = self.as_dict(
            self.get_event_value(event, "threat_intel_info")
        )

        enabled = intel.get("enabled", False)
        providers = self.as_dict(
            intel.get("providers")
        )

        results = self.as_list(
            intel.get("results")
        )

        self.add_field(
            story, styles, "Enrichment Enabled",
            "Yes" if enabled else "No"
        )

        for provider, status in providers.items():
            self.add_field(
                story, styles, f"{provider} Status", status
            )

        self.add_field(
            story, styles, "Provider Matches", len(results)
        )

        if not results:
            self.add_field(
                story,
                styles,
                "Result",
                "No verified threat intelligence matches available."
            )
            return

        for index, result in enumerate(results, start=1):
            if not isinstance(result, dict):
                continue

            self.add_subheading(
                story, styles, f"Intelligence Match {index}"
            )

            self.add_field(
                story, styles, "Provider",
                result.get("provider", "Unknown provider")
            )

            self.add_field(
                story, styles, "Indicator Type",
                result.get("indicator_type", "Unknown")
            )

            self.add_field(
                story, styles, "Indicator",
                result.get("indicator", "Unavailable")
            )

            if result.get("provider") == "AbuseIPDB":
                self.add_field(
                    story, styles, "Abuse Confidence Score",
                    result.get("abuse_confidence_score", "Unknown")
                )

                self.add_field(
                    story, styles, "Total Reports",
                    result.get("total_reports", "Unknown")
                )

            elif result.get("provider") == "URLhaus":
                self.add_field(
                    story, styles, "Query Status",
                    result.get("query_status", "Unknown")
                )

                self.add_field(
                    story, styles, "URL Status",
                    result.get(
                        "url_status",
                        result.get("url_count", "Unknown")
                    )
                )

        self.add_field(
            story,
            styles,
            "Interpretation",
            "Threat intelligence results reflect external provider "
            "data at lookup time. A missing match does not establish "
            "that an indicator is safe."
        )

    # ---------------------------------------------------------
    # Behavioral correlation
    # ---------------------------------------------------------

    def add_behavioral_section(self, story, styles, event):
        self.add_heading(
            story,
            styles,
            "Behavioral Correlation Analysis"
        )

        findings = self.as_list(
            self.get_event_value(event, "behavioral_findings")
        )

        valid_findings = [
            finding
            for finding in findings
            if isinstance(finding, dict)
        ]

        self.add_field(
            story, styles, "Correlated Behaviors",
            len(valid_findings)
        )

        if not valid_findings:
            self.add_field(
                story,
                styles,
                "Result",
                "No correlated behavioral findings detected. "
                "Findings require indicators from at least two "
                "analysis sources."
            )
            return

        for index, finding in enumerate(valid_findings, start=1):
            self.add_subheading(
                story, styles, f"Behavioral Finding {index}"
            )

            self.add_field(
                story, styles, "Behavior",
                finding.get(
                    "name",
                    finding.get("behavior", "Unknown behavior")
                )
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

            sources = self.as_list(
                finding.get(
                    "sources",
                    finding.get("evidence_sources")
                )
            )

            self.add_field(
                story,
                styles,
                "Evidence Sources",
                ", ".join(str(source) for source in sources)
                if sources else "None listed"
            )

            indicators = self.as_list(
                finding.get(
                    "indicators",
                    finding.get("matched_indicators")
                )
            )

            self.add_field(
                story,
                styles,
                "Matched Indicators",
                "; ".join(str(item) for item in indicators)
                if indicators else "None listed"
            )

            self.add_field(
                story,
                styles,
                "Explanation",
                finding.get(
                    "description",
                    finding.get("explanation", "Not provided")
                )
            )

        self.add_field(
            story,
            styles,
            "Interpretation",
            "Correlated findings combine indicators from multiple "
            "analysis modules. They suggest possible behavior but "
            "do not prove that the behavior was executed."
        )

    # ---------------------------------------------------------
    # VirusTotal
    # ---------------------------------------------------------

    def add_virustotal_section(self, story, styles, event):
        self.add_heading(
            story, styles, "VirusTotal Analysis"
        )

        vt_info = self.as_dict(
            self.get_event_value(event, "virustotal_info")
        )

        if not vt_info:
            self.add_field(
                story, styles, "Status",
                "No VirusTotal data available."
            )
            return

        self.add_field(
            story, styles, "Detections",
            (
                f"{vt_info.get('detections', 'Unknown')} / "
                f"{vt_info.get('total_engines', 'Unknown')}"
            )
        )

        self.add_field(
            story, styles, "Reputation",
            vt_info.get("reputation", "Unknown")
        )

        self.add_field(
            story, styles, "Times Submitted",
            vt_info.get("times_submitted", "Unknown")
        )

    # ---------------------------------------------------------
    # Digital signature
    # ---------------------------------------------------------

    def add_signature_section(self, story, styles, event):
        self.add_heading(
            story, styles, "Digital Signature"
        )

        signature_info = self.as_dict(
            self.get_event_value(event, "signature_info")
        )

        if not signature_info:
            self.add_field(
                story, styles, "Status", "Unknown"
            )
            return

        signed = signature_info.get("signed")

        self.add_field(
            story, styles, "Signed",
            "Yes" if signed is True else (
                "No" if signed is False else "Unknown"
            )
        )

    # ---------------------------------------------------------
    # MITRE ATT&CK
    # ---------------------------------------------------------

    def add_mitre_section(self, story, styles, event):
        self.add_heading(
            story, styles, "MITRE ATT&CK Mapping"
        )

        techniques = self.as_list(
            self.get_event_value(event, "mitre_info")
        )

        valid_techniques = [
            technique
            for technique in techniques
            if isinstance(technique, dict)
        ]

        if not valid_techniques:
            self.add_field(
                story, styles, "Techniques",
                "No mapped techniques."
            )
            return

        self.add_field(
            story, styles, "Mapped Techniques",
            len(valid_techniques)
        )

        for technique in valid_techniques:
            self.add_subheading(
                story,
                styles,
                technique.get("technique", "Unknown Technique")
            )

            self.add_field(
                story, styles, "Name",
                technique.get("name", "Unknown")
            )

            tactics = self.as_list(
                technique.get("tactics")
            )

            self.add_field(
                story, styles, "Tactics",
                ", ".join(str(tactic) for tactic in tactics)
                if tactics else "Unknown"
            )

            self.add_field(
                story, styles, "Assessment",
                technique.get("assessment", "Potential")
            )

            self.add_field(
                story, styles, "Confidence",
                technique.get("confidence", "Unknown")
            )

            evidence = self.as_list(
                technique.get("evidence")
            )

            self.add_field(
                story, styles, "Evidence",
                "; ".join(str(item) for item in evidence)
                if evidence else "None listed"
            )

            evidence_sources = self.as_list(
                technique.get("evidence_sources")
            )

            self.add_field(
                story, styles, "Evidence Sources",
                ", ".join(str(item) for item in evidence_sources)
                if evidence_sources else "None listed"
            )

            reference = technique.get("reference")

            if reference:
                self.add_field(
                    story, styles, "ATT&CK Reference",
                    reference
                )

    # ---------------------------------------------------------
    # Recommendations
    # ---------------------------------------------------------

    def add_recommendations(self, story, styles, event):
        self.add_heading(
            story, styles, "Analyst Recommendations"
        )

        verdict = self.get_event_value(
            event, "verdict", "Unknown"
        )

        if verdict == "Malicious":
            recommendations = [
                "Isolate the file and prevent execution.",
                "Investigate systems where the file may have been present.",
                "Review related processes, persistence mechanisms and network activity.",
                "Preserve the sample and relevant forensic evidence.",
                "Check extracted IOCs against available security telemetry.",
            ]

        elif verdict == "Suspicious":
            recommendations = [
                "Do not execute the file on production systems.",
                "Perform additional analysis in an isolated environment.",
                "Review suspicious APIs, YARA matches and behavioral findings.",
                "Investigate extracted indicators and external intelligence matches.",
            ]

        elif verdict == "Benign":
            recommendations = [
                "No immediate malicious classification was produced.",
                "Consider the file's origin and expected business purpose.",
                "Continue monitoring if other contextual indicators exist.",
            ]

        else:
            recommendations = [
                "Review the analysis results manually.",
                "Investigate missing or unavailable analysis components.",
                "Avoid making a security decision based on incomplete evidence.",
            ]

        self.add_bullet_list(
            story, styles, recommendations
        )

    # ---------------------------------------------------------
    # Report footer
    # ---------------------------------------------------------

    def add_footer(self, canvas, doc):
        canvas.saveState()

        canvas.setStrokeColor(
            colors.HexColor("#D5DCE5")
        )

        canvas.line(
            0.7 * inch,
            0.55 * inch,
            7.8 * inch,
            0.55 * inch
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#657080"))

        canvas.drawString(
            0.7 * inch,
            0.35 * inch,
            "Argus AI | Malware Analysis Report"
        )

        canvas.drawRightString(
            7.8 * inch,
            0.35 * inch,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # ---------------------------------------------------------
    # Main report generation
    # ---------------------------------------------------------

    def generate(self, event):
        styles = getSampleStyleSheet()

        styles.add(
            ParagraphStyle(
                name="ReportTitle",
                parent=styles["Title"],
                alignment=TA_CENTER,
                fontSize=19,
                leading=24,
                textColor=colors.HexColor("#203047"),
                spaceAfter=14,
            )
        )

        output_path = self.get_report_path(
            self.get_event_value(event, "sha256", "unknown")
        )

        doc = SimpleDocTemplate(
            str(output_path),
            rightMargin=0.7 * inch,
            leftMargin=0.7 * inch,
            topMargin=0.7 * inch,
            bottomMargin=0.85 * inch,
            title="Argus AI Malware Analysis Report",
            author="Argus AI",
        )

        story = []

        story.append(
            Paragraph(
                "ARGUS AI",
                styles["ReportTitle"]
            )
        )

        story.append(
            Paragraph(
                "Malware Analysis Report",
                styles["Heading1"]
            )
        )

        story.append(Spacer(1, 12))

        # Executive summary
        self.add_executive_summary(
            story, styles, event
        )

        # File information
        self.add_file_information(
            story, styles, event
        )

        # Static analysis
        self.add_pe_section(
            story, styles, event
        )

        self.add_api_analysis_section(
            story, styles, event
        )

        self.add_string_analysis_section(
            story, styles, event
        )

        self.add_ioc_section(
            story, styles, event
        )

        # Detection engines
        self.add_yara_section(
            story, styles, event
        )

        self.add_similarity_section(
            story, styles, event
        )

        self.add_virustotal_section(
            story, styles, event
        )

        self.add_threat_intel_section(
            story, styles, event
        )

        # Correlation and intelligence
        self.add_behavioral_section(
            story, styles, event
        )

        self.add_mitre_section(
            story, styles, event
        )

        self.add_signature_section(
            story, styles, event
        )

        # Recommendations
        self.add_recommendations(
            story, styles, event
        )

        story.append(Spacer(1, 14))

        self.add_field(
            story,
            styles,
            "Generated By",
            "Argus AI"
        )

        self.add_field(
            story,
            styles,
            "Generated At",
            datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
        )

        story.append(Spacer(1, 10))

        story.append(
            Paragraph(
                "<b>Disclaimer:</b> This report presents "
                "automated static analysis, detection and "
                "intelligence results. Findings require "
                "analyst interpretation. Static indicators "
                "do not independently establish execution "
                "or malicious intent.",
                styles["BodyText"]
            )
        )

        doc.build(
            story,
            onFirstPage=self.add_footer,
            onLaterPages=self.add_footer,
        )

        return output_path


report_service = ReportService()
