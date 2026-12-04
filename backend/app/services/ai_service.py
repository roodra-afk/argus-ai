import os
import time
import logging

from dotenv import load_dotenv
from google import genai
from google.genai import types


logger = logging.getLogger(__name__)

class AIService:
    def __init__(self):
        load_dotenv()

        self.api_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
        self.client = None

        if self.api_key:
            try:
                self.client = genai.Client(
                    api_key=self.api_key,
                    http_options=types.HttpOptions(timeout=20000),
                )
            except Exception as error:
                logger.warning(
                    "Gemini client initialization failed: %s",
                    type(error).__name__,
                )

    def get_status(self):
        return {
            "service": "AI Service",
            "status": "ready" if self.client else "not_configured",
        }

    def _generate_text(self, prompt):
        if not self.client:
            return None

        for attempt in range(2):
            try:
                response = self.client.models.generate_content(
                    model=self.model,
                    contents=prompt,
                )

                result = response.text

                if result and result.strip():
                    return result.strip()

                logger.warning("Gemini returned an empty response.")

            except Exception as error:
                logger.warning(
                    "Gemini request attempt %s failed: %s",
                    attempt + 1,
                    type(error).__name__,
                )

                if attempt == 0:
                    time.sleep(1)

        return None

    def build_prompt(self, event):
        # MITRE ATT&CK evidence
        if event.mitre_info:
            mitre_text = "\n".join(
                f"- {technique['technique']} - {technique['name']} "
                f"(confidence: {technique['confidence']}; "
                f"evidence: {', '.join(technique['evidence'])})"
                for technique in event.mitre_info
            )
        else:
            mitre_text = "None"
    
        # Suspicious APIs
        if event.pe_info and event.pe_info.get("suspicious_apis"):
            suspicious_apis = "\n".join(
                f"- {api}"
                for api in event.pe_info["suspicious_apis"]
            )
        else:
            suspicious_apis = "None"
    
        # Packer indicators
        if (
            event.pe_info
            and event.pe_info.get("packer")
            and event.pe_info["packer"].get("reasons")
        ):
            packer_reasons = "\n".join(
                f"- {reason}"
                for reason in event.pe_info["packer"]["reasons"]
            )
        else:
            packer_reasons = "None"
    
        # Validation warnings
        if event.validation_warnings:
            validation_warnings = "\n".join(
                f"- {warning}"
                for warning in event.validation_warnings
            )
        else:
            validation_warnings = "None"
    
        # PE information
        if event.pe_info:
            architecture = event.pe_info.get("architecture", "N/A")
            section_count = event.pe_info.get("section_count", "N/A")
            entry_point = event.pe_info.get("entry_point", "N/A")
        else:
            architecture = "N/A"
            section_count = "N/A"
            entry_point = "N/A"
    
        # Entropy
        if event.entropy_info:
            average_entropy = event.entropy_info.get("entropy", "N/A")
        else:
            average_entropy = "N/A"
    
        # VirusTotal
        if event.virustotal_info:
            vt_detections = event.virustotal_info.get("detections", "N/A")
            vt_total = event.virustotal_info.get("total_engines", "N/A")
            virustotal = f"{vt_detections}/{vt_total}"
        else:
            virustotal = "Unavailable"
    
        # Digital signature
        if event.signature_info:
            signed = event.signature_info.get("signed", "Unknown")
        else:
            signed = "Unknown"
    
        return f"""
    You are Argus AI, an expert malware analyst.
    
    Analyze the following static malware-analysis evidence.
    
    STRICT RULES:
    - Use only the evidence provided below.
    - Do not invent facts.
    - Do not assume that common Windows APIs are malicious.
    - A digital signature does not prove that a file is safe.
    - A low VirusTotal detection count does not prove that a detection is a false positive.
    - If VirusTotal reports detections, acknowledge them accurately.
    - Do not claim that a packer exists or does not exist.
    - If the packer heuristic found nothing, say "no packer indicators were detected".
    - Explain MITRE ATT&CK mappings using the supplied evidence.
    - If the evidence is insufficient for a conclusion, explicitly say so.
    - Do not make claims stronger than the evidence supports.
    
    FILE
    Filename: {event.filename}
    Risk Score: {event.risk_score}/100
    Verdict: {event.verdict}
    
    PE INFORMATION
    Architecture: {architecture}
    Sections: {section_count}
    Entry Point: {entry_point}
    
    SUSPICIOUS APIs
    {suspicious_apis}
    
    PACKER ANALYSIS
    {packer_reasons}
    
    VALIDATION WARNINGS
    {validation_warnings}
    
    ENTROPY
    Average Entropy: {average_entropy}
    
    VIRUSTOTAL
    Detections: {virustotal}
    
    DIGITAL SIGNATURE
    Signed: {signed}
    
    MITRE ATT&CK
    {mitre_text}
    
    Respond using exactly this structure:
    
    Summary:
    One short evidence-based paragraph.
    
    Key Findings:
    - Evidence-based finding
    - Evidence-based finding
    - Evidence-based finding
    
    Recommendation:
    One short evidence-based paragraph.
    """

    def generate_explanation(self, event):
        prompt = self.build_prompt(event)
        result = self._generate_text(prompt)

        if result:
            return result

        return (
            "AI explanation temporarily unavailable. "
            "The static analysis completed, but the AI service "
            "could not generate an explanation."
        )

    def build_chat_prompt(self, event, question):
        if event.mitre_info:
            mitre_text = "\n".join(
                f"- {technique['technique']} - {technique['name']} "
                f"(confidence: {technique['confidence']}; "
                f"evidence: {', '.join(technique['evidence'])})"
                for technique in event.mitre_info
            )
        else:
            mitre_text = "None"

        if event.pe_info and event.pe_info.get("suspicious_apis"):
            suspicious_apis = "\n".join(
                f"- {api}"
                for api in event.pe_info["suspicious_apis"]
            )
        else:
            suspicious_apis = "None"

        if (
            event.pe_info
            and event.pe_info.get("packer")
            and event.pe_info["packer"].get("reasons")
        ):
            packer_reasons = "\n".join(
                f"- {reason}"
                for reason in event.pe_info["packer"]["reasons"]
            )
        else:
            packer_reasons = "None"

        if event.validation_warnings:
            validation_warnings = "\n".join(
                f"- {warning}"
                for warning in event.validation_warnings
            )
        else:
            validation_warnings = "None"

        if event.pe_info:
            architecture = event.pe_info.get("architecture", "N/A")
            section_count = event.pe_info.get("section_count", "N/A")
            entry_point = event.pe_info.get("entry_point", "N/A")
            sections = event.pe_info.get("sections", [])
        else:
            architecture = "N/A"
            section_count = "N/A"
            entry_point = "N/A"
            sections = []

        section_text = "\n".join(
            f"- {section.get('name', 'N/A')}: "
            f"entropy={section.get('entropy', 'N/A')}, "
            f"virtual_size={section.get('virtual_size', 'N/A')}, "
            f"raw_size={section.get('raw_size', 'N/A')}, "
            f"permissions={section.get('permissions', {})}, "
            f"findings={section.get('findings', [])}"
            for section in sections
        ) or "None"

        if event.string_info:
            string_info = str(event.string_info)
        else:
            string_info = "None"

        if event.entropy_info:
            entropy_info = str(event.entropy_info)
        else:
            entropy_info = "None"

        if event.virustotal_info:
            vt_detections = event.virustotal_info.get(
                "detections",
                "N/A",
            )
            vt_total = event.virustotal_info.get(
                "total_engines",
                "N/A",
            )
            virustotal = f"{vt_detections}/{vt_total}"
        else:
            virustotal = "Unavailable"

        if event.signature_info:
            signed = event.signature_info.get("signed", "Unknown")
        else:
            signed = "Unknown"

        return f"""
You are Argus AI, an expert malware analyst.

You are answering a follow-up question about a previously analyzed file.

STRICT RULES:
- Use only the evidence provided below.
- Do not invent facts.
- Do not assume that common Windows APIs are malicious.
- A digital signature does not prove that a file is safe.
- A low VirusTotal detection count does not prove that a detection is a false positive.
- If VirusTotal reports detections, acknowledge them accurately.
- Do not claim that a packer exists or does not exist.
- If the packer heuristic found nothing, say "no packer indicators were detected".
- Explain MITRE ATT&CK mappings using the supplied evidence.
- If the evidence is insufficient to answer the question, explicitly say so.
- Do not make claims stronger than the evidence supports.
- Answer the user's question directly.
- Keep the answer concise, technical, and easy to understand.

FILE
Filename: {event.filename}
SHA256: {event.sha256}
Risk Score: {event.risk_score}/100
Verdict: {event.verdict}
Detected Type: {event.detected_type}

PE INFORMATION
Architecture: {architecture}
Sections: {section_count}
Entry Point: {entry_point}

SUSPICIOUS APIs
{suspicious_apis}

PACKER ANALYSIS
{packer_reasons}

SECTION ANALYSIS
{section_text}

VALIDATION WARNINGS
{validation_warnings}

STRING ANALYSIS
{string_info}

ENTROPY ANALYSIS
{entropy_info}

VIRUSTOTAL
Detections: {virustotal}

DIGITAL SIGNATURE
Signed: {signed}

MITRE ATT&CK
{mitre_text}

PREVIOUS AI ANALYSIS
{event.ai_explanation or "None"}

USER QUESTION
{question}
"""

    def chat(self, event, question):
        prompt = self.build_chat_prompt(event, question)
        result = self._generate_text(prompt)

        if result:
            return result

        return (
            "AI chat is temporarily unavailable. "
            "The analysis results are still available."
        )


ai_service = AIService()
