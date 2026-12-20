import json
import mimetypes
import os
import hashlib
import logging

from app.repositories.analysis_repository import AnalysisRepository
from app.services.report_service import report_service
from app.services.mitre_service import mitre_service
from app.services.virustotal_service import virustotal_service
from app.services.signature_service import signature_service
from app.services.risk_service import risk_service
from app.services.yara_service import yara_service
from app.services.entropy_service import entropy_service
from app.services.string_service import string_service
from app.services.pe_service import pe_service
from app.services.fuzzy_hash_service import fuzzy_hash_service
from app.services.behavioral_correlation_service import behavioral_correlation_service
from app.services.threat_intel_service import threat_intel_service
from app.core.executable_extensions import EXECUTABLE_EXTENSIONS
from app.core.mime_types import EXPECTED_MIME_TYPES
from app.core.file_types import EXPECTED_EXTENSIONS
from app.core.signatures import FILE_SIGNATURES
from app.models.security_event import SecurityEvent
from app.services.ai_service import ai_service
from app.services.upload_validation_service import upload_validation_service

logger = logging.getLogger(__name__)


class AnalysisService:
    def __init__(self):
        self.analysis_cache = {}

    def get_status(self):
        return {
            "service": "Analysis Service",
            "status": "ready"
        }

    def calc_sha256(self, file):
        sha256 = hashlib.sha256()

        while chunk := file.file.read(4096):
            sha256.update(chunk)

        file.file.seek(0)

        return sha256.hexdigest()

    def extract_metadata(self, event):
        event.extension = os.path.splitext(event.filename)[1].lower()

        mime_type, _ = mimetypes.guess_type(event.filename)
        event.mime_type = mime_type

    def detect_file_type(self, file, event):
        header = file.file.read(8)

        event.detected_type = "Unknown"

        for signature, file_type in FILE_SIGNATURES.items():
            if header.startswith(signature):
                event.detected_type = file_type
                break

        file.file.seek(0)

    def validate_file(self, event):
        self.validate_extension(event)
        self.validate_mime(event)
        self.validate_double_extension(event)

    def add_warning(self, event, message):
        event.validation_warnings.append(message)

    def validate_mapping(self, event, mapping, actual_value, field_name):
        expected_value = mapping.get(event.detected_type)

        if expected_value is None:
            return

        if actual_value != expected_value:
            self.add_warning(
                event,
                f"{field_name} mismatch: expected {expected_value}, found {actual_value}"
            )

    def validate_extension(self, event):
        self.validate_mapping(
            event,
            EXPECTED_EXTENSIONS,
            event.extension,
            "Extension"
        )

    def validate_mime(self, event):
        self.validate_mapping(
            event,
            EXPECTED_MIME_TYPES,
            event.mime_type,
            "MIME"
        )

    def validate_double_extension(self, event):
        parts = event.filename.split(".")

        if len(parts) < 3:
            return

        last_extension = "." + parts[-1]

        if last_extension not in EXECUTABLE_EXTENSIONS:
            return

        self.add_warning(
            event,
            f"Suspicious double extension detected: {event.filename}"
        )

    def get_similarity_info(self, fuzzy_hash, repository, sha256):
        if not fuzzy_hash:
            return {
                "available": False,
                "matches": [],
                "message": "TLSH hash could not be generated for this file."
            }

        matches = []

        try:
            previous_analyses = repository.list_with_fuzzy_hash(
                exclude_sha256=sha256
            )

            for analysis in previous_analyses:
                distance = fuzzy_hash_service.compare(
                    fuzzy_hash,
                    analysis.fuzzy_hash
                )

                if distance is None:
                    continue

                matches.append({
                    "filename": analysis.filename,
                    "sha256": analysis.sha256,
                    "distance": distance,
                })

            matches.sort(key=lambda item: item["distance"])

            return {
                "available": True,
                "matches": matches[:5],
                "message": (
                    "Similarity comparison completed."
                    if matches
                    else "No previously analyzed files with valid TLSH hashes were found."
                )
            }

        except Exception:
            logger.exception("Fuzzy similarity comparison failed.")

            return {
                "available": True,
                "matches": [],
                "message": "Similarity comparison could not be completed."
            }

    def analyze_file(self, file, db):
        detected_type, file_size = upload_validation_service.validate(file)

        sha256 = self.calc_sha256(file)

        repository = AnalysisRepository(db)

        existing_analysis = repository.get_by_sha256(sha256)

        if existing_analysis is not None:
            event = self.get_persisted_analysis(
                sha256,
                db,
            )

            event.reused = True

            return event

        event = SecurityEvent(
            filename=file.filename,
            sha256=sha256,
            source="manual_upload",
            file_size=file_size
        )

        try:
            event.virustotal_info = virustotal_service.lookup_file(event.sha256)
        except Exception:
            logger.exception("VirusTotal enrichment failed.")
            event.virustotal_info = None

        self.extract_metadata(event)
        event.detected_type = detected_type
        self.validate_file(event)

        event.string_info = string_service.get_summary(file)

        try:
            event.threat_intel_info = threat_intel_service.enrich(
                event.string_info
            )
        except Exception:
            logger.exception("Threat intelligence enrichment failed.")
            event.threat_intel_info = {
                "enabled": threat_intel_service.enabled,
                "providers": {},
                "results": [],
                "error": "Threat intelligence enrichment unavailable.",
            }
        event.entropy_info = entropy_service.get_summary(file)

        if event.detected_type == "Windows Executable":
            try:
                pe = pe_service.load_pe(file)
                event.pe_info = pe_service.get_summary(pe)
                event.signature_info = signature_service.get_summary(pe)
                event.mitre_info = mitre_service.get_summary(pe, event.string_info)
            except Exception:
                logger.exception("PE analysis failed.")
                event.pe_info = None
                event.signature_info = None
                event.mitre_info = []
                event.validation_warnings.append(
                    "PE analysis could not be completed."
                )
            finally:
                file.file.seek(0)

        try:
            file.file.seek(0)
            file_data = file.file.read()

            event.yara_info = yara_service.scan_bytes(file_data)

        except Exception:
            logger.exception("YARA analysis failed.")
            event.yara_info = {
                "scanned": False,
                "matches": [],
                "error": "YARA analysis could not be completed.",
            }
            file_data = None

        finally:
            file.file.seek(0)

        # TLSH fuzzy hashing and similarity comparison.
        try:
            event.fuzzy_hash = fuzzy_hash_service.generate(file_data)

            event.similarity_info = self.get_similarity_info(
                event.fuzzy_hash,
                repository,
                event.sha256
            )

        except Exception:
            logger.exception("Fuzzy hash analysis failed.")

            event.fuzzy_hash = None
            event.similarity_info = {
                "available": False,
                "matches": [],
                "message": "Fuzzy hash analysis could not be completed."
            }

        event.behavioral_findings = (
            behavioral_correlation_service.get_summary(event)["findings"]
        )

        risk = risk_service.get_summary(event)

        event.risk_score = risk["score"]
        event.verdict = risk["verdict"]

        try:
            event.ai_explanation = ai_service.generate_explanation(event)
        except Exception:
            logger.exception("AI explanation generation failed.")
            event.ai_explanation = (
                "AI explanation unavailable. "
                "Static analysis completed successfully."
            )

        # Persist the analysis before generating optional reports.
        repository.save(event)

        try:
            report_service.generate(event)
        except Exception:
            logger.exception("PDF report generation failed.")

        self.analysis_cache[event.filename] = event

        return event

    def get_analysis(self, filename):
        return self.analysis_cache.get(filename)

    def get_persisted_analysis(self, sha256, db):
        repository = AnalysisRepository(db)

        analysis = repository.get_by_sha256(sha256)

        if analysis is None:
            return None

        event = SecurityEvent(
            filename=analysis.filename,
            sha256=analysis.sha256,
            source=analysis.source,
            file_size=analysis.file_size or 0,
        )

        event.detected_type = analysis.detected_type
        event.risk_score = analysis.risk_score
        event.verdict = analysis.verdict

        event.validation_warnings = (
            json.loads(analysis.validation_warnings)
            if analysis.validation_warnings
            else []
        )

        event.string_info = (
            json.loads(analysis.string_info)
            if analysis.string_info
            else None
        )

        event.threat_intel_info = (
            json.loads(analysis.threat_intel_info)
            if analysis.threat_intel_info
            else {
                "enabled": False,
                "providers": {},
                "results": [],
            }
        )

        event.entropy_info = (
            json.loads(analysis.entropy_info)
            if analysis.entropy_info
            else None
        )

        event.pe_info = (
            json.loads(analysis.pe_info)
            if analysis.pe_info
            else None
        )

        event.yara_info = (
            json.loads(analysis.yara_info)
            if analysis.yara_info
            else None
        )

        event.fuzzy_hash = analysis.fuzzy_hash

        event.similarity_info = (
            json.loads(analysis.similarity_info)
            if analysis.similarity_info
            else {
                "available": False,
                "matches": [],
            }
        )

        event.behavioral_findings = (
            json.loads(analysis.behavioral_findings)
            if analysis.behavioral_findings
            else []
        )

        event.mitre_info = (
            json.loads(analysis.mitre_info)
            if analysis.mitre_info
            else []
        )

        event.virustotal_info = {
            "detections": analysis.vt_detections,
            "total_engines": analysis.vt_total_engines,
        }

        event.signature_info = {
            "signed": analysis.signed,
        }

        event.ai_explanation = analysis.ai_explanation

        return event

    def get_analysis_for_chat(self, filename, db):
        # First try the in-memory cache.
        event = self.get_analysis(filename)

        if event is not None:
            return event

        # Fall back to SQLite.
        repository = AnalysisRepository(db)

        analysis = repository.get_by_filename(filename)

        if analysis is None:
            return None

        event = SecurityEvent(
            filename=analysis.filename,
            sha256=analysis.sha256,
            source=analysis.source,
            file_size=analysis.file_size or 0,
        )

        event.detected_type = analysis.detected_type
        event.risk_score = analysis.risk_score
        event.verdict = analysis.verdict

        event.validation_warnings = (
            json.loads(analysis.validation_warnings)
            if analysis.validation_warnings
            else []
        )

        event.string_info = (
            json.loads(analysis.string_info)
            if analysis.string_info
            else None
        )

        event.threat_intel_info = (
            json.loads(analysis.threat_intel_info)
            if analysis.threat_intel_info
            else {
                "enabled": False,
                "providers": {},
                "results": [],
            }
        )

        event.entropy_info = (
            json.loads(analysis.entropy_info)
            if analysis.entropy_info
            else None
        )

        event.virustotal_info = {
            "detections": analysis.vt_detections,
            "total_engines": analysis.vt_total_engines,
        }

        event.signature_info = {
            "signed": analysis.signed,
        }

        event.pe_info = (
            json.loads(analysis.pe_info)
            if analysis.pe_info
            else None
        )

        event.yara_info = (
            json.loads(analysis.yara_info)
            if analysis.yara_info
            else None
        )

        event.fuzzy_hash = analysis.fuzzy_hash

        event.similarity_info = (
            json.loads(analysis.similarity_info)
            if analysis.similarity_info
            else {
                "available": False,
                "matches": [],
            }
        )

        event.behavioral_findings = (
            json.loads(analysis.behavioral_findings)
            if analysis.behavioral_findings
            else []
        )

        event.mitre_info = (
            json.loads(analysis.mitre_info)
            if analysis.mitre_info
            else []
        )

        event.ai_explanation = analysis.ai_explanation

        return event


analysis_service = AnalysisService()
