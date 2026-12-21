
import json
import hmac

from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    HTTPException,
    Query,
    UploadFile,
)
from fastapi.responses import FileResponse

from app.core.config import settings
from app.schemas.upload_response import UploadResponse
from app.schemas.analysis_history import AnalysisHistoryItem
from app.schemas.chat_request import ChatRequest
from app.schemas.chat_response import ChatResponse
from app.services.analysis_service import analysis_service
from app.services.ai_service import ai_service
from app.services.report_service import report_service
from app.db.database import get_db
from app.repositories.analysis_repository import AnalysisRepository
from app.services.upload_validation_service import UploadValidationError


router = APIRouter(
    prefix="/api/v1"
)


# ---------------------------------------------------------
# API Authentication
# ---------------------------------------------------------

def require_api_key(
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key"
    )
):
    configured_key = settings.api_key

    if not configured_key:
        if settings.environment == "production":
            raise HTTPException(
                status_code=503,
                detail="API authentication is not configured."
            )

        # Development mode: authentication is optional.
        return

    if (
        not x_api_key
        or not hmac.compare_digest(
            x_api_key,
            configured_key
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


# ---------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------

@router.get("/")
def root():
    return {
        "message": "Argus API is running"
    }


@router.get("/health")
def health():
    return {
        "status": "healthy",
        "version": settings.version
    }


# ---------------------------------------------------------
# Protected service status
# ---------------------------------------------------------

@router.get(
    "/analysis/status",
    dependencies=[Depends(require_api_key)]
)
def analysis_status():
    return analysis_service.get_status()


# ---------------------------------------------------------
# File upload and analysis
# ---------------------------------------------------------

@router.post(
    "/analysis/upload",
    response_model=UploadResponse,
    dependencies=[Depends(require_api_key)]
)
def upload_file(
    file: UploadFile = File(...),
    db=Depends(get_db),
):
    try:
        event = analysis_service.analyze_file(
            file,
            db,
        )

    except UploadValidationError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    return UploadResponse(
        filename=file.filename,
        sha256=event.sha256,
        reused=event.reused,
        detected_type=event.detected_type,
        risk_score=event.risk_score,
        verdict=event.verdict,

        vt_detections=(
            event.virustotal_info["detections"]
            if event.virustotal_info
            else None
        ),

        vt_total_engines=(
            event.virustotal_info["total_engines"]
            if event.virustotal_info
            else None
        ),

        signed=(
            event.signature_info.get("signed")
            if event.signature_info
            else None
        ),

        pe_info=event.pe_info,
        yara_info=event.yara_info,
        fuzzy_hash=event.fuzzy_hash,
        similarity_info=event.similarity_info,
        behavioral_findings=event.behavioral_findings,
        threat_intel_info=event.threat_intel_info,
        mitre_info=event.mitre_info,

        validation_warnings=event.validation_warnings,
        string_info=event.string_info,
        entropy_info=event.entropy_info,

        ai_explanation=event.ai_explanation
    )


# ---------------------------------------------------------
# Analysis history
# ---------------------------------------------------------

@router.get(
    "/analysis/history",
    dependencies=[Depends(require_api_key)]
)
def analysis_history(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    search: str | None = None,
    verdict: str = "All",
    sort: str = "newest",
    db=Depends(get_db),
):
    repository = AnalysisRepository(db)

    result = repository.list_recent(
        page=page,
        limit=limit,
        search=search,
        verdict=verdict,
        sort=sort,
    )

    total = result["total"]

    total_pages = (
        (total + limit - 1) // limit
        if total > 0
        else 0
    )

    return {
        "items": [
            AnalysisHistoryItem(
                id=analysis.id,
                filename=analysis.filename,
                sha256=analysis.sha256,
                detected_type=analysis.detected_type,
                risk_score=analysis.risk_score,
                verdict=analysis.verdict,
                vt_detections=analysis.vt_detections,
                vt_total_engines=analysis.vt_total_engines,
                signed=analysis.signed,
                created_at=analysis.created_at,
            )
            for analysis in result["items"]
        ],
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages,
    }


# ---------------------------------------------------------
# Analysis statistics
# ---------------------------------------------------------

@router.get(
    "/analysis/stats",
    dependencies=[Depends(require_api_key)]
)
def analysis_stats(
    db=Depends(get_db),
):
    repository = AnalysisRepository(db)

    return repository.get_stats()


# ---------------------------------------------------------
# PDF report download
# ---------------------------------------------------------

@router.get(
    "/analysis/{sha256}/report",
    dependencies=[Depends(require_api_key)]
)
def download_report(sha256: str):
    if (
        len(sha256) != 64
        or any(
            character not in "0123456789abcdefABCDEF"
            for character in sha256
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid SHA256 hash."
        )

    report_path = report_service.get_report_path(sha256)

    if not report_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Analysis report not found."
        )

    return FileResponse(
        path=report_path,
        media_type="application/pdf",
        filename=f"argus-{sha256[:16]}.pdf",
    )


# ---------------------------------------------------------
# Retrieve analysis by SHA256
# ---------------------------------------------------------

@router.get(
    "/analysis/{sha256}",
    response_model=UploadResponse,
    dependencies=[Depends(require_api_key)]
)
def get_analysis_by_sha256(
    sha256: str,
    db=Depends(get_db),
):
    if (
        len(sha256) != 64
        or any(
            character not in "0123456789abcdefABCDEF"
            for character in sha256
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid SHA256 hash."
        )

    repository = AnalysisRepository(db)

    analysis = repository.get_by_sha256(sha256)

    if analysis is None:
        raise HTTPException(
            status_code=404,
            detail="Analysis not found."
        )

    return UploadResponse(
        filename=analysis.filename,
        sha256=analysis.sha256,

        detected_type=analysis.detected_type,

        risk_score=analysis.risk_score,
        verdict=analysis.verdict,

        vt_detections=analysis.vt_detections,
        vt_total_engines=analysis.vt_total_engines,

        signed=analysis.signed,

        pe_info=(
            json.loads(analysis.pe_info)
            if analysis.pe_info
            else None
        ),

        yara_info=(
            json.loads(analysis.yara_info)
            if analysis.yara_info
            else None
        ),

        fuzzy_hash=analysis.fuzzy_hash,

        similarity_info=(
            json.loads(analysis.similarity_info)
            if analysis.similarity_info
            else {
                "available": False,
                "matches": [],
            }
        ),

        behavioral_findings=(
            json.loads(analysis.behavioral_findings)
            if analysis.behavioral_findings
            else []
        ),

        threat_intel_info=(
            json.loads(analysis.threat_intel_info)
            if analysis.threat_intel_info
            else {
                "enabled": False,
                "providers": {},
                "results": [],
            }
        ),

        mitre_info=(
            json.loads(analysis.mitre_info)
            if analysis.mitre_info
            else []
        ),

        validation_warnings=(
            json.loads(analysis.validation_warnings)
            if analysis.validation_warnings
            else []
        ),

        string_info=(
            json.loads(analysis.string_info)
            if analysis.string_info
            else None
        ),

        entropy_info=(
            json.loads(analysis.entropy_info)
            if analysis.entropy_info
            else None
        ),

        ai_explanation=analysis.ai_explanation
    )


# ---------------------------------------------------------
# AI analysis chat
# ---------------------------------------------------------

@router.post(
    "/analysis/chat",
    response_model=ChatResponse,
    dependencies=[Depends(require_api_key)]
)
def chat(
    request: ChatRequest,
    db=Depends(get_db),
):
    event = analysis_service.get_analysis_for_chat(
        request.filename,
        db,
    )

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Analysis not found. Upload the file first."
        )

    answer = ai_service.chat(
        event,
        request.question
    )

    return ChatResponse(
        answer=answer
    )
