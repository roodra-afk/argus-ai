import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.database import Base, get_db
from app.db.models import Analysis
from app.core.config import settings
from main import app



@pytest.fixture
def client(monkeypatch):
    # Keep existing API tests in local development mode.
    monkeypatch.setattr(settings, "api_key", "")
    monkeypatch.setattr(settings, "environment", "development")

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        test_client.db_session_factory = TestingSessionLocal
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()



@pytest.fixture
def sample_analysis():
    return {
        "filename": "sample.exe",
        "sha256": "a" * 64,
        "source": "upload",
        "file_size": 1024,
        "detected_type": "Windows Executable",
        "risk_score": 85,
        "verdict": "Malicious",
        "vt_detections": 5,
        "vt_total_engines": 70,
        "signed": False,
        "ai_explanation": "Test analysis explanation",
    }


def test_health_endpoint(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_reject_empty_upload(client):
    response = client.post(
        "/api/v1/analysis/upload",
        files={"file": ("empty.exe", b"", "application/octet-stream")},
    )

    assert response.status_code == 400


def test_reject_unknown_upload(client):
    response = client.post(
        "/api/v1/analysis/upload",
        files={"file": ("unknown.xyz", b"UNKNOWN DATA", "application/octet-stream")},
    )

    assert response.status_code == 415


def test_empty_analysis_history(client):
    response = client.get("/api/v1/analysis/history")

    assert response.status_code == 200
    assert response.json()["items"] == []
    assert response.json()["total"] == 0


def test_empty_analysis_stats(client):
    response = client.get("/api/v1/analysis/stats")

    assert response.status_code == 200
    assert response.json()["total"] == 0


def test_unknown_analysis_returns_404(client):
    response = client.get(f"/api/v1/analysis/{'a' * 64}")

    assert response.status_code == 404



def test_analysis_detail_returns_behavioral_findings(client):
    findings = [
        {
            "category": "process_injection",
            "name": "Process Injection",
            "severity": "high",
            "confidence": "Medium",
            "sources": ["pe", "strings"],
            "indicators": [
                "WriteProcessMemory",
                "CreateRemoteThread",
            ],
            "description": "Evidence suggests possible process injection.",
        }
    ]

    with client.db_session_factory() as db:
        analysis = Analysis(
            filename="sample.exe",
            sha256="b" * 64,
            source="upload",
            file_size=1024,
            detected_type="Windows Executable",
            risk_score=60,
            verdict="Malicious",
            behavioral_findings=__import__("json").dumps(findings),
        )
        db.add(analysis)
        db.commit()

    response = client.get(f"/api/v1/analysis/{'b' * 64}")

    assert response.status_code == 200
    assert response.json()["behavioral_findings"] == findings


def test_protected_endpoint_rejects_missing_api_key(client, monkeypatch):
    monkeypatch.setattr(settings, "api_key", "test-secret")

    response = client.get("/api/v1/analysis/history")

    assert response.status_code == 401


def test_protected_endpoint_rejects_invalid_api_key(client, monkeypatch):
    monkeypatch.setattr(settings, "api_key", "test-secret")

    response = client.get(
        "/api/v1/analysis/history",
        headers={"X-API-Key": "wrong-secret"},
    )

    assert response.status_code == 401


def test_protected_endpoint_accepts_valid_api_key(client, monkeypatch):
    monkeypatch.setattr(settings, "api_key", "test-secret")

    response = client.get(
        "/api/v1/analysis/history",
        headers={"X-API-Key": "test-secret"},
    )

    assert response.status_code == 200


def test_production_without_api_key_returns_503(client, monkeypatch):
    monkeypatch.setattr(settings, "api_key", "")
    monkeypatch.setattr(settings, "environment", "production")

    response = client.get("/api/v1/analysis/history")

    assert response.status_code == 503
