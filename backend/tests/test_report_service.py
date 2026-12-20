from types import SimpleNamespace

from reportlab.lib.styles import getSampleStyleSheet

from app.services.report_service import ReportService


def test_ioc_section_includes_hashes_and_indicators():
    service = ReportService()
    story = []
    styles = getSampleStyleSheet()

    event = SimpleNamespace(
        string_info={
            "file_hashes": {
                "md5": "a" * 32,
                "sha1": "b" * 40,
                "sha256": "c" * 64,
            },
            "iocs": [
                {"type": "url", "value": "https://example.test/file"},
                {"type": "ip", "value": "8.8.8.8"},
                {"type": "domain", "value": "example.test"},
            ],
        }
    )

    service.add_ioc_section(story, styles, event)
    content = " ".join(item.text for item in story)

    assert "IOC Extraction" in content
    assert "MD5" in content
    assert "SHA1" in content
    assert "SHA256" in content
    assert "https://example.test/file" in content
    assert "8.8.8.8" in content
    assert "example.test" in content
    assert "unverified investigation leads" in content


def test_ioc_section_handles_missing_indicators():
    service = ReportService()
    story = []
    styles = getSampleStyleSheet()

    event = SimpleNamespace(string_info={})

    service.add_ioc_section(story, styles, event)
    content = " ".join(item.text for item in story)

    assert "No structured IOCs extracted." in content
    assert "IOC Extraction" in content


def test_threat_intel_section_includes_provider_results():
    service = ReportService()
    story = []
    styles = getSampleStyleSheet()

    event = SimpleNamespace(
        threat_intel_info={
            "enabled": True,
            "providers": {
                "AbuseIPDB": "configured",
                "URLhaus": "configured",
            },
            "results": [
                {
                    "provider": "AbuseIPDB",
                    "indicator_type": "ip",
                    "indicator": "8.8.8.8",
                    "abuse_confidence_score": 85,
                    "total_reports": 42,
                },
                {
                    "provider": "URLhaus",
                    "indicator_type": "url",
                    "indicator": "https://example.com/payload",
                    "query_status": "ok",
                    "url_status": "online",
                },
            ],
        }
    )

    service.add_threat_intel_section(story, styles, event)
    content = " ".join(item.text for item in story)

    assert "Threat Intelligence" in content
    assert "AbuseIPDB" in content
    assert "8.8.8.8" in content
    assert "85" in content
    assert "42" in content
    assert "URLhaus" in content
    assert "https://example.com/payload" in content
    assert "online" in content
    assert "external provider data" in content.lower()
