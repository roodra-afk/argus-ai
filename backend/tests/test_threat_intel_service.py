from unittest.mock import Mock

from app.services.threat_intel_service import ThreatIntelService


def test_enrichment_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ENABLE_THREAT_INTEL", raising=False)

    service = ThreatIntelService()
    result = service.enrich({
        "iocs": [
            {"type": "ip", "value": "8.8.8.8"}
        ]
    })

    assert result["enabled"] is False
    assert result["results"] == []


def test_private_ip_is_not_queried(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_ip = Mock()

    result = service.enrich({
        "iocs": [
            {"type": "ip", "value": "192.168.1.10"}
        ]
    })

    service.lookup_ip.assert_not_called()
    assert result["results"] == []


def test_public_ip_is_enriched(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_ip = Mock(return_value={
        "provider": "AbuseIPDB",
        "indicator_type": "ip",
        "indicator": "8.8.8.8",
        "abuse_confidence_score": 75,
    })

    result = service.enrich({
        "iocs": [
            {"type": "ip", "value": "8.8.8.8"}
        ]
    })

    service.lookup_ip.assert_called_once_with("8.8.8.8")
    assert len(result["results"]) == 1
    assert result["results"][0]["abuse_confidence_score"] == 75


def test_private_domain_is_not_queried(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_urlhaus_host = Mock()

    result = service.enrich({
        "iocs": [
            {"type": "domain", "value": "printer.local"}
        ]
    })

    service.lookup_urlhaus_host.assert_not_called()
    assert result["results"] == []


def test_urlhaus_url_lookup(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_urlhaus_url = Mock(return_value={
        "provider": "URLhaus",
        "indicator_type": "url",
        "indicator": "https://example.com/sample",
        "query_status": "ok",
    })

    result = service.enrich({
        "iocs": [
            {
                "type": "url",
                "value": "https://example.com/sample",
            }
        ]
    })

    service.lookup_urlhaus_url.assert_called_once()
    assert result["results"][0]["provider"] == "URLhaus"


def test_invalid_url_is_not_queried(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_urlhaus_url = Mock()

    result = service.enrich({
        "iocs": [
            {"type": "url", "value": "file:///etc/passwd"}
        ]
    })

    service.lookup_urlhaus_url.assert_not_called()
    assert result["results"] == []


def test_provider_failure_returns_no_match(monkeypatch):
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    service = ThreatIntelService()
    service.lookup_ip = Mock(return_value=None)

    result = service.enrich({
        "iocs": [
            {"type": "ip", "value": "8.8.8.8"}
        ]
    })

    assert result["results"] == []
    assert result["enabled"] is True
