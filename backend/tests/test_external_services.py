from unittest.mock import Mock, patch

import requests

from app.services.virustotal_service import VirusTotalService
from app.services.ai_service import AIService


def test_virustotal_unconfigured():
    service = VirusTotalService()
    service.api_key = ""

    assert service.lookup_file("0" * 64) is None


def test_virustotal_handles_timeout():
    service = VirusTotalService()
    service.api_key = "test-key"

    with patch.object(
        service,
        "get",
        side_effect=requests.exceptions.Timeout,
    ):
        assert service.lookup_file("0" * 64) is None


def test_virustotal_handles_http_error():
    service = VirusTotalService()
    service.api_key = "test-key"

    response = Mock()
    response.status_code = 404

    with patch.object(service, "get", return_value=response):
        assert service.lookup_file("0" * 64) is None


def test_ai_without_api_key():
    service = AIService()
    service.api_key = ""
    service.client = None

    assert service.get_status()["status"] == "not_configured"
    assert service._generate_text("test") is None


def test_ai_handles_api_failure():
    service = AIService()
    service.client = Mock()
    service.client.models.generate_content.side_effect = Exception(
        "Simulated API failure"
    )

    with patch("app.services.ai_service.time.sleep"):
        result = service._generate_text("test prompt")

    assert result is None
    assert service.client.models.generate_content.call_count == 2
