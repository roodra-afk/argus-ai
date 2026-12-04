import pytest

from app.services.yara_service import YARAService


def test_status_without_rules(tmp_path):
    service = YARAService(tmp_path)

    status = service.get_status()

    assert status["status"] == "not_configured"
    assert status["rules_loaded"] is False


def test_scan_without_rules(tmp_path):
    service = YARAService(tmp_path)

    result = service.scan_bytes(b"MZsample")

    assert result["scanned"] is False
    assert result["matches"] == []


def test_reject_non_bytes_input(tmp_path):
    service = YARAService(tmp_path)

    result = service.scan_bytes("not bytes")

    assert result["scanned"] is False
    assert "bytes" in result["error"]


def test_reject_empty_input(tmp_path):
    service = YARAService(tmp_path)

    result = service.scan_bytes(b"")

    assert result["scanned"] is False
    assert "empty" in result["error"]


def test_detect_process_injection_rule():
    service = YARAService()

    result = service.scan_bytes(
        b"MZ" + b"VirtualAllocEx" + b"WriteProcessMemory"
    )

    assert result["scanned"] is True
    assert any(
        match["rule"] == "Windows_Process_Injection_APIs"
        for match in result["matches"]
    )


def test_detect_upx_marker_rule():
    service = YARAService()

    result = service.scan_bytes(b"MZ" + b"UPX!")

    assert result["scanned"] is True
    assert any(
        match["rule"] == "Windows_UPX_Packer_Marker"
        for match in result["matches"]
    )


def test_no_match_for_ordinary_data():
    service = YARAService()

    result = service.scan_bytes(b"MZ" + b"ordinary executable data")

    assert result["scanned"] is True
    assert result["match_count"] == 0
    assert result["matches"] == []


def test_invalid_rule_file(tmp_path):
    (tmp_path / "broken.yar").write_text(
        "this is not a valid YARA rule"
    )
    service = YARAService(tmp_path)

    assert service.load_rules() is False
    assert service.rules is None
    assert service.last_error is not None


def test_match_contains_string_evidence():
    service = YARAService()

    result = service.scan_bytes(
        b"MZ" + b"VirtualAllocEx" + b"WriteProcessMemory"
    )

    match = next(
        item for item in result["matches"]
        if item["rule"] == "Windows_Process_Injection_APIs"
    )

    assert match["meta"]["category"] == "process_injection"
    assert len(match["strings"]) >= 2
    assert all("identifier" in item for item in match["strings"])
    assert all("offset" in item for item in match["strings"])
