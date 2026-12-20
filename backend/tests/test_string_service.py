from io import BytesIO
from types import SimpleNamespace

from app.services.string_service import StringService


def make_file(data):
    return SimpleNamespace(file=BytesIO(data))


def test_extract_strings():
    service = StringService()
    file = make_file(b"\x00Hello World\x00Some printable text\x00")

    result = service.extract_strings(file)

    assert "Hello World" in result
    assert "Some printable text" in result


def test_extract_strings_resets_file_pointer():
    service = StringService()
    file = make_file(b"Printable test content")

    service.extract_strings(file)

    assert file.file.tell() == 0


def test_extract_urls():
    service = StringService()

    result = service.extract_urls([
        "Visit https://example.com/test and http://test.org"
    ])

    assert "https://example.com/test" in result
    assert "http://test.org" in result


def test_extract_ip_addresses():
    service = StringService()

    result = service.extract_ip_addresses([
        "Connect to 192.168.1.10 and 8.8.8.8",
        "Invalid address 999.999.999.999"
    ])

    assert result == ["192.168.1.10", "8.8.8.8"]


def test_extract_domains():
    service = StringService()

    result = service.extract_domains([
        "Visit malware-test.example.org and test.example.com"
    ])

    assert "malware-test.example.org" in result
    assert "test.example.com" in result


def test_extract_registry_paths():
    service = StringService()

    result = service.extract_registry_paths([
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
    ])

    assert len(result) == 1
    assert result[0].startswith("HKLM\\")


def test_detect_suspicious_strings():
    service = StringService()

    result = service.detect_suspicious_strings([
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
    ])

    categories = [item["category"] for item in result]

    assert "process_injection" in categories


def test_detect_suspicious_strings_case_insensitive():
    service = StringService()

    result = service.detect_suspicious_strings([
        "POWERSHELL.EXE"
    ])

    assert any(
        "execution" == item["category"]
        for item in result
    )


def test_get_summary():
    service = StringService()

    file = make_file(
        b"Visit https://example.com "
        b"192.168.1.10 "
        b"VirtualAllocEx "
        b"HKLM\\Software\\Microsoft\\Windows\\Run"
    )

    result = service.get_summary(file)

    assert "urls" in result
    assert "ip_addresses" in result
    assert "domains" in result
    assert "registry_paths" in result
    assert "suspicious_findings" in result
    assert result["strings_count"] > 0
