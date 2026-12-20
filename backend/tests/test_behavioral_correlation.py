from types import SimpleNamespace

import pytest

from app.services.behavioral_correlation_service import (
    BehavioralCorrelationService,
)


@pytest.fixture
def service():
    return BehavioralCorrelationService()


def make_event(**kwargs):
    defaults = {
        "pe_info": None,
        "string_info": None,
        "yara_info": None,
        "mitre_info": None,
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


def test_no_evidence_returns_no_findings(service):
    result = service.get_summary(make_event())

    assert result["findings"] == []
    assert result["total"] == 0


def test_single_source_does_not_create_finding(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx"],
                }
            ]
        }
    )

    result = service.get_summary(event)

    assert result["findings"] == []


def test_process_injection_correlates_pe_and_strings(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx"],
                }
            ]
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "process_injection",
                    "indicators": ["WriteProcessMemory"],
                }
            ]
        },
    )

    result = service.get_summary(event)

    finding = result["findings"][0]

    assert finding["category"] == "process_injection"
    assert finding["confidence"] == "Medium"
    assert finding["sources"] == ["pe", "strings"]
    assert "VirtualAllocEx" in finding["indicators"]
    assert "WriteProcessMemory" in finding["indicators"]


def test_yara_adds_third_evidence_source(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx"],
                }
            ]
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "process_injection",
                    "indicators": ["WriteProcessMemory"],
                }
            ]
        },
        yara_info={
            "matches": [
                {
                    "rule": "Windows_Process_Injection_APIs",
                    "meta": {
                        "category": "process_injection",
                        "severity": "high",
                    },
                }
            ]
        },
    )

    result = service.get_summary(event)

    finding = result["findings"][0]

    assert finding["confidence"] == "High"
    assert finding["sources"] == ["pe", "strings", "yara"]


def test_persistence_correlates_pe_and_string_evidence(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "persistence",
                    "apis": ["RegSetValueExA"],
                }
            ]
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "persistence",
                    "indicators": ["schtasks"],
                }
            ],
            "registry_paths": [
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            ],
        },
    )

    result = service.get_summary(event)

    finding = next(
        item for item in result["findings"]
        if item["category"] == "persistence"
    )

    assert finding["confidence"] == "Medium"
    assert finding["sources"] == ["pe", "strings"]
    assert "schtasks" in finding["indicators"]


def test_network_requires_multiple_sources(service):
    event = make_event(
        string_info={
            "urls": ["https://example.com/payload"],
        }
    )

    result = service.get_summary(event)

    assert result["findings"] == []


def test_network_correlates_pe_and_network_indicators(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "network_communication",
                    "apis": ["InternetOpenA"],
                }
            ]
        },
        string_info={
            "urls": ["https://example.com/payload"],
            "ip_addresses": ["192.0.2.10"],
        },
    )

    result = service.get_summary(event)

    finding = next(
        item for item in result["findings"]
        if item["category"] == "network_communication"
    )

    assert finding["sources"] == ["pe", "strings"]
    assert "https://example.com/payload" in finding["indicators"]


def test_packer_and_evasion_strings_correlate(service):
    event = make_event(
        pe_info={
            "packer": {
                "detected": True,
                "reasons": ["UPX section names"],
            }
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "evasion",
                    "indicators": ["IsDebuggerPresent"],
                }
            ]
        },
    )

    result = service.get_summary(event)

    finding = next(
        item for item in result["findings"]
        if item["category"] == "evasion"
    )

    assert finding["confidence"] == "Medium"
    assert "UPX section names" in finding["indicators"]


def test_malformed_evidence_does_not_crash(service):
    event = make_event(
        pe_info={"api_categories": [None, "invalid"]},
        string_info={
            "suspicious_findings": [None, "invalid"],
            "urls": [None, 123],
            "registry_paths": [None, 123],
        },
        yara_info={"matches": [None, "invalid"]},
        mitre_info=[None, "invalid"],
    )

    result = service.get_summary(event)

    assert result["findings"] == []
    assert result["total"] == 0


def test_duplicate_indicators_are_removed(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx", "VirtualAllocEx"],
                }
            ]
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "process_injection",
                    "indicators": ["VirtualAllocEx"],
                }
            ]
        },
    )

    result = service.get_summary(event)

    finding = result["findings"][0]

    assert finding["indicators"].count("VirtualAllocEx") == 1


def test_structured_iocs_are_used_in_network_correlation(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "network_communication",
                    "apis": ["InternetOpenUrlA"],
                }
            ]
        },
        string_info={
            "iocs": [
                {"type": "url", "value": "https://example.test/payload"},
                {"type": "ip", "value": "8.8.8.8"},
                {"type": "domain", "value": "example.test"},
                {"type": "sha256", "value": "a" * 64},
            ]
        },
    )

    result = service.get_summary(event)

    finding = next(
        item for item in result["findings"]
        if item["category"] == "network_communication"
    )

    assert finding["sources"] == ["pe", "strings"]
    assert "https://example.test/payload" in finding["indicators"]
    assert "8.8.8.8" in finding["indicators"]
    assert "example.test" in finding["indicators"]
    assert "a" * 64 not in finding["indicators"]


@pytest.mark.parametrize(
    ("technique_id", "name", "expected_category"),
    [
        ("T1055", "Process Injection", "process_injection"),
        ("T1059", "Command and Scripting Interpreter", "execution"),
        ("T1547.001", "Registry Run Keys / Startup Folder", "persistence"),
        ("T1053.005", "Scheduled Task", "persistence"),
        ("T1543.003", "Windows Service", "persistence"),
        ("T1003.001", "LSASS Memory", "credential_access"),
    ],
)
def test_mitre_technique_ids_map_to_behavior_categories(
    service, technique_id, name, expected_category
):
    result = service.get_mitre_evidence([
        {"technique": technique_id, "name": name}
    ])

    assert expected_category in result


def test_mitre_does_not_count_as_independent_evidence(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx"],
                }
            ]
        },
        mitre_info=[
            {
                "technique": "T1055",
                "name": "Process Injection",
            }
        ],
    )

    result = service.get_summary(event)

    assert result["findings"] == []


def test_mitre_enriches_finding_without_increasing_confidence(service):
    event = make_event(
        pe_info={
            "api_categories": [
                {
                    "category": "process_injection",
                    "apis": ["VirtualAllocEx"],
                }
            ]
        },
        string_info={
            "suspicious_findings": [
                {
                    "category": "process_injection",
                    "indicators": ["WriteProcessMemory"],
                }
            ]
        },
        mitre_info=[
            {
                "technique": "T1055",
                "name": "Process Injection",
            }
        ],
    )

    result = service.get_summary(event)
    finding = result["findings"][0]

    assert finding["confidence"] == "Medium"
    assert finding["sources"] == ["pe", "strings"]
    assert "T1055: Process Injection" in finding["indicators"]
