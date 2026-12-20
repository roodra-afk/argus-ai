from types import SimpleNamespace

import pytest

from app.services.mitre_service import MITREService


@pytest.fixture
def service():
    return MITREService()


def make_pe(*apis):
    imports = [
        SimpleNamespace(name=api)
        for api in apis
    ]
    return SimpleNamespace(
        DIRECTORY_ENTRY_IMPORT=[
            SimpleNamespace(imports=imports)
        ]
    )


def test_empty_pe_returns_no_techniques(service):
    assert service.get_summary(None) == []


def test_process_injection_requires_multiple_apis(service):
    one = service.get_summary(make_pe(b"VirtualAllocEx"))
    assert not any(item["technique"] == "T1055" for item in one)

    result = service.get_summary(
        make_pe(b"VirtualAllocEx", b"WriteProcessMemory")
    )

    finding = next(item for item in result if item["technique"] == "T1055")
    assert finding["confidence"] == "Low"
    assert finding["assessment"] == "Potential"
    assert len(finding["evidence"]) == 2


def test_process_injection_matching_is_case_insensitive(service):
    result = service.get_summary(
        make_pe(b"virtualallocex", b"createremotethread")
    )

    assert any(item["technique"] == "T1055" for item in result)


def test_command_interpreter_string_maps_to_t1059(service):
    result = service.get_summary(
        None,
        {"suspicious_findings": [
            {"indicators": ["powershell"]}
        ]},
    )

    finding = next(item for item in result if item["technique"] == "T1059")
    assert finding["evidence"] == ["powershell"]
    assert finding["tactics"] == ["Execution"]


@pytest.mark.parametrize(
    "registry_path",
    [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ],
)
def test_registry_run_keys_map_to_t1547(service, registry_path):
    result = service.get_summary(None, {"registry_paths": [registry_path]})

    assert any(item["technique"] == "T1547.001" for item in result)


def test_scheduled_task_string_maps_to_t1053(service):
    result = service.get_summary(
        None,
        {"suspicious_findings": [
            {"indicators": ["schtasks"]}
        ]},
    )

    assert any(item["technique"] == "T1053.005" for item in result)


def test_service_creation_api_maps_to_t1543(service):
    result = service.get_summary(make_pe(b"CreateServiceA"))

    finding = next(item for item in result if item["technique"] == "T1543.003")
    assert "CreateServiceA" in finding["evidence"]


def test_lsass_and_credential_indicator_map_to_t1003(service):
    result = service.get_summary(
        None,
        {"suspicious_findings": [
            {"indicators": ["mimikatz", "lsass.exe"]}
        ]},
    )

    assert any(item["technique"] == "T1003.001" for item in result)


def test_lsass_and_minidump_import_map_to_t1003(service):
    result = service.get_summary(
        make_pe(b"MiniDumpWriteDump"),
        {"suspicious_findings": [
            {"indicators": ["lsass.exe"]}
        ]},
    )

    finding = next(item for item in result if item["technique"] == "T1003.001")
    assert "MiniDumpWriteDump" in finding["evidence"]
    assert finding["confidence"] == "Medium"


def test_malformed_inputs_do_not_crash(service):
    result = service.get_summary(
        SimpleNamespace(DIRECTORY_ENTRY_IMPORT=[None, "invalid"]),
        {"suspicious_findings": [None, "invalid"], "registry_paths": [None]},
    )

    assert isinstance(result, list)


def test_legacy_call_without_string_info_remains_supported(service):
    assert service.get_summary(make_pe(b"VirtualAllocEx")) == []
