
from types import SimpleNamespace

from app.services.pe_service import pe_service


def make_section(name, entropy=5.0, characteristics=0x60000000):
    return SimpleNamespace(
        Name=name,
        Characteristics=characteristics,
        Misc_VirtualSize=1000,
        SizeOfRawData=1000,
        get_entropy=lambda: entropy,
    )


def test_section_name_decoding():
    section = make_section(b".UPX0\x00\x00\x00")

    assert pe_service.get_section_name(section) == ".UPX0"


def test_malformed_name_decoding():
    decoded = pe_service.decode_name(b"test\xff")

    assert "\ufffd" in decoded


def test_upx_packer_detection():
    pe = SimpleNamespace(
        sections=[make_section(b".UPX0\x00\x00\x00")],
        DIRECTORY_ENTRY_IMPORT=[],
    )

    result = pe_service.detect_packer(pe)

    assert result["detected"] is True
    assert any("UPX" in reason for reason in result["reasons"])


def test_small_import_table_does_not_trigger_packer_detection():
    pe = SimpleNamespace(
        sections=[make_section(b".text\x00\x00\x00")],
        DIRECTORY_ENTRY_IMPORT=[],
    )

    result = pe_service.detect_packer(pe)

    assert result["detected"] is False
    assert result["import_count"] == 0


def test_ordinal_import_handling():
    ordinal_import = SimpleNamespace(name=None, ordinal=123)

    import_entry = SimpleNamespace(
        dll=b"KERNEL32.dll",
        imports=[ordinal_import],
    )

    pe = SimpleNamespace(
        DIRECTORY_ENTRY_IMPORT=[import_entry],
    )

    assert pe_service.get_imported_dlls(pe) == ["KERNEL32.dll"]
    assert pe_service.get_imported_apis(pe) == ["ordinal_123"]


def test_section_permissions():
    section = make_section(
        b".text\x00\x00\x00",
        characteristics=0xE0000000,
    )

    permissions = pe_service.get_permissions(section)

    assert permissions == {
        "read": True,
        "write": True,
        "execute": True,
    }


def test_import_classification():
    imports = [
        SimpleNamespace(name=b"WriteProcessMemory", ordinal=None),
        SimpleNamespace(name=b"CreateRemoteThread", ordinal=None),
        SimpleNamespace(name=b"LoadLibraryA", ordinal=None),
    ]

    pe = SimpleNamespace(
        DIRECTORY_ENTRY_IMPORT=[
            SimpleNamespace(
                dll=b"KERNEL32.dll",
                imports=imports
            )
        ]
    )

    result = pe_service.get_import_classifications(pe)

    categories = {
        item["category"]: item["apis"]
        for item in result
    }

    assert "process_injection" in categories
    assert "dynamic_loading" in categories
    assert "WriteProcessMemory" in categories["process_injection"]
    assert "LoadLibraryA" in categories["dynamic_loading"]


def test_import_classification_without_imports():
    pe = SimpleNamespace(DIRECTORY_ENTRY_IMPORT=[])

    result = pe_service.get_import_classifications(pe)

    assert result == []
