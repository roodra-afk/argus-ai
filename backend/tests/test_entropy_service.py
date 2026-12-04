from app.services.entropy_service import entropy_service


def test_empty_data_entropy():
    assert entropy_service.calculate_entropy(b"") == 0.0


def test_single_byte_entropy():
    assert entropy_service.calculate_entropy(b"\x00" * 100) == 0.0


def test_two_equally_frequent_bytes():
    data = b"\x00\x01" * 100
    assert entropy_service.calculate_entropy(data) == 1.0


def test_all_byte_values():
    data = bytes(range(256))
    assert entropy_service.calculate_entropy(data) == 8.0
