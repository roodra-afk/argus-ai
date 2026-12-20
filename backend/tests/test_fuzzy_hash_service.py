import tlsh

from app.services.fuzzy_hash_service import FuzzyHashService


def test_generate_returns_none_for_non_bytes():
    service = FuzzyHashService()

    assert service.generate("not bytes") is None


def test_generate_returns_none_for_empty_data():
    service = FuzzyHashService()

    assert service.generate(b"") is None


def test_generate_returns_none_for_small_data():
    service = FuzzyHashService()

    assert service.generate(b"small") is None


def test_generate_returns_valid_hash():
    service = FuzzyHashService()
    data = b"This is a test sample for TLSH hashing. " * 100

    result = service.generate(data)

    assert result is not None
    assert result.startswith("T")
    assert result != "TNULL"


def test_compare_identical_hashes_returns_zero():
    service = FuzzyHashService()
    data = b"This is a test sample for TLSH hashing. " * 100

    fuzzy_hash = service.generate(data)

    assert service.compare(fuzzy_hash, fuzzy_hash) == 0


def test_compare_returns_none_for_missing_hash():
    service = FuzzyHashService()

    assert service.compare(None, None) is None


def test_compare_returns_none_for_invalid_hash():
    service = FuzzyHashService()

    assert service.compare("invalid", "invalid") is None
