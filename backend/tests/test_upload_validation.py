from io import BytesIO
from types import SimpleNamespace

import pytest

from app.services.upload_validation_service import (
    upload_validation_service,
    UploadValidationError,
)


def make_file(filename, content):
    return SimpleNamespace(
        filename=filename,
        file=BytesIO(content),
    )


def test_reject_empty_file():
    file = make_file("empty.exe", b"")

    with pytest.raises(UploadValidationError) as exc:
        upload_validation_service.validate(file)

    assert exc.value.status_code == 400


def test_reject_unknown_file_type():
    file = make_file("unknown.xyz", b"UNKNOWN DATA")

    with pytest.raises(UploadValidationError) as exc:
        upload_validation_service.validate(file)

    assert exc.value.status_code == 415


def test_accept_png_signature():
    file = make_file(
        "image.png",
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 20,
    )

    detected_type, size = upload_validation_service.validate(file)

    assert detected_type == "PNG Image"
    assert size == 28


def test_accept_pdf_signature():
    file = make_file("document.pdf", b"%PDF-1.7 test content")

    detected_type, size = upload_validation_service.validate(file)

    assert detected_type == "PDF Document"
    assert size == len(b"%PDF-1.7 test content")


def test_reject_malformed_pe():
    file = make_file("malformed.exe", b"MZ" + b"\x00" * 100)

    with pytest.raises(UploadValidationError) as exc:
        upload_validation_service.validate(file)

    assert exc.value.status_code == 400


def test_file_pointer_resets_after_validation():
    file = make_file(
        "image.png",
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 20,
    )

    upload_validation_service.validate(file)

    assert file.file.tell() == 0
