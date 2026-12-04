import pefile

from app.core.signatures import FILE_SIGNATURES


MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50 MB


class UploadValidationError(Exception):
    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class UploadValidationService:

    def validate(self, file):
        if not file.filename or not file.filename.strip():
            raise UploadValidationError(
                "A filename is required.",
                400
            )

        uploaded_file = file.file

        try:
            uploaded_file.seek(0, 2)
            file_size = uploaded_file.tell()
            uploaded_file.seek(0)
        except (OSError, ValueError):
            raise UploadValidationError(
                "Unable to determine uploaded file size.",
                400
            )

        if file_size == 0:
            raise UploadValidationError(
                "Empty files are not allowed.",
                400
            )

        if file_size > MAX_UPLOAD_SIZE:
            raise UploadValidationError(
                "File exceeds the maximum upload size of 50 MB.",
                413
            )

        header = uploaded_file.read(8)
        uploaded_file.seek(0)

        detected_type = "Unknown"

        for signature, file_type in FILE_SIGNATURES.items():
            if header.startswith(signature):
                detected_type = file_type
                break

        if detected_type == "Unknown":
            raise UploadValidationError(
                "Unsupported or unrecognized file type.",
                415
            )

        if detected_type == "Windows Executable":
            try:
                data = uploaded_file.read()
                pefile.PE(data=data)
            except Exception:
                raise UploadValidationError(
                    "Invalid or malformed Windows PE executable.",
                    400
                )
            finally:
                uploaded_file.seek(0)

        return detected_type, file_size


upload_validation_service = UploadValidationService()
