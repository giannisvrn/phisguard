"""Domain exceptions mapped to HTTP responses in `app.main`."""

from __future__ import annotations


class PhishGuardError(Exception):
    status_code = 400
    code = "error"

    def __init__(self, message: str, *, detail: str | None = None):
        super().__init__(message)
        self.message = message
        self.detail = detail


class NotFoundError(PhishGuardError):
    status_code = 404
    code = "not_found"


class PermissionDeniedError(PhishGuardError):
    status_code = 403
    code = "forbidden"


class AuthenticationError(PhishGuardError):
    status_code = 401
    code = "unauthenticated"


class ValidationError(PhishGuardError):
    status_code = 422
    code = "validation_error"


class ConflictError(PhishGuardError):
    status_code = 409
    code = "conflict"


class UploadRejectedError(PhishGuardError):
    status_code = 400
    code = "upload_rejected"


class ProviderUnavailableError(PhishGuardError):
    status_code = 503
    code = "provider_unavailable"
