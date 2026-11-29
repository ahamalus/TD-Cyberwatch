"""Classified processing errors. `code` values are stable and surfaced through the API."""


class ProcessingError(Exception):
    status = 422
    code = "processing_failed"

    def __init__(self, message: str, *, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.details = details or {}


class InvalidInput(ProcessingError):
    code = "invalid_input"


class UnsupportedFormat(ProcessingError):
    code = "unsupported_format"


class EngineUnavailable(ProcessingError):
    status = 503
    code = "engine_unavailable"


class EngineTimeout(ProcessingError):
    status = 504
    code = "engine_timeout"


class SecurityViolation(ProcessingError):
    status = 400
    code = "security_violation"


class NotConfigured(ProcessingError):
    status = 503
    code = "not_configured"
