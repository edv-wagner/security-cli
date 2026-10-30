from __future__ import annotations


class ServiceError(Exception):
    """Base class; the CLI maps these to exit code 2, the web API to 4xx."""


class NotFound(ServiceError):
    pass


class Conflict(ServiceError):
    pass


class Forbidden(ServiceError):
    """The caller may read but not do this (e.g. change secrets from a remote address)."""


class ReadOnly(ServiceError):
    """The web UI runs with read_only: writes are disabled."""


class BadRequest(ServiceError):
    pass


class ValidationFailed(ServiceError):
    def __init__(self, errors: list[dict[str, str]], message: str = "validation failed") -> None:
        super().__init__(message)
        self.errors = errors


class GateRejected(ServiceError):
    def __init__(self, target: str, reasons: list[str]) -> None:
        super().__init__(f"{target}: " + "; ".join(reasons))
        self.target = target
        self.reasons = reasons
