"""Erreurs métier d'ARGUS. Chaque classe porte le code de sortie de la CLI."""


class ArgusError(Exception):
    exit_code = 1


class ValidationError(ArgusError):
    exit_code = 2


class PermissionDenied(ArgusError):
    exit_code = 3


class NotFound(ArgusError):
    exit_code = 4


class IntegrityFailure(ArgusError):
    """Une empreinte, le journal ou un sceau ne correspond plus."""

    exit_code = 5


class NotInitialized(ArgusError):
    exit_code = 6
