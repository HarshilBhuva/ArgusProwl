"""Validated metadata used before a plugin is allowed to register services."""
from dataclasses import dataclass, field

from app.plugins.exceptions import PluginValidationError


@dataclass(frozen=True, slots=True)
class PluginManifest:
    name: str
    version: str
    author: str
    description: str
    dependencies: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        for field_name in ("name", "version", "author", "description"):
            if not getattr(self, field_name).strip():
                raise PluginValidationError(f"Plugin manifest {field_name} must not be empty.")
