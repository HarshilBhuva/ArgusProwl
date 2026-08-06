"""Configuration validator.

Validates configuration dictionaries against constraints and type rules.
"""

from typing import Any, ClassVar

from app.exceptions.exceptions import ValidationError
from app.utils.validation_helpers import is_non_empty_string


class ConfigValidator:
    """Validates raw configuration dictionaries before instantiation of models."""

    VALID_LOG_LEVELS: ClassVar[set[str]] = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
    VALID_STORAGE_BACKENDS: ClassVar[set[str]] = {"sqlite", "memory", "postgresql", "redis", "clickhouse", "filesystem"}

    def validate(self, config: dict[str, Any]) -> None:
        """Validate a configuration dictionary.

        Args:
            config: Configuration dictionary to check.

        Raises:
            ValidationError: If any validation check fails.
        """
        if not isinstance(config, dict):
            raise ValidationError("Configuration must be a dictionary.")

        self._validate_app_section(config)
        self._validate_logging_section(config.get("logging"))
        self._validate_storage_section(config.get("storage"))
        self._validate_events_section(config.get("events"))

    def _validate_app_section(self, config: dict[str, Any]) -> None:
        app_name = config.get("app_name")
        if not is_non_empty_string(app_name):
            raise ValidationError(
                "app_name must be a non-empty string.",
                details={"app_name": app_name},
            )

        if not isinstance(config.get("debug", False), bool):
            raise ValidationError(
                "debug must be a boolean.",
                details={"debug": config.get("debug")},
            )

        env = config.get("environment")
        if not is_non_empty_string(env):
            raise ValidationError(
                "environment must be a non-empty string.",
                details={"environment": env},
            )

    def _validate_logging_section(self, logging_cfg: Any) -> None:
        if not isinstance(logging_cfg, dict):
            raise ValidationError("logging section must be a dictionary.")

        level = logging_cfg.get("level")
        if not isinstance(level, str) or level.upper() not in self.VALID_LOG_LEVELS:
            raise ValidationError(
                f"Invalid log level '{level}'. Valid levels: {sorted(self.VALID_LOG_LEVELS)}",
                details={"level": level},
            )

        for bool_key in ("console_enabled", "file_enabled", "json_enabled", "colored_console"):
            val = logging_cfg.get(bool_key)
            if not isinstance(val, bool):
                raise ValidationError(
                    f"logging.{bool_key} must be a boolean.",
                    details={bool_key: val},
                )

        max_bytes = logging_cfg.get("max_bytes")
        if not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValidationError(
                "logging.max_bytes must be a positive integer.",
                details={"max_bytes": max_bytes},
            )

        backup_count = logging_cfg.get("backup_count")
        if not isinstance(backup_count, int) or backup_count < 0:
            raise ValidationError(
                "logging.backup_count must be a non-negative integer.",
                details={"backup_count": backup_count},
            )

    def _validate_storage_section(self, storage_cfg: Any) -> None:
        if not isinstance(storage_cfg, dict):
            raise ValidationError("storage section must be a dictionary.")

        backend = storage_cfg.get("backend")
        if not isinstance(backend, str) or backend.lower() not in self.VALID_STORAGE_BACKENDS:
            raise ValidationError(
                f"Invalid storage backend '{backend}'. Valid backends: {sorted(self.VALID_STORAGE_BACKENDS)}",
                details={"backend": backend},
            )

        base_path = storage_cfg.get("base_path")
        if not is_non_empty_string(base_path):
            raise ValidationError(
                "storage.base_path must be a non-empty string.",
                details={"base_path": base_path},
            )
        if backend.lower() == "sqlite" and not is_non_empty_string(storage_cfg.get("database_path")):
            raise ValidationError("storage.database_path must be a non-empty string for sqlite.")

    def _validate_events_section(self, events_cfg: Any) -> None:
        if not isinstance(events_cfg, dict):
            raise ValidationError("events section must be a dictionary.")

        queue_size = events_cfg.get("queue_size")
        if not isinstance(queue_size, int) or queue_size <= 0:
            raise ValidationError(
                "events.queue_size must be a positive integer.",
                details={"queue_size": queue_size},
            )

        async_dispatch = events_cfg.get("async_dispatch")
        if not isinstance(async_dispatch, bool):
            raise ValidationError(
                "events.async_dispatch must be a boolean.",
                details={"async_dispatch": async_dispatch},
            )
        if not isinstance(events_cfg.get("worker_count", 1), int) or events_cfg.get("worker_count", 1) <= 0:
            raise ValidationError("events.worker_count must be a positive integer.")
