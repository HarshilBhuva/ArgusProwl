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
        self._validate_reliability_section(config.get("reliability", {}))
        self._validate_sysmon_section(config.get("sysmon", {}))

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

    def _validate_reliability_section(self, reliability: Any) -> None:
        if not isinstance(reliability, dict):
            raise ValidationError("reliability section must be a dictionary.")
        buffer = reliability.get("buffer", {})
        retry = reliability.get("retry", {})
        dead_letter = reliability.get("dead_letter", {})
        deduplication = reliability.get("deduplication", {})
        if not isinstance(buffer, dict) or not isinstance(buffer.get("max_size", 1000), int) or buffer.get("max_size", 1000) <= 0:
            raise ValidationError("reliability.buffer.max_size must be a positive integer.")
        if buffer.get("overflow_policy", "drop_newest") not in {"block", "drop_newest", "drop_oldest"}:
            raise ValidationError("reliability.buffer.overflow_policy is invalid.")
        if not isinstance(retry, dict) or not isinstance(retry.get("max_attempts", 3), int) or retry.get("max_attempts", 3) < 1:
            raise ValidationError("reliability.retry.max_attempts must be a positive integer.")
        if not all(isinstance(retry.get(key, default), (int, float)) and retry.get(key, default) >= 0 for key, default in (("initial_delay", .1), ("max_delay", 5.0))):
            raise ValidationError("reliability retry delays must be non-negative numbers.")
        if retry.get("max_delay", 5.0) < retry.get("initial_delay", .1) or not isinstance(retry.get("jitter", False), bool):
            raise ValidationError("reliability retry configuration is invalid.")
        if not isinstance(dead_letter, dict) or not isinstance(dead_letter.get("max_size", 1000), int) or dead_letter.get("max_size", 1000) <= 0 or not isinstance(dead_letter.get("enabled", True), bool):
            raise ValidationError("reliability.dead_letter configuration is invalid.")
        if not isinstance(deduplication, dict) or not isinstance(deduplication.get("enabled", True), bool) or not isinstance(deduplication.get("max_fingerprints", 10000), int) or deduplication.get("max_fingerprints", 10000) <= 0 or not isinstance(deduplication.get("default_cooldown", 300.0), (int, float)) or deduplication.get("default_cooldown", 300.0) < 0:
            raise ValidationError("reliability.deduplication configuration is invalid.")

    def _validate_sysmon_section(self, sysmon: Any) -> None:
        allowed = {1, 3, 7, 8, 10, 11, 12, 13, 14, 22}
        if not isinstance(sysmon, dict) or not isinstance(sysmon.get("enabled", False), bool):
            raise ValidationError("sysmon.enabled must be a boolean.")
        if not is_non_empty_string(sysmon.get("channel", "")) or not is_non_empty_string(sysmon.get("bookmark_path", "")):
            raise ValidationError("sysmon channel and bookmark_path must be non-empty strings.")
        if not isinstance(sysmon.get("batch_size", 100), int) or sysmon.get("batch_size", 100) <= 0:
            raise ValidationError("sysmon.batch_size must be a positive integer.")
        if not isinstance(sysmon.get("polling_interval", 1.0), (int, float)) or sysmon.get("polling_interval", 1.0) <= 0:
            raise ValidationError("sysmon.polling_interval must be positive.")
        ids = sysmon.get("supported_event_ids", [])
        if not isinstance(ids, list) or not ids or any(not isinstance(event_id, int) or event_id not in allowed for event_id in ids):
            raise ValidationError("sysmon.supported_event_ids contains unsupported IDs.")
