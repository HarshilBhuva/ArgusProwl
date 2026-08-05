"""Alerting package.

Provides alert delivery framework with pluggable providers for
dispatching security alerts to various destinations.
"""

from app.alerting.alert_manager import AlertManager

__all__ = ["AlertManager"]