"""Tests for HealthService and Application."""
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).parent.parent))
from app.config.config_manager import ConfigManager
from app.core.application import Application
from app.models.system_status import HealthStatus
from app.services.health_service import HealthService

def test_health_service_unloaded():
    hs = HealthService()
    status = hs.check_health()
    assert status.status == HealthStatus.UNHEALTHY
    assert any(c.name == "config" and c.status == HealthStatus.UNHEALTHY for c in status.components)


def test_health_service_loaded(temp_dir: Path):
    cfg_file = temp_dir / "test_config.yaml"
    cfg_file.write_text("app_name: 'Test App'\n")
    ConfigManager.get_instance().load(cfg_file)

    hs = HealthService()
    status = hs.check_health()
    assert status.status in (HealthStatus.HEALTHY, HealthStatus.DEGRADED)
    assert len(status.components) >= 4


def test_application_lifecycle(temp_dir: Path):
    cfg_file = temp_dir / "app_config.yaml"
    cfg_file.write_text("app_name: 'Test App'\n")

    app_instance = Application(config_path=cfg_file)
    assert app_instance.is_running is False

    app_instance.startup()
    assert app_instance.is_running is True
    assert app_instance.config.app_name == "Test App"

    health = app_instance.health_check()
    assert health.status == HealthStatus.HEALTHY

    app_instance.shutdown()
    assert app_instance.is_running is False
