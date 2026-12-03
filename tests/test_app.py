"""
Phase 0 smoke tests for application initialization.

Validates that the application can initialize and that configuration
is properly loaded.
"""

import pytest
from pathlib import Path
from config import settings


class TestApplicationStructure:
    """Test basic application structure and configuration."""

    def test_project_root_exists(self):
        """Verify project root path is correctly identified."""
        assert settings.PROJECT_ROOT.exists()
        assert settings.PROJECT_ROOT.is_dir()

    def test_app_title_configured(self):
        """Verify application title is configured."""
        assert settings.APP_TITLE == "Cybersecurity Awareness & Threat Intelligence Dashboard"

    def test_app_version_set(self):
        """Verify application version is set."""
        assert settings.APP_VERSION == "0.1.0"

    def test_config_directories_defined(self):
        """Verify all required configuration directories are defined."""
        required_dirs = [
            settings.CONFIG_DIR,
            settings.DATA_DIR,
            settings.DATABASE_DIR,
            settings.TESTS_DIR,
            settings.DOCS_DIR,
        ]
        for dir_path in required_dirs:
            assert isinstance(dir_path, Path)

    def test_debug_mode_enabled(self):
        """Verify debug mode is enabled for development."""
        assert settings.DEBUG is True

    def test_streamlit_configuration(self):
        """Verify Streamlit configuration is set."""
        assert settings.STREAMLIT_LAYOUT == "wide"
        assert settings.STREAMLIT_PAGE_TITLE == settings.APP_TITLE


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
