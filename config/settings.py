"""
Application configuration and settings.

This module provides centralized configuration management for the
Cybersecurity Awareness & Threat Intelligence Dashboard.
"""

from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_DIR = PROJECT_ROOT / "database"
TESTS_DIR = PROJECT_ROOT / "tests"
DOCS_DIR = PROJECT_ROOT / "docs"

# Data directories
SYNTHETIC_DATA_DIR = DATA_DIR / "synthetic"
PROCESSED_DATA_DIR = DATA_DIR / "processed"

# Application settings
APP_TITLE = "Cybersecurity Awareness & Threat Intelligence Dashboard"
APP_VERSION = "0.1.0"
APP_STATUS = "In Development (Phase 0)"

# Environment
DEBUG = True

# Streamlit configuration
STREAMLIT_PAGE_TITLE = APP_TITLE
STREAMLIT_LAYOUT = "wide"

__all__ = [
    "PROJECT_ROOT",
    "CONFIG_DIR",
    "DATA_DIR",
    "DATABASE_DIR",
    "TESTS_DIR",
    "DOCS_DIR",
    "SYNTHETIC_DATA_DIR",
    "PROCESSED_DATA_DIR",
    "APP_TITLE",
    "APP_VERSION",
    "APP_STATUS",
    "DEBUG",
    "STREAMLIT_PAGE_TITLE",
    "STREAMLIT_LAYOUT",
]
