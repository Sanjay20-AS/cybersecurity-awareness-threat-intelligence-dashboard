"""
SOC investigation and correlation engine.

Provides correlation, detection, alert generation, and incident investigation
workflows for security analysts.
"""

from soc.correlation import CorrelationEngine, CorrelationResult
from soc.detection import DetectionEngine, DetectionRule, DetectionResult
from soc.alert_manager import AlertManager
from soc.investigation import InvestigationManager, InvestigationContext
from soc.mitre_mapper import MitreMapper, MitreMapping, MitreTechnique

__all__ = [
    "CorrelationEngine",
    "CorrelationResult",
    "DetectionEngine",
    "DetectionRule",
    "DetectionResult",
    "AlertManager",
    "InvestigationManager",
    "InvestigationContext",
    "MitreMapper",
    "MitreMapping",
    "MitreTechnique",
]
