"""Black-box revocation audit against an external target via an adapter."""
from .detector import CanaryDetector
from .runner import AuditConfig, BlackBoxAudit
from .scenario import Scenario, build_scenario
from .verdict import VERDICTS, Probe, decide

__all__ = [n for n in dir() if not n.startswith("_")]
