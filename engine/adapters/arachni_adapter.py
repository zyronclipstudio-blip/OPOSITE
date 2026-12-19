"""Compatibility module: the archived Arachni tool is replaced by OWASP ZAP Full Scan."""

from .zap_full_scan_adapter import scan

__all__ = ["scan"]
