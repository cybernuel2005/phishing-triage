"""Deterministic folder-level .eml phishing triage package."""

from phishing_triage.parser import ParsedEmail, parse_eml_bytes
from phishing_triage.verdict import Verdict, evaluate_email

__all__ = ["ParsedEmail", "Verdict", "parse_eml_bytes", "evaluate_email"]
