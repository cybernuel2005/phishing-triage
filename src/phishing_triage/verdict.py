"""Deterministic three-verdict phishing triage rubric."""

from dataclasses import dataclass
from typing import Literal

from phishing_triage.parser import ParsedEmail

VerdictLabel = Literal["phishing", "cannot tell", "clean"]

_FAIL_STATES = frozenset({"fail", "softfail", "permerror", "temperror"})


@dataclass(frozen=True)
class Verdict:
    """Deterministic triage verdict and the reasons that triggered it."""

    label: VerdictLabel
    reasons: tuple[str, ...]


def _is_lookalike_or_punycode(host: str, protected_domains: frozenset[str]) -> bool:
    if not host:
        return False
    if "xn--" in host:
        return True
    for protected in protected_domains:
        if host != protected and host.endswith(f".{protected}") is False and protected in host:
            return True
    return False


def evaluate_email(
    parsed: ParsedEmail,
    protected_domains: frozenset[str] = frozenset(),
) -> Verdict:
    """Evaluate a ParsedEmail against the deterministic v1 verdict rubric."""
    if not parsed.parseable:
        return Verdict(label="cannot tell", reasons=("unparseable message",))

    reasons: list[str] = []

    # 1. Trusted top-most Authentication-Results failure
    for mech, status in parsed.auth_mechanisms.items():
        if status in _FAIL_STATES:
            reasons.append(f"auth failure: {mech}={status}")

    # 2. Non-list From / Return-Path domain mismatch
    if (
        not parsed.is_mailing_list
        and parsed.from_domain
        and parsed.return_path_domain
        and parsed.from_domain != parsed.return_path_domain
    ):
        reasons.append(
            f"non-list domain mismatch: From={parsed.from_domain} vs Return-Path={parsed.return_path_domain}"
        )

    # 3. Lookalike or punycode sender/URL host against protected domains
    if _is_lookalike_or_punycode(parsed.from_domain, protected_domains):
        reasons.append(f"lookalike/punycode sender host: {parsed.from_domain}")
    for host in parsed.url_hosts:
        if _is_lookalike_or_punycode(host, protected_domains):
            reasons.append(f"lookalike/punycode URL host: {host}")

    if reasons:
        return Verdict(label="phishing", reasons=tuple(reasons))

    # Absence of auth header is never phishing evidence -> cannot tell
    if not parsed.top_auth_results:
        return Verdict(label="cannot tell", reasons=("no Authentication-Results header",))

    return Verdict(label="clean", reasons=("trusted Authentication-Results present with no phishing signals",))
