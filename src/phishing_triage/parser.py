"""Parse raw .eml bytes into structured header and body fields."""

from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import re

_AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.IGNORECASE)
_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.-]+)", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedEmail:
    """Structured fields extracted from a single raw .eml message."""

    parseable: bool
    from_address: str
    from_domain: str
    return_path_address: str
    return_path_domain: str
    is_mailing_list: bool
    top_auth_results: str | None
    auth_mechanisms: dict[str, str]
    date_raw: str | None
    subject: str
    url_hosts: tuple[str, ...]


def _extract_domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower()


def _parse_auth_mechanisms(header_value: str | None) -> dict[str, str]:
    if not header_value:
        return {}
    return {
        match.group(1).lower(): match.group(2).lower()
        for match in _AUTH_RESULT_RE.finditer(header_value)
    }


def _extract_body_text(msg: object) -> str:
    parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    parts.append(part.get_content())
                except Exception:
                    continue
    else:
        try:
            content = msg.get_content()
            if isinstance(content, str):
                parts.append(content)
        except Exception:
            pass
    return "\n".join(parts)


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml bytes using stdlib BytesParser with default policy."""
    if not raw_bytes:
        return ParsedEmail(
            parseable=False,
            from_address="",
            from_domain="",
            return_path_address="",
            return_path_domain="",
            is_mailing_list=False,
            top_auth_results=None,
            auth_mechanisms={},
            date_raw=None,
            subject="",
            url_hosts=(),
        )

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    _, from_addr = parseaddr(msg.get("From", ""))
    _, return_path_addr = parseaddr(msg.get("Return-Path", ""))

    # Top-most Authentication-Results is index 0 in get_all()
    auth_headers = msg.get_all("Authentication-Results") or []
    top_auth = auth_headers[0] if auth_headers else None

    is_list = bool(msg.get("List-Id") or msg.get("List-Unsubscribe"))
    body_text = _extract_body_text(msg)
    url_hosts = tuple(dict.fromkeys(m.group(1).lower() for m in _URL_HOST_RE.finditer(body_text)))

    return ParsedEmail(
        parseable=True,
        from_address=from_addr.lower(),
        from_domain=_extract_domain(from_addr),
        return_path_address=return_path_addr.lower(),
        return_path_domain=_extract_domain(return_path_addr),
        is_mailing_list=is_list,
        top_auth_results=top_auth,
        auth_mechanisms=_parse_auth_mechanisms(top_auth),
        date_raw=msg.get("Date"),
        subject=str(msg.get("Subject", "")),
        url_hosts=url_hosts,
    )
