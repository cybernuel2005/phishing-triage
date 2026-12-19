"""Unit tests for parser and deterministic verdict rubric."""

from phishing_triage.parser import parse_eml_bytes
from phishing_triage.verdict import evaluate_email


def test_empty_bytes_is_cannot_tell() -> None:
    parsed = parse_eml_bytes(b"")
    verdict = evaluate_email(parsed)
    assert verdict.label == "cannot tell"


def test_missing_auth_header_is_cannot_tell() -> None:
    raw = b"From: alice@example.com\r\nReturn-Path: <alice@example.com>\r\nSubject: Hi\r\n\r\nHello"
    verdict = evaluate_email(parse_eml_bytes(raw))
    assert verdict.label == "cannot tell"


def test_auth_failure_is_phishing() -> None:
    raw = (
        b"Authentication-Results: mx.example.org; spf=fail; dkim=pass\r\n"
        b"From: alice@example.com\r\n"
        b"Return-Path: <alice@example.com>\r\n\r\nHello"
    )
    verdict = evaluate_email(parse_eml_bytes(raw))
    assert verdict.label == "phishing"
    assert any("spf=fail" in r for r in verdict.reasons)


def test_non_list_mismatch_is_phishing_but_list_mismatch_is_clean() -> None:
    base = (
        b"Authentication-Results: mx.example.org; spf=pass; dkim=pass\r\n"
        b"From: alice@example.com\r\n"
        b"Return-Path: <bounce@mailer.other.org>\r\n"
    )
    assert evaluate_email(parse_eml_bytes(base + b"\r\nHi")).label == "phishing"
    list_msg = base + b"List-Id: <dev.example.org>\r\n\r\nHi"
    assert evaluate_email(parse_eml_bytes(list_msg)).label == "clean"


def test_punycode_url_is_phishing() -> None:
    raw = (
        b"Authentication-Results: mx.example.org; spf=pass\r\n"
        b"From: support@example.com\r\n"
        b"Return-Path: <support@example.com>\r\n\r\n"
        b"Verify at https://xn--exmple-cua.com/login"
    )
    verdict = evaluate_email(parse_eml_bytes(raw), protected_domains=frozenset({"example.com"}))
    assert verdict.label == "phishing"
