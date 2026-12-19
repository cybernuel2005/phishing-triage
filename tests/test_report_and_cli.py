"""Unit tests for HTML escaping and folder-level CLI triage."""

from pathlib import Path
import tempfile

from phishing_triage.cli import triage_folder


def test_triage_folder_ranks_and_escapes_html() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        in_dir = Path(tmp) / "in"
        out_dir = Path(tmp) / "out"
        in_dir.mkdir()

        (in_dir / "a_clean.eml").write_bytes(
            b"Authentication-Results: mx.example.org; spf=pass\r\n"
            b"From: ok@example.com\r\nReturn-Path: <ok@example.com>\r\n\r\nHi"
        )
        (in_dir / "b_phish.eml").write_bytes(
            b"Authentication-Results: mx.example.org; spf=fail\r\n"
            b"From: bad@example.com\r\nReturn-Path: <bad@example.com>\r\n"
            b"Subject: <script>alert(1)</script>\r\n\r\nClick"
        )

        results = triage_folder(in_dir, out_dir)
        assert [r[0] for r in results] == ["b_phish.eml", "a_clean.eml"]
        evidence = (out_dir / "b_phish.html").read_text(encoding="utf-8")
        assert "<script>alert(1)</script>" not in evidence
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in evidence
        assert (out_dir / "index.html").is_file()
