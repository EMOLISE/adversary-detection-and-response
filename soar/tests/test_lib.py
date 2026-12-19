import pytest

from soar.lib.redact import fingerprint, redact, shingles
from soar.lib.timewindow import parse_window


def test_redact_masks_access_keys():
    assert "AKIA" not in redact("key=AKIAIOSFODNN7EXAMPLE")


def test_redact_masks_private_key_headers():
    assert "PRIVATE KEY" not in redact("-----BEGIN RSA PRIVATE KEY-----")


def test_redact_masks_connection_strings():
    out = redact("postgres://user:hunter2@db.internal:5432/app")
    assert "hunter2" not in out


def test_redact_keeps_emails_by_default():
    assert "a@b.com" in redact("contact a@b.com")


def test_redact_can_remove_emails():
    assert "a@b.com" not in redact("contact a@b.com", keep_email=False)


def test_fingerprint_is_stable_and_short():
    assert fingerprint("abc") == fingerprint("abc")
    assert len(fingerprint("abc")) == 16


def test_shingles_produce_overlapping_fragments():
    text = " ".join(str(i) for i in range(20))
    assert len(shingles(text, size=8)) == 13


def test_shingles_handle_short_text():
    assert len(shingles("one two", size=8)) == 1


def test_parse_window_produces_expected_duration():
    window = parse_window("-24h")
    assert 23.9 < window.duration.total_seconds() / 3600 < 24.1


def test_parse_window_rejects_nonsense():
    with pytest.raises(ValueError):
        parse_window("soon")
