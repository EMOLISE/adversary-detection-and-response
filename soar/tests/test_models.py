import pytest

from soar.models import Alert, Asset, Identity, Observable, Severity


def test_severity_ordering_is_intuitive():
    assert Severity.P1_CRITICAL < Severity.P2_HIGH < Severity.P3_MEDIUM


def test_severity_raise_clamps_at_p1():
    assert Severity.P3_MEDIUM.raised() is Severity.P2_HIGH
    assert Severity.P1_CRITICAL.raised(3) is Severity.P1_CRITICAL


def test_severity_lower_clamps_at_p4():
    assert Severity.P4_LOW.lowered(5) is Severity.P4_LOW


def test_severity_from_label():
    assert Severity.from_label("critical") is Severity.P1_CRITICAL
    with pytest.raises(ValueError):
        Severity.from_label("catastrophic")


def test_observable_rejects_unknown_type():
    with pytest.raises(ValueError):
        Observable("banana", "value")


def test_fingerprint_is_stable_and_order_independent():
    a = Alert("DE-ATK-0001", "t", Severity.P3_MEDIUM,
              observables=[Observable("ipv4", "1.1.1.1"), Observable("domain", "a.example")])
    b = Alert("DE-ATK-0001", "t", Severity.P3_MEDIUM,
              observables=[Observable("domain", "a.example"), Observable("ipv4", "1.1.1.1")])
    assert a.fingerprint == b.fingerprint


def test_fingerprint_changes_with_host():
    base = Alert("DE-ATK-0001", "t", Severity.P3_MEDIUM)
    with_host = Alert("DE-ATK-0001", "t", Severity.P3_MEDIUM,
                      asset=Asset(hostname="H1"))
    assert base.fingerprint != with_host.fingerprint


def test_observable_extraction_prefers_url_over_bare_domain():
    text = "fetched https://evil.example/a.bin then contacted 198.51.100.7"
    found = {o.type for o in Alert.extract_observables(text)}
    assert "url" in found and "ipv4" in found


def test_observable_extraction_finds_hashes_and_emails():
    text = ("hash 9f" + "a" * 62 + " sent to user@example.com")
    types = {o.type for o in Alert.extract_observables(text)}
    assert "sha256" in types
    assert "email" in types


def test_asset_tier0_property():
    assert Asset(hostname="DC-01", tier="tier0").is_tier0
    assert not Asset(hostname="WK-01", tier="workstation").is_tier0
