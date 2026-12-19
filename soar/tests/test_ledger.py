from soar.core.ledger import AuditLedger


def test_chain_is_verifiable():
    ledger = AuditLedger()
    for i in range(5):
        ledger.append("run-1", "note", {"i": i})
    assert ledger.verify()
    assert len(ledger) == 5


def test_tampering_is_detected():
    ledger = AuditLedger()
    ledger.append("run-1", "note", {"a": 1})
    ledger.append("run-1", "note", {"b": 2})
    ledger._entries[0].payload["a"] = 99
    assert not ledger.verify()


def test_reordering_is_detected():
    ledger = AuditLedger()
    ledger.append("run-1", "note", {"a": 1})
    ledger.append("run-1", "note", {"b": 2})
    ledger._entries.reverse()
    assert not ledger.verify()


def test_entries_are_filterable_by_run():
    ledger = AuditLedger()
    ledger.append("run-a", "note", {})
    ledger.append("run-b", "note", {})
    ledger.append("run-a", "note", {})
    assert len(ledger.for_run("run-a")) == 2


def test_durable_append_writes_one_line_per_entry(tmp_path):
    path = tmp_path / "sub" / "ledger.jsonl"
    ledger = AuditLedger(path)
    ledger.append("run-1", "note", {"a": 1})
    ledger.append("run-1", "note", {"b": 2})
    assert path.exists()
    assert len(path.read_text().strip().splitlines()) == 2
