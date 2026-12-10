from engine.deduplicator import deduplicate_findings


def test_deduplicate_removes_exact_fingerprints():
    findings = [
        {"id": "CKV_1", "fingerprint": "abc123"},
        {"id": "CKV_1", "fingerprint": "abc123"},
        {"id": "DS_2", "fingerprint": "def456"},
    ]
    result = deduplicate_findings(findings)
    assert len(result) == 2
    assert [f["fingerprint"] for f in result] == ["abc123", "def456"]
