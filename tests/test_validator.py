from app.validator import validate_and_canonicalize


def test_official_hackathon_examples():
    cases = [
        ("https://www.TokoBudi.id/", "tokobudi.id"),
        ("tokobudi.id", "tokobudi.id"),
        ("http://TOKOBUDI.id/?utm=ig#promo", "tokobudi.id"),
        ("tokobudi.id/produk", "tokobudi.id/produk"),
        ("blog.tokobudi.id", "blog.tokobudi.id"),
    ]
    for raw, expected_canonical in cases:
        res = validate_and_canonicalize(raw)
        assert res.is_valid, f"Expected valid for {raw}, got reasons={res.reasons}"
        assert res.canonical_url == expected_canonical


def test_path_case_sensitivity_and_trailing_slash():
    r1 = validate_and_canonicalize("https://WWW.Example.COM/Produk/Slot/")
    r2 = validate_and_canonicalize("http://example.com/produk/slot?ref=1#top")
    assert r1.is_valid and r2.is_valid
    assert r1.canonical_url == "example.com/Produk/Slot"
    assert r2.canonical_url == "example.com/produk/slot"
    assert r1.canonical_url != r2.canonical_url


def test_rejects_disallowed_urls():
    invalid_cases = [
        "http://localhost/slot",
        "https://sub.localhost/test",
        "http://127.0.0.1/admin",
        "https://8.8.8.8/dns",
        "http://[::1]/test",
        "https://example.com:8443/slot",
        "http://admin:secret@example.com/login",
        "ftp://example.com/file",
        "https://example.com/" + ("a" * 290),  # > 300 chars
        "not-a-domain",
        "",
    ]
    for raw in invalid_cases:
        res = validate_and_canonicalize(raw)
        assert not res.is_valid, f"Expected invalid for {raw}"
        assert len(res.reasons) >= 1
