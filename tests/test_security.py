from pathlib import Path

from fastapi.testclient import TestClient

from app import main
from app.storage import ScannerStore


def test_waf_blocks_sqli_xss_probe_and_scanner_ua(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GW_PASS_SIMON", "TestSimonWaf!1234")
    monkeypatch.setenv("GW_PASS_RIZKY", "TestRizkyWaf!1234")
    monkeypatch.setenv("GW_PASS_PAKMAIL", "TestMailWaf!12345")
    monkeypatch.setenv("GW_PASS_FAEZ", "TestFaezWaf!12345")

    test_store = ScannerStore(db_path=tmp_path / "sec_test.db")
    main.store = test_store

    c_sqli = TestClient(main.app)
    r_sqli = c_sqli.post(
        "/api/auth/login",
        headers={"X-Real-IP": "198.51.100.10"},
        json={"username": "' OR 1=1--", "password": "abc"},
    )
    assert r_sqli.status_code == 403
    r_follow = c_sqli.get("/api/health", headers={"X-Real-IP": "198.51.100.10"})
    assert r_follow.status_code == 403

    r_xss = c_sqli.get(
        "/?q=<script>alert(1)</script>",
        headers={"X-Real-IP": "198.51.100.11"},
    )
    assert r_xss.status_code == 403

    r_ua = c_sqli.get(
        "/api/health",
        headers={"X-Real-IP": "198.51.100.12", "User-Agent": "sqlmap/1.8"},
    )
    assert r_ua.status_code == 403

    r_probe = c_sqli.get("/.env", headers={"X-Real-IP": "198.51.100.13"})
    assert r_probe.status_code == 403

    for i in range(4):
        r_fail = c_sqli.post(
            "/api/auth/login",
            headers={"X-Real-IP": "198.51.100.14"},
            json={"username": "simon", "password": f"wrong{i}"},
        )
        assert r_fail.status_code == 401
    r_ban = c_sqli.post(
        "/api/auth/login",
        headers={"X-Real-IP": "198.51.100.14"},
        json={"username": "simon", "password": "wrong4"},
    )
    assert r_ban.status_code == 403

    c_clean = TestClient(main.app)
    r_docs = c_clean.get("/docs", headers={"X-Real-IP": "198.51.100.99"})
    assert r_docs.status_code == 404
    assert r_docs.headers.get("X-Frame-Options") == "DENY"
    assert r_docs.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in r_docs.headers

    r_login = c_clean.post(
        "/api/auth/login",
        headers={"X-Real-IP": "198.51.100.99"},
        json={"username": "simon", "password": "TestSimonWaf!1234"},
    )
    assert r_login.status_code == 200
    r_sec = c_clean.get("/api/security", headers={"X-Real-IP": "198.51.100.99"})
    assert r_sec.status_code == 200
    blocked_ips = {b["ip"] for b in r_sec.json()["blocked_ips"]}
    assert "198.51.100.10" in blocked_ips
    assert "198.51.100.14" in blocked_ips

    # 7. Spoofed X-Forwarded-For cannot bypass X-Real-IP ban
    r_spoof = c_sqli.post(
        "/api/auth/login",
        headers={"X-Real-IP": "198.51.100.55", "X-Forwarded-For": "8.8.8.8"},
        json={"username": "' OR 1=1--", "password": "abc"},
    )
    assert r_spoof.status_code == 403
    r_spoof2 = c_sqli.get(
        "/api/health",
        headers={"X-Real-IP": "198.51.100.55", "X-Forwarded-For": "1.1.1.1"},
    )
    assert r_spoof2.status_code == 403

    r_unban = c_clean.post(
        "/api/security/unban",
        headers={"X-Real-IP": "198.51.100.99"},
        json={"ip": "198.51.100.10"},
    )
    assert r_unban.status_code == 200
    assert c_clean.get("/api/health", headers={"X-Real-IP": "198.51.100.10"}).status_code == 200
