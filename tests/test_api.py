from pathlib import Path

from fastapi.testclient import TestClient

from app import main
from app.storage import ScannerStore


def _login(client: TestClient, username: str, password: str) -> None:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text


def test_team_auth_atomic_claim_manual_report_and_export(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GW_PASS_SIMON", "TestSimonPass!123")
    monkeypatch.setenv("GW_PASS_RIZKY", "TestRizkyPass!123")
    monkeypatch.setenv("GW_PASS_PAKMAIL", "TestMailPass!1234")
    monkeypatch.setenv("GW_PASS_FAEZ", "TestFaezPass!1234")

    test_store = ScannerStore(db_path=tmp_path / "test_scanner.db")
    main.store = test_store

    client_anon = TestClient(main.app)
    assert client_anon.get("/api/health").status_code == 200
    assert client_anon.get("/api/findings").status_code == 401

    # Login as Rizky (member)
    client_rizky = TestClient(main.app)
    _login(client_rizky, "rizky", "TestRizkyPass!123")

    # Member cannot wipe database (leader-only)
    assert client_rizky.delete("/api/findings").status_code == 403

    # Manual finding creation (unclaimed)
    r_man = client_rizky.post(
        "/api/findings/manual",
        json={
            "url": "https://www.JudolContoh.com/?ref=ig",
            "severity": "CRITICAL",
            "category": "Judol Aktif",
            "description": "Ditemukan dari iklan sosmed, ada tombol daftar & deposit QRIS.",
            "claim_status": "unclaimed",
        },
    )
    assert r_man.status_code == 200
    fid = r_man.json()["item"]["id"]
    assert r_man.json()["item"]["canonical_url"] == "judolcontoh.com"
    assert r_man.json()["item"]["reported_by"] == "Rizky"

    # Rizky performs 1-click atomic claim
    r_claim = client_rizky.post(f"/api/findings/{fid}/claim")
    assert r_claim.status_code == 200
    assert r_claim.json()["item"]["claimed_by"] == "Rizky"
    assert r_claim.json()["item"]["claim_status"] == "pending_review"

    # Pak Mail tries to claim the exact same finding -> 409 Conflict!
    client_pakmail = TestClient(main.app)
    _login(client_pakmail, "pakmail", "TestMailPass!1234")
    r_conflict = client_pakmail.post(f"/api/findings/{fid}/claim")
    assert r_conflict.status_code == 409
    assert "Rizky" in r_conflict.json()["detail"]

    # Validate detects duplicate in DB
    r_val = client_pakmail.post(
        "/api/validate",
        json={"urls": ["http://JUDOLCONTOH.com/#promo", "https://baru.example.id/Slot"]},
    )
    assert r_val.status_code == 200
    res_list = r_val.json()["results"]
    assert res_list[0]["canonical_url"] == "judolcontoh.com"
    assert res_list[0]["existing_claim"]["claimed_by"] == "Rizky"
    assert res_list[1]["existing_claim"] is None

    # Import already-submitted URLs
    r_imp = client_pakmail.post(
        "/api/findings/import-claimed",
        json={"urls": ["https://sudah-submit.example.net/"], "claim_status": "valid"},
    )
    assert r_imp.status_code == 200
    assert r_imp.json()["imported"] == 1

    # Team report reflects Rizky (pending_review=1) and Pak Mail (valid=1)
    r_rep = client_rizky.get("/api/report")
    assert r_rep.status_code == 200
    members = {m["username"]: m for m in r_rep.json()["members"]}
    assert members["rizky"]["pending_review"] == 1
    assert members["pakmail"]["valid"] == 1

    # Login as Simon (leader) -> can download backup, export CSV, and clear DB
    client_simon = TestClient(main.app)
    _login(client_simon, "simon", "TestSimonPass!123")
    assert client_simon.get("/api/backup").status_code == 200
    r_csv = client_simon.get("/api/export?format=csv")
    assert r_csv.status_code == 200
    assert "judolcontoh.com" in r_csv.text
    assert client_simon.delete("/api/findings").status_code == 200
