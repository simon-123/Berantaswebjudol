from pathlib import Path

from fastapi.testclient import TestClient

from app import main
from app.cluster import build_cluster_analysis
from app.dossier import build_claims_and_scoring
from app.forensics import (
    compute_favicon_mmh3,
    extract_gambling_elements,
    extract_payment_instruments,
    extract_trackers_from_html,
)
from app.storage import ScannerStore


def test_forensic_extractors_and_20pt_cap():
    fav_hash = compute_favicon_mmh3(b"fake-ico-bytes")
    assert isinstance(fav_hash, int)

    html = """
    <html>
      <head>
        <script src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>
        <script>
          (function(w,d,s,l,i){})(window,document,'script','dataLayer','GTM-5TQ8ZRD');
          fbq('init', '112233445566778');
        </script>
        <script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-4192837561029384"></script>
      </head>
      <body>
        <a href="https://contoh-slot.xyz/?ref=aff1&clickid=abc" rel="sponsored nofollow">Daftar</a>
        Pragmatic Play PG Soft Singapore Hongkong Minimal Deposit Rp10.000
      </body>
    </html>
    """
    trk = extract_trackers_from_html(html)
    assert "G-7XK9QW2LMP" in trk["ga_ids"]
    assert "GTM-5TQ8ZRD" in trk["gtm_ids"]
    assert "ca-pub-4192837561029384" in trk["adsense_ids"]
    assert "112233445566778" in trk["meta_pixels"]

    ge = extract_gambling_elements(html, "Pragmatic Play PG Soft Singapore Hongkong Minimal Deposit 10.000 PAGCOR")
    assert "Pragmatic Play" in ge["providers"]
    assert "Singapore" in ge["togel_markets"]
    assert "PAGCOR" in ge["legal_claims"]

    pay_text = """
    Bank BCA 7390118842 a/n PT Sinar Kemenangan Digital
    E-wallet DANA 0812-8899-1122 a/n SLOT123
    QRIS NMID ID2024339812001
    Virtual Account: 3901081288991122
    """
    pay = extract_payment_instruments(pay_text)
    assert len(pay["banks"]) == 1
    assert pay["banks"][0]["detail"] == "7390118842"
    assert len(pay["ewallets"]) == 1
    assert "ID2024339812001" in pay["qris_nmids"]
    assert pay["virtual_accounts"][0]["prefix"] == "3901"

    forensics = {
        "collected_at": "2026-12-05T14:20:00+07:00",
        "seed_domain": "contoh-slot123.xyz",
        "http_status": 200,
        "favicon_mmh3": fav_hash,
        "trackers": trk,
        "payments": pay,
        "mirror_links": ["https://slot123-login.com/", "https://slot123-rtp.net/"],
        "mirror_page_url": "https://contoh-slot123.xyz/link-alternatif",
        "redirect_hops": [{"hop": 1, "url": "https://go.link/abc"}, {"hop": 2, "url": "https://contoh-slot123.xyz/"}],
        "tls": {"sans": ["contoh-slot123.xyz", "slot123-login.com"]},
        "dns": {"a_records": ["104.21.44.18"], "ns_records": ["dana.ns.cloudflare.com"]},
        "screenshots": [{"slot": "main", "filename": "main.png", "url": "https://contoh-slot123.xyz/", "captured_at": "now"}],
    }
    cluster = build_cluster_analysis("contoh-slot123.xyz", forensics)
    assert cluster["qualifies_sig2"] is True
    assert cluster["qualifies_k3"] is True

    finding = {"id": 123, "category": "Judol Aktif", "host": "contoh-slot123.xyz", "description": "Test"}
    meta = {
        "submission_id": "SUB-000123",
        "team_name": "Tim Simon",
        "contact_email": "ketua@example.com",
        "abuse_tickets": [{"target": "Abuse hosting", "destination": "abuse@host", "ref_id": "HS-2291-XYZ"}],
    }
    scoring = build_claims_and_scoring(finding, meta, forensics, cluster)
    assert scoring["raw_total"] == 29
    assert scoring["capped_total"] == 20
    assert scoring["claims_json"]["submission_id"] == "SUB-000123"
    codes = {c["item_code"] for c in scoring["claims_json"]["claims"]}
    assert {"EVID_BASIC", "LINK_ALT", "KLASTER_SIG2", "KLASTER_3", "PAY_BANK", "PAY_QRIS", "PAY_VA", "ADS_NETWORK", "ADS_REDIRECT", "ACT_TICKET"} <= codes


def test_dossier_api_endpoints(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GW_PASS_SIMON", "TestSimonDos!123")
    test_store = ScannerStore(db_path=tmp_path / "dos_test.db")
    main.store = test_store

    saved, _ = test_store.upsert_finding(
        {
            "raw_input": "https://slot123.example.xyz/",
            "source": "seed",
            "is_valid_rule": True,
            "rule_reasons": [],
            "submit_url": "https://slot123.example.xyz/",
            "canonical_url": "slot123.example.xyz",
            "host": "slot123.example.xyz",
            "status_code": 200,
            "final_url": "https://slot123.example.xyz/",
            "elapsed_ms": 100,
            "score": 90,
            "severity": "CRITICAL",
            "category": "Judol Aktif",
            "description": "Situs judol aktif.",
            "title": "Slot 123",
            "meta_description": "",
            "matched_signals": [],
            "redirect_chain": [],
            "cloaking_detected": False,
            "is_public_institution_compromise": False,
            "discovered_links": ["https://mirror-slot123.example.com/"],
            "evidence_snippet": "...",
        },
        reported_by="Simon",
    )
    fid = saved["id"]

    c = TestClient(main.app)
    r_login = c.post("/api/auth/login", json={"username": "simon", "password": "TestSimonDos!123"})
    assert r_login.status_code == 200

    r_get = c.get(f"/api/findings/{fid}/dossier")
    assert r_get.status_code == 200
    assert r_get.json()["scoring"]["claims_json"]["seed_domain"] == "slot123.example.xyz"

    r_patch = c.patch(
        f"/api/findings/{fid}/dossier",
        json={
            "submission_id": "SUB-000777",
            "team_name": "Tim Garuda Simon",
            "contact_email": "simon@example.com",
            "extra_domains": ["mirror-a.example.com", "mirror-b.example.net"],
            "abuse_tickets": [{"target": "Abuse registrar", "destination": "abuse@reg", "ref_id": "REG-999"}],
        },
    )
    assert r_patch.status_code == 200
    cj = r_patch.json()["scoring"]["claims_json"]
    assert cj["submission_id"] == "SUB-000777"
    assert "mirror-a.example.com" in cj["cluster_claim"]

    r_claims = c.get(f"/api/findings/{fid}/claims.json")
    assert r_claims.status_code == 200
    assert r_claims.json()["team"] == "Tim Garuda Simon"

    r_print = c.get(f"/api/findings/{fid}/dossier/print")
    assert r_print.status_code == 200
    assert "SUB-000777" in r_print.text
