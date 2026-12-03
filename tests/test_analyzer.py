import base64

from app.analyzer import FetchedSnapshot, analyze_snapshots
from app.scanner import _resolve_public_host_sync


def test_detects_active_judol_site_critical_or_high():
    html = """
    <html>
      <head>
        <title>SLOT88: Situs Slot Gacor Maxwin Hari Ini & RTP Live</title>
        <meta name="description" content="Daftar agen slot gacor Pragmatic Play deposit QRIS dan DANA minimal deposit 10k." />
      </head>
      <body>
        <h1>Situs Judi Online Terpercaya - Gates of Olympus & Mahjong Ways</h1>
        <a href="https://link-alternatif-slot.example.net/daftar">Daftar Sekarang</a>
        <p>Deposit pulsa, DANA, OVO, GoPay tanpa potongan. Bonus New Member 100% Anti Rungkad!</p>
      </body>
    </html>
    """
    snap = FetchedSnapshot(
        url="https://contohslot88.example.com",
        final_url="https://contohslot88.example.com",
        status_code=200,
        html=html,
    )
    out = analyze_snapshots("https://contohslot88.example.com", "contohslot88.example.com", snap)
    assert out.severity in ("CRITICAL", "HIGH")
    assert out.score >= 70
    assert "Judol" in out.category
    assert "https://link-alternatif-slot.example.net/daftar" in out.discovered_links
    assert "Skor" in out.description


def test_detects_public_institution_cloaking_critical():
    normal_html = """
    <html>
      <head><title>Portal Akademik Universitas Contoh</title></head>
      <body><p>Selamat datang di portal informasi akademik mahasiswa.</p></body>
    </html>
    """
    bot_html = """
    <html>
      <head><title>Slot Gacor 2026 - Bandar Togel Online & RTP Live</title></head>
      <body>
        <p>Situs slot gacor Pragmatic Play deposit QRIS minimal depo 10k. Maxwin hari ini!</p>
      </body>
    </html>
    """
    normal = FetchedSnapshot(
        url="https://fakultas.kampuscontoh.ac.id/info",
        final_url="https://fakultas.kampuscontoh.ac.id/info",
        status_code=200,
        html=normal_html,
    )
    bot = FetchedSnapshot(
        url="https://fakultas.kampuscontoh.ac.id/info",
        final_url="https://fakultas.kampuscontoh.ac.id/info",
        status_code=200,
        html=bot_html,
    )
    out = analyze_snapshots(
        "https://fakultas.kampuscontoh.ac.id/info",
        "fakultas.kampuscontoh.ac.id",
        normal,
        bot=bot,
    )
    assert out.severity == "CRITICAL"
    assert out.cloaking_detected is True
    assert out.is_public_institution_compromise is True
    assert "Tersusupi" in out.category


def test_news_article_anti_judol_not_flagged_high():
    html = """
    <html>
      <head><title>Komdigi dan Polri Gencarkan Pemberantasan Judi Online</title></head>
      <body>
        <article>
          <p>Berita Nasional - Kementerian Komdigi bersama Bareskrim Polri terus melakukan
          pemblokiran situs judi online dalam kampanye anti-judi dan edukasi bahaya judi.</p>
        </article>
      </body>
    </html>
    """
    snap = FetchedSnapshot(
        url="https://berita.example.id/anti-judi",
        final_url="https://berita.example.id/anti-judi",
        status_code=200,
        html=html,
    )
    out = analyze_snapshots("https://berita.example.id/anti-judi", "berita.example.id", snap)
    assert out.severity in ("CLEAN", "LOW")
    assert out.score < 25


def test_detects_obfuscated_leetspeak_and_base64_redirect():
    hidden = base64.b64encode(b"https://slot-tujuan.example.com/daftar").decode()
    html = f"""
    <html>
      <head><title>Promo M4xw1n Sl0t G4c0r &amp; T0g3l</title></head>
      <body>
        <p>Judi\u200bonline deposit QRIS minimal depo 10k bonus new member.</p>
        <script>var u = atob('{hidden}');</script>
      </body>
    </html>
    """
    snap = FetchedSnapshot(
        url="https://obf.example.com",
        final_url="https://obf.example.com",
        status_code=200,
        html=html,
    )
    out = analyze_snapshots("https://obf.example.com", "obf.example.com", snap)
    assert out.severity in ("CRITICAL", "HIGH")
    assert "https://slot-tujuan.example.com/daftar" in out.discovered_links


def test_detects_bio_link_intermediary():
    html = """
    <html>
      <head><title>Link Alternatif Resmi VIP</title></head>
      <body>
        <a href="https://agen-slot-vip.example.net/daftar">Daftar Slot Gacor Maxwin</a>
        <p>Deposit DANA &amp; QRIS 10k RTP Live Pragmatic Play.</p>
      </body>
    </html>
    """
    snap = FetchedSnapshot(
        url="https://heylink.me/vipslot88",
        final_url="https://heylink.me/vipslot88",
        status_code=200,
        html=html,
    )
    out = analyze_snapshots("https://heylink.me/vipslot88", "heylink.me", snap)
    assert out.severity in ("CRITICAL", "HIGH")
    assert "Bio-Link" in out.category
    assert "https://agen-slot-vip.example.net/daftar" in out.discovered_links


def test_ssrf_guard_blocks_localhost_dns():
    ok, reason = _resolve_public_host_sync("localhost")
    assert ok is False
    assert reason is not None
