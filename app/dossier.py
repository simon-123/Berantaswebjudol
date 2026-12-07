from __future__ import annotations

import base64
import html
from typing import Any

from app.forensics import SCREENSHOT_DIR

ITEM_POINTS = {
    "EVID_BASIC": 1,
    "LINK_ALT": 2,
    "KLASTER_SIG2": 2,
    "KLASTER_3": 3,
    "PAY_BANK": 4,
    "PAY_QRIS": 4,
    "PAY_VA": 4,
    "ADS_NETWORK": 3,
    "ADS_REDIRECT": 3,
    "ACT_TICKET": 3,
}
CLUSTER_POINT_CAP = 20


def build_claims_and_scoring(
    finding: dict[str, Any],
    dossier_meta: dict[str, Any],
    forensics: dict[str, Any],
    cluster: dict[str, Any],
) -> dict[str, Any]:
    """Compute eligible claim items, 20-pt cluster cap, and official claims.json payload."""
    claims: list[dict[str, Any]] = []
    claim_rows: list[dict[str, Any]] = []

    def add_claim(code: str, reason: str, page: int, extra: dict[str, Any] | None = None) -> None:
        pts = ITEM_POINTS.get(code, 0)
        entry: dict[str, Any] = {"item_code": code, "evidence_page": page}
        if extra:
            entry.update(extra)
        claims.append(entry)
        claim_rows.append(
            {
                "item_code": code,
                "reason": reason,
                "points": pts,
                "evidence_page": page,
            }
        )

    # 1. EVID_BASIC (page 3)
    if forensics.get("http_status") or forensics.get("screenshots"):
        has_shot = " + screenshot" if forensics.get("screenshots") else ""
        add_claim("EVID_BASIC", f"Domain aktif (HTTP {forensics.get('http_status') or '-'}){has_shot} + ringkasan", 3)

    # 2. LINK_ALT (page 4)
    mirrors = forensics.get("mirror_links") or []
    if mirrors or forensics.get("mirror_page_url"):
        add_claim("LINK_ALT", f"Halaman link alternatif / mirror ({len(mirrors)} tautan terdeteksi)", 4)

    # 3. KLASTER_SIG2 & KLASTER_3 (page 5)
    if cluster.get("qualifies_sig2"):
        add_claim(
            "KLASTER_SIG2",
            f"Klaster {cluster['cluster_id']}: sinyal cocok (favicon/tracker/SAN)",
            5,
        )
    if cluster.get("qualifies_k3"):
        add_claim(
            "KLASTER_3",
            f"{cluster['total_domains']} domain, {len(cluster.get('independent_classes', []))} kelas sinyal independen",
            5,
        )

    # 4. Payments (page 6)
    payments = forensics.get("payments") or {}
    banks = payments.get("banks") or []
    ewallets = payments.get("ewallets") or []
    qris_nmids = payments.get("qris_nmids") or []
    va_list = payments.get("virtual_accounts") or []

    if banks or ewallets:
        detail_bank = banks[0]["method"] if banks else ewallets[0]["method"]
        add_claim("PAY_BANK", f"Instrumen pembayaran publik ({detail_bank})", 6)
    if qris_nmids or payments.get("has_qris_mention"):
        nmid_txt = qris_nmids[0] if qris_nmids else "QRIS halaman deposit"
        add_claim("PAY_QRIS", f"QRIS terdeteksi ({nmid_txt})", 6)
    if va_list:
        add_claim("PAY_VA", f"Virtual Account prefix {va_list[0]['prefix']}", 6)

    # 5. ADS_NETWORK & ADS_REDIRECT (page 7)
    trackers = forensics.get("trackers") or {}
    all_trk = (
        (trackers.get("adsense_ids") or [])
        + (trackers.get("ga_ids") or [])
        + (trackers.get("gtm_ids") or [])
        + (trackers.get("meta_pixels") or [])
    )
    if all_trk:
        add_claim("ADS_NETWORK", f"Pelacak/Iklan terdeteksi ({', '.join(all_trk[:3])})", 7)

    hops = forensics.get("redirect_hops") or []
    if len(hops) >= 2:
        add_claim("ADS_REDIRECT", f"Rantai pengalihan {len(hops)} hop terdokumentasi", 7)

    # 6. ACT_TICKET (page 9)
    tickets = dossier_meta.get("abuse_tickets") or []
    valid_tickets = [t for t in tickets if (t.get("ref_id") or "").strip()]
    if valid_tickets:
        first_ref = valid_tickets[0]["ref_id"].strip()
        add_claim("ACT_TICKET", f"Tiket abuse {first_ref} ({valid_tickets[0].get('target', 'Hosting/Registrar')})", 9, {"ref_id": first_ref})

    raw_total = sum(r["points"] for r in claim_rows)
    capped_total = min(raw_total, CLUSTER_POINT_CAP)

    category_map = {
        "Judol Aktif": "judol",
        "Situs Resmi Tersusupi (SEO/Defacement)": "judol",
        "Bio-Link / Perantara Web Ilegal": "judol",
        "Redirect Web Ilegal": "judol",
        "Phishing / Penipuan": "phishing",
        "Pinjol Ilegal": "pinjol",
    }
    ai_analysis = forensics.get("ai_analysis") or {}
    ai_used_list = [ai_analysis["model_id"]] if ai_analysis.get("model_id") else []

    cat_claim = (
        dossier_meta.get("category_claim")
        or ai_analysis.get("category_claim")
        or category_map.get(finding.get("category", ""), "judol")
    )
    seed_domain = forensics.get("seed_domain") or finding.get("host") or finding.get("canonical_url") or ""

    claims_json = {
        "submission_id": dossier_meta.get("submission_id") or f"SUB-{finding['id']:06d}",
        "team": dossier_meta.get("team_name") or "GarudaWatch Tim Simon",
        "seed_domain": seed_domain,
        "category_claim": cat_claim,
        "found_at": forensics.get("collected_at") or finding.get("created_at"),
        "claims": claims,
        "cluster_claim": (cluster.get("peer_domains") or [])[:12],
        "tools_used": ["GarudaWatch", "httpx", "dnspython", "RDAP", "mmh3", "urlscan.io", "Playwright"],
        "ai_used": ai_used_list,
        "contact": dossier_meta.get("contact_email") or "ketua@example.com",
    }

    return {
        "claims_json": claims_json,
        "claim_rows": claim_rows,
        "raw_total": raw_total,
        "capped_total": capped_total,
    }


def _e(val: Any) -> str:
    return html.escape(str(val if val is not None else "-"))


def render_printable_dossier_html(
    finding: dict[str, Any],
    dossier_meta: dict[str, Any],
    forensics: dict[str, Any],
    cluster: dict[str, Any],
    scoring: dict[str, Any],
    embed_screenshots_base64: bool = False,
) -> str:
    """Render a clean, print-ready HTML dossier matching the Hackathon 303 specification."""
    import json

    cj = scoring["claims_json"]
    dns = forensics.get("dns") or {}
    asn = forensics.get("asn") or {}
    rdap = forensics.get("rdap") or {}
    tls = forensics.get("tls") or {}
    ge = forensics.get("gambling_elements") or {}
    pay = forensics.get("payments") or {}
    trk = forensics.get("trackers") or {}
    hops = forensics.get("redirect_hops") or []
    shots = {s["slot"]: s for s in (forensics.get("screenshots") or [])}
    tickets = dossier_meta.get("abuse_tickets") or []
    ai_analysis = forensics.get("ai_analysis") or {}
    ringkasan_text = ai_analysis.get("ringkasan") or finding.get("description") or ""

    def shot_block(slot: str, caption: str) -> str:
        s = shots.get(slot)
        if not s:
            return f'<div class="shot-empty">Screenshot ({_e(caption)}) belum diambil — jalankan Forensik + Screenshot atau lampirkan manual.</div>'
        img_src = f"/api/screenshots/{finding['id']}/{_e(s['filename'])}"
        if embed_screenshots_base64:
            fpath = SCREENSHOT_DIR / str(finding["id"]) / str(s["filename"])
            if fpath.exists():
                b64 = base64.b64encode(fpath.read_bytes()).decode("ascii")
                img_src = f"data:image/png;base64,{b64}"
        return f"""
        <div class="shot-card">
          <img src="{img_src}" alt="{_e(caption)}" />
          <div class="shot-meta">{_e(caption)} | URL: {_e(s.get('url'))} | Diambil: {_e(s.get('captured_at'))}</div>
        </div>
        """

    claim_table_rows = "".join(
        f"<tr><td class='mono'>{_e(r['item_code'])}</td><td>{_e(r['reason'])}</td><td class='num'>{r['points']}</td><td>Hal. {r['evidence_page']}</td></tr>"
        for r in scoring["claim_rows"]
    )
    cluster_rows = "".join(
        f"<tr><td class='mono'>{_e(m['domain'])}</td><td class='mono'>{_e(m['favicon_mmh3'])}</td><td class='mono'>{_e(m['tracker_id'])}</td><td>{_e(m['signal_classes'])}</td></tr>"
        for m in (cluster.get("members") or [])
    )

    pay_rows_list = []
    for b in pay.get("banks") or []:
        pay_rows_list.append(f"<tr><td>{_e(b['method'])}</td><td class='mono'>{_e(b['detail'])}</td><td>{_e(b['holder'])}</td><td>Halaman publik</td></tr>")
    for w in pay.get("ewallets") or []:
        pay_rows_list.append(f"<tr><td>{_e(w['method'])}</td><td class='mono'>{_e(w['detail'])}</td><td>{_e(w['holder'])}</td><td>E-wallet publik</td></tr>")
    for q in pay.get("qris_nmids") or []:
        pay_rows_list.append(f"<tr><td>QRIS</td><td class='mono'>{_e(q)}</td><td>-</td><td>NMID terpampang</td></tr>")
    for va in pay.get("virtual_accounts") or []:
        pay_rows_list.append(f"<tr><td>Virtual Account</td><td class='mono'>Prefix {_e(va['prefix'])} ({_e(va['detail'])})</td><td>-</td><td>Format VA publik</td></tr>")
    pay_rows_html = "".join(pay_rows_list) or "<tr><td colspan='4'>Tidak ditemukan instrumen pembayaran pada halaman publik tanpa login.</td></tr>"

    hop_html = "".join(
        f"<li><span class='mono'>{h['hop']}) [{_e(h.get('status'))}] {_e(h['url'])}</span>"
        + (f" (clickid={_e(h['clickid'])})" if h.get("clickid") else "")
        + "</li>"
        for h in hops
    ) or "<li>Tidak ada redirect tercatat.</li>"

    pub_rows = "".join(
        f"<tr><td class='mono'>{_e(c['path'])}</td><td class='mono'>{_e(c['status'])}</td><td>{_e(c['note'])}</td></tr>"
        for c in (forensics.get("public_checks") or [])
    ) or "<tr><td colspan='3'>-</td></tr>"

    ticket_rows = "".join(
        f"<tr><td>{_e(t.get('target'))}</td><td>{_e(t.get('destination'))}</td><td class='mono'>{_e(t.get('ref_id'))}</td><td>{_e(t.get('sent_at') or '-')}</td></tr>"
        for t in tickets
    ) or "<tr><td colspan='4'>Belum ada tiket abuse dicatat.</td></tr>"

    hdr_lines = "\n".join(f"{k}: {v}" for k, v in list((forensics.get("headers") or {}).items())[:10])
    claims_json_pretty = json.dumps(cj, indent=2, ensure_ascii=False)

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <title>Dossier Temuan — {_e(cj['submission_id'])} | {_e(cj['seed_domain'])}</title>
  <style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #111827; margin: 28px auto; max-width: 900px; font-size: 13px; line-height: 1.5; }}
    .no-print {{ background: #111827; color: #fff; padding: 10px 16px; border-radius: 8px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }}
    .no-print button {{ background: #e11d48; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; }}
    h1 {{ font-size: 20px; margin: 0 0 4px 0; }}
    h2 {{ font-size: 15px; border-bottom: 2px solid #111827; padding-bottom: 4px; margin-top: 24px; page-break-after: avoid; }}
    .meta-grid {{ display: grid; grid-template-columns: 180px 1fr; gap: 4px 12px; background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px; border-radius: 6px; margin: 12px 0; }}
    table {{ width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 12px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: 600; }}
    td.num {{ text-align: right; font-weight: 600; }}
    .mono {{ font-family: Consolas, 'Courier New', monospace; font-size: 11.5px; word-break: break-all; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 11.5px; }}
    .shot-card {{ border: 1px solid #cbd5e1; padding: 8px; border-radius: 6px; margin: 10px 0; page-break-inside: avoid; }}
    .shot-card img {{ width: 100%; height: auto; border: 1px solid #e2e8f0; }}
    .shot-meta {{ font-size: 11px; color: #475569; margin-top: 6px; }}
    .shot-empty {{ border: 1px dashed #94a3b8; padding: 12px; color: #64748b; text-align: center; border-radius: 6px; margin: 10px 0; }}
    .page-break {{ page-break-before: always; }}
    @media print {{ .no-print {{ display: none; }} body {{ margin: 12px; }} }}
  </style>
</head>
<body>
  <div class="no-print">
    <span>Dossier Temuan siap cetak PDF — {_e(cj['submission_id'])} ({_e(cj['seed_domain'])})</span>
    <button onclick="window.print()">Print / Save as PDF</button>
  </div>

  <div style="font-size:11px; color:#475569; text-transform:uppercase; letter-spacing:0.05em;">Hackathon 303 | Berantas Web Ilegal di Indo</div>
  <h1>Dossier Temuan: {_e(cj['seed_domain'])}</h1>

  <div class="meta-grid">
    <div><b>Submission ID</b></div><div class="mono">{_e(cj['submission_id'])}</div>
    <div><b>Tim</b></div><div>{_e(cj['team'])}</div>
    <div><b>Seed Domain</b></div><div class="mono">{_e(cj['seed_domain'])}</div>
    <div><b>Kategori</b></div><div>{_e(finding.get('category'))} ({_e(cj['category_claim'])})</div>
    <div><b>Waktu Temuan</b></div><div>{_e(cj['found_at'])}</div>
    <div><b>Klaster</b></div><div>{_e(cluster['cluster_id'])} ({cluster['total_domains']} domain)</div>
    <div><b>Klasifikasi Data</b></div><div>Publik (hanya informasi publik dari halaman target)</div>
  </div>

  <h2>Ringkasan</h2>
  <p>{_e(ringkasan_text)}</p>
  {f'<p style="font-size:12px; color:#334155;"><b>Catatan Pembayaran AI:</b> {_e(ai_analysis.get("payment_notes"))}</p>' if ai_analysis.get("payment_notes") else ''}

  <h2>Klaim Item dan Poin</h2>
  <table>
    <thead><tr><th>item_code</th><th>Dasar Klaim</th><th>Poin</th><th>Bukti</th></tr></thead>
    <tbody>
      {claim_table_rows}
      <tr><td colspan="2"><b>Total Klaim Mentah</b></td><td class="num">{scoring['raw_total']}</td><td>-</td></tr>
      <tr><td colspan="2"><b>Skor Berlaku (Cap 20 Poin/Klaster)</b></td><td class="num">{scoring['capped_total']}</td><td>Cap 20</td></tr>
    </tbody>
  </table>

  <h2>Pernyataan Integritas</h2>
  <ul>
    <li>Seluruh bukti diambil langsung dari halaman publik situs apa adanya tanpa rekayasa atau modifikasi DOM.</li>
    <li>Data pembayaran yang dicantumkan hanya informasi publik yang terpampang terbuka pada halaman target.</li>
    <li>Semua klaim diverifikasi terhadap respons HTTP, DNS, RDAP, dan TLS mentah.</li>
    {f'<li>AI ({_e(ai_analysis.get("model_id"))}) digunakan untuk klasifikasi kategori dan penyusunan ringkasan; seluruh klaim tetap diverifikasi terhadap respons mentah.</li>' if ai_analysis.get("model_id") else ''}
  </ul>

  <div class="page-break"></div>
  <h2>1. Blok Klaim Terstruktur (claims.json)</h2>
  <pre>{_e(claims_json_pretty)}</pre>

  <h2>2. Bukti Situs Aktif Saat Diperiksa</h2>
  <pre>$ curl -sSI {_e(forensics.get('submit_url'))}
HTTP {_e(forensics.get('http_status'))}
{ _e(hdr_lines) }

$ dig +short A {_e(cj['seed_domain'])}
{_e(', '.join(dns.get('a_records') or ['-']))}

$ dig +short NS {_e(cj['seed_domain'])}
{_e(', '.join(dns.get('ns_records') or ['-']))}</pre>
  <div class="meta-grid">
    <div><b>IP / ASN</b></div><div class="mono">{_e(asn.get('ip'))} | {_e(asn.get('asn'))} ({_e(asn.get('org'))})</div>
    <div><b>Registrar / Abuse</b></div><div>{_e(rdap.get('registrar'))} | {_e(rdap.get('abuse_email'))}</div>
    <div><b>Created / Updated</b></div><div class="mono">{_e(rdap.get('created'))} / {_e(rdap.get('updated'))}</div>
    <div><b>Permalink Arsip</b></div><div class="mono">{_e(forensics.get('urlscan_permalink') or '-')}</div>
  </div>
  {shot_block('main', 'Screenshot 01 | Halaman utama (viewport 1440x900)')}

  <h2>3. Elemen Judi Daring yang Terverifikasi</h2>
  <table>
    <tbody>
      <tr><th>Provider Game</th><td>{_e(', '.join(ge.get('providers') or ['-']))}</td></tr>
      <tr><th>Pasaran Togel</th><td>{_e(', '.join(ge.get('togel_markets') or ['-']))}</td></tr>
      <tr><th>Min. Deposit / WD</th><td>{_e(ge.get('min_deposit') or '-')} / {_e(ge.get('min_withdraw') or '-')}</td></tr>
      <tr><th>Livechat Widget</th><td>{'Terdeteksi' if ge.get('has_livechat') else 'Tidak terdeteksi'}</td></tr>
      <tr><th>Klaim Lisensi Footer</th><td>{_e(', '.join(ge.get('legal_claims') or ['-']))}</td></tr>
    </tbody>
  </table>

  <div class="page-break"></div>
  <h2>4. Klaster Operator ({_e(cluster['cluster_id'])})</h2>
  <p>Pengelompokan memakai kelas sinyal independen: <b>{_e(', '.join(cluster.get('independent_classes') or ['-']))}</b>.</p>
  <table>
    <thead><tr><th>Domain</th><th>Favicon mmh3</th><th>Tracker ID</th><th>Kelas Sinyal</th></tr></thead>
    <tbody>{cluster_rows}</tbody>
  </table>
  <div class="meta-grid">
    <div><b>TLS SAN</b></div><div class="mono">{_e(', '.join((tls.get('sans') or [])[:10]) or '-')}</div>
    <div><b>TLS Issuer / Masa</b></div><div>{_e(tls.get('issuer'))} ({_e(tls.get('not_before'))} - {_e(tls.get('not_after'))})</div>
    <div><b>Mirror / Link Alt</b></div><div class="mono">{_e(', '.join((forensics.get('mirror_links') or [])[:8]) or '-')}</div>
    <div><b>APK Terdeteksi</b></div><div class="mono">{_e(', '.join(forensics.get('apk_links') or ['-']))}</div>
  </div>
  {shot_block('link_alt', 'Screenshot 02 | Halaman link alternatif / mirror')}

  <h2>5. Instrumen Pembayaran (Halaman Deposit Publik)</h2>
  <table>
    <thead><tr><th>Metode</th><th>Detail</th><th>Atas Nama</th><th>Catatan</th></tr></thead>
    <tbody>{pay_rows_html}</tbody>
  </table>
  {shot_block('deposit', 'Screenshot 03 | Halaman deposit publik')}

  <h2>6. Jaringan Iklan &amp; Pelacak</h2>
  <table>
    <tbody>
      <tr><th>Google Analytics</th><td class="mono">{_e(', '.join(trk.get('ga_ids') or ['-']))}</td></tr>
      <tr><th>Google Tag Manager</th><td class="mono">{_e(', '.join(trk.get('gtm_ids') or ['-']))}</td></tr>
      <tr><th>Google AdSense</th><td class="mono">{_e(', '.join(trk.get('adsense_ids') or ['-']))}</td></tr>
      <tr><th>Meta Pixel</th><td class="mono">{_e(', '.join(trk.get('meta_pixels') or ['-']))}</td></tr>
      <tr><th>Parameter Afiliasi</th><td class="mono">{_e(', '.join(trk.get('affiliate_params') or ['-']))}</td></tr>
    </tbody>
  </table>

  <h2>7. Rantai Pengalihan Iklan / Redirect</h2>
  <ol>{hop_html}</ol>

  <h2>8. Pemeriksaan Publik Tambahan (/robots.txt, /sitemap.xml, Subhalaman)</h2>
  <table>
    <thead><tr><th>Path</th><th>Status</th><th>Keterangan</th></tr></thead>
    <tbody>{pub_rows}</tbody>
  </table>

  <h2>9. Laporan Abuse &amp; Tindakan</h2>
  <table>
    <thead><tr><th>Jalur</th><th>Tujuan</th><th>Ref ID</th><th>Waktu</th></tr></thead>
    <tbody>{ticket_rows}</tbody>
  </table>

  <h2>10. Catatan Penutup Tim</h2>
  <p>{_e(dossier_meta.get('closing_notes') or 'Seluruh bukti di atas dikumpulkan secara pasif dari halaman publik target.')}</p>
</body>
</html>
"""


async def render_dossier_pdf_bytes(html_doc: str) -> bytes:
    """Render printable dossier HTML into a text-layered PDF using Playwright Chromium."""
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            page = await browser.new_page()
            await page.set_content(html_doc, wait_until="load")
            pdf_bytes = await page.pdf(
                format="A4",
                print_background=True,
                margin={"top": "14mm", "right": "14mm", "bottom": "14mm", "left": "14mm"},
            )
            return pdf_bytes
        finally:
            await browser.close()
