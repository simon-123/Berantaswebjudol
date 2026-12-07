from __future__ import annotations

import asyncio
import codecs
import re
import socket
import ssl
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import dns.resolver
import httpx
import mmh3
from bs4 import BeautifulSoup

from app.config import DATA_DIR, DESKTOP_UA, MAX_BODY_BYTES, MAX_REDIRECT_HOPS
from app.scanner import check_public_dns
from app.validator import validate_and_canonicalize

SCREENSHOT_DIR = DATA_DIR / "screenshots"
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
WIB_TZ = timezone(timedelta(hours=7))

# Tracker & Ad Network regexes
_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,14})\b")
_UA_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,10})\b")
_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{12,20})\b")
_META_PIXEL_RE = re.compile(r"fbq\s*\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")

# Public payment & mirror extraction patterns
_QRIS_NMID_RE = re.compile(r"\b(ID\d{12,20})\b")
_BANK_NAME_RE = re.compile(r"\b(BCA|BRI|BNI|MANDIRI|CIMB|BSI|PERMATA|DANAMON|OCBC)\b", re.IGNORECASE)
_EWALLET_NAME_RE = re.compile(r"\b(DANA|OVO|GOPAY|LINKAJA|SHOPEEPAY)\b", re.IGNORECASE)
_ACCT_NUM_RE = re.compile(r"\b(?:\d[\d\s-]{7,18}\d)\b")
_VA_RE = re.compile(r"(?:virtual\s*account|\bva\b)\s*[:#-]?\s*(\d{4,8}[\d\s-]{4,14})", re.IGNORECASE)
_HOLDER_RE = re.compile(r"(?:a/?n\.?|atas\s+nama)\s*[:.]?\s*([A-Za-z0-9 .,'-]{3,55})", re.IGNORECASE)
_MIN_DEPO_RE = re.compile(r"(?:minimal|min\.?)\s*(?:deposit|depo)\s*[:.]?\s*(?:rp\.?\s*)?([\d.,]+k?)", re.IGNORECASE)
_MIN_WD_RE = re.compile(r"(?:minimal|min\.?)\s*(?:withdraw|wd)\s*[:.]?\s*(?:rp\.?\s*)?([\d.,]+k?)", re.IGNORECASE)

_PUBLIC_SUBPATHS_MIRROR = ("/link-alternatif", "/alternatif", "/mirror")
_PUBLIC_SUBPATHS_DEPOSIT = ("/deposit", "/bank", "/kasir", "/payment", "/topup")
_PUBLIC_SUBPATHS_INFO = ("/rtp", "/promosi", "/terms", "/robots.txt", "/sitemap.xml")


def _wib_now_str() -> str:
    return datetime.now(WIB_TZ).strftime("%d %b %Y %H:%M:%S WIB")


def _wib_iso() -> str:
    return datetime.now(WIB_TZ).isoformat(timespec="seconds")


def compute_favicon_mmh3(raw_bytes: bytes) -> int | None:
    """Compute Shodan-compatible signed 32-bit mmh3 hash of base64-encoded favicon."""
    if not raw_bytes:
        return None
    b64 = codecs.encode(raw_bytes, "base64")
    return int(mmh3.hash(b64))


def extract_trackers_from_html(html: str) -> dict[str, Any]:
    if not html:
        return {
            "ga_ids": [],
            "gtm_ids": [],
            "adsense_ids": [],
            "meta_pixels": [],
            "affiliate_params": [],
            "has_sponsored_links": False,
        }
    ga_ids = sorted(set(_GA4_RE.findall(html) + _UA_RE.findall(html)))
    gtm_ids = sorted(set(_GTM_RE.findall(html)))
    adsense_ids = sorted(set(_ADSENSE_RE.findall(html)))
    meta_pixels = sorted(set(_META_PIXEL_RE.findall(html)))

    aff_params = []
    for p in ("?ref=", "&ref=", "?clickid=", "&clickid=", "?aff=", "utm_source="):
        if p in html.lower():
            aff_params.append(p.strip("?=&"))

    has_sponsored = 'rel="sponsored' in html.lower() or "sponsored" in html.lower()
    return {
        "ga_ids": ga_ids[:10],
        "gtm_ids": gtm_ids[:10],
        "adsense_ids": adsense_ids[:10],
        "meta_pixels": meta_pixels[:10],
        "affiliate_params": sorted(set(aff_params)),
        "has_sponsored_links": has_sponsored,
    }


def extract_gambling_elements(html: str, text: str) -> dict[str, Any]:
    low = text.lower()
    providers = [
        p
        for p in ("Pragmatic Play", "PG Soft", "Habanero", "Spadegaming", "Microgaming", "Joker123", "SBOBET")
        if p.lower() in low
    ]
    togel_markets = [
        m
        for m in ("Singapore", "Hongkong", "Sydney", "Macau", "Taiwan", "Cambodia")
        if m.lower() in low
    ]
    min_depo_m = _MIN_DEPO_RE.search(text)
    min_wd_m = _MIN_WD_RE.search(text)

    legal_claims = []
    for badge in ("PAGCOR", "Certified RNG", "BMM Testlabs", "iTech Labs", "18+"):
        if badge.lower() in low:
            legal_claims.append(badge)

    has_livechat = any(w in html.lower() for w in ("livechat", "tawk.to", "crisp.chat", "zendesk", "lc.chat"))

    return {
        "providers": providers,
        "togel_markets": togel_markets,
        "min_deposit": min_depo_m.group(1) if min_depo_m else None,
        "min_withdraw": min_wd_m.group(1) if min_wd_m else None,
        "has_livechat": has_livechat,
        "legal_claims": legal_claims,
    }


def extract_payment_instruments(text: str, html: str = "") -> dict[str, Any]:
    """Extract publicly displayed bank accounts, e-wallets, QRIS NMID, and VA prefixes."""
    combined = f"{text}\n{html}"
    banks: list[dict[str, str]] = []
    ewallets: list[dict[str, str]] = []
    va_list: list[dict[str, str]] = []
    seen_entries: set[str] = set()

    for line in text.splitlines():
        line_clean = " ".join(line.split())
        if not line_clean or len(line_clean) > 260:
            continue
        b_match = _BANK_NAME_RE.search(line_clean)
        e_match = _EWALLET_NAME_RE.search(line_clean)
        num_match = _ACCT_NUM_RE.search(line_clean)
        holder_match = _HOLDER_RE.search(line_clean)
        holder = holder_match.group(1).strip() if holder_match else ""

        if b_match and num_match:
            digits = re.sub(r"[^\d]", "", num_match.group(0))
            if 8 <= len(digits) <= 18:
                key = f"bank:{b_match.group(1).upper()}:{digits}"
                if key not in seen_entries:
                    seen_entries.add(key)
                    banks.append(
                        {
                            "method": f"Bank {b_match.group(1).upper()}",
                            "detail": digits,
                            "holder": holder or "-",
                        }
                    )
        if e_match and num_match:
            digits = re.sub(r"[^\d]", "", num_match.group(0))
            if 9 <= len(digits) <= 15:
                key = f"ewallet:{e_match.group(1).upper()}:{digits}"
                if key not in seen_entries:
                    seen_entries.add(key)
                    ewallets.append(
                        {
                            "method": f"E-wallet {e_match.group(1).upper()}",
                            "detail": digits,
                            "holder": holder or "-",
                        }
                    )

    qris_nmids = sorted(set(_QRIS_NMID_RE.findall(combined)))[:5]
    has_qris_kw = "qris" in combined.lower()

    for m_va in _VA_RE.finditer(text):
        digits = re.sub(r"[^\d]", "", m_va.group(1))
        if len(digits) >= 8:
            prefix = digits[:4]
            key = f"va:{digits}"
            if key not in seen_entries:
                seen_entries.add(key)
                va_list.append({"prefix": prefix, "detail": digits})

    return {
        "banks": banks[:10],
        "ewallets": ewallets[:10],
        "qris_nmids": qris_nmids,
        "has_qris_mention": has_qris_kw or bool(qris_nmids),
        "virtual_accounts": va_list[:6],
    }


def _dns_lookup_sync(host: str) -> dict[str, Any]:
    a_records: list[str] = []
    ns_records: list[str] = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    try:
        ans_a = resolver.resolve(host, "A")
        a_records = sorted({str(r) for r in ans_a})
    except Exception:
        pass
    # Walk up to apex for NS if needed
    parts = host.split(".")
    candidates = [host]
    if len(parts) > 2:
        candidates.append(".".join(parts[-2:]))
        if len(parts) > 3 and parts[-2] in ("co", "go", "ac", "sch", "or", "web", "net"):
            candidates.append(".".join(parts[-3:]))
    for dom in candidates:
        try:
            ans_ns = resolver.resolve(dom, "NS")
            ns_records = sorted({str(r).rstrip(".").lower() for r in ans_ns})
            if ns_records:
                break
        except Exception:
            continue
    return {"a_records": a_records, "ns_records": ns_records}


def _tls_cert_sync(host: str) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                return {
                    "sans": sans[:30],
                    "not_before": cert.get("notBefore", ""),
                    "not_after": cert.get("notAfter", ""),
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "",
                }
    except Exception:
        return {"sans": [], "not_before": "", "not_after": "", "issuer": ""}


async def _lookup_rdap_whois(client: httpx.AsyncClient, host: str) -> dict[str, Any]:
    parts = host.split(".")
    apex = ".".join(parts[-2:]) if len(parts) >= 2 else host
    if len(parts) >= 3 and parts[-2] in ("co", "go", "ac", "sch", "or", "web", "net"):
        apex = ".".join(parts[-3:])
    try:
        r = await client.get(f"https://rdap.org/domain/{apex}", timeout=7.0, follow_redirects=True)
        if r.status_code != 200:
            return {"apex": apex, "registrar": "", "abuse_email": "", "created": "", "updated": ""}
        data = r.json()
        events = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events", [])}
        registrar = ""
        abuse_email = ""
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            vcard = ent.get("vcardArray", [None, []])[1] if isinstance(ent.get("vcardArray"), list) else []
            for item in vcard:
                if isinstance(item, list) and len(item) >= 4:
                    if item[0] == "fn" and "registrar" in roles and not registrar:
                        registrar = str(item[3])
                    if item[0] == "email" and not abuse_email:
                        abuse_email = str(item[3])
            for sub in ent.get("entities", []):
                sub_roles = sub.get("roles", [])
                sub_vcard = sub.get("vcardArray", [None, []])[1] if isinstance(sub.get("vcardArray"), list) else []
                for item in sub_vcard:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "email" and "abuse" in sub_roles:
                        abuse_email = str(item[3])
        return {
            "apex": apex,
            "registrar": registrar,
            "abuse_email": abuse_email,
            "created": events.get("registration", ""),
            "updated": events.get("last changed", ""),
        }
    except Exception:
        return {"apex": apex, "registrar": "", "abuse_email": "", "created": "", "updated": ""}


async def _lookup_ip_asn(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    if not ip:
        return {"ip": "", "asn": "", "org": "", "country": ""}
    try:
        r = await client.get(f"https://ipwho.is/{ip}", timeout=6.0)
        if r.status_code == 200:
            d = r.json()
            conn = d.get("connection") or {}
            return {
                "ip": ip,
                "asn": f"AS{conn.get('asn')}" if conn.get("asn") else "",
                "org": conn.get("org") or conn.get("isp") or "",
                "country": d.get("country_code") or "",
            }
    except Exception:
        pass
    return {"ip": ip, "asn": "", "org": "", "country": ""}


async def _lookup_urlscan_permalink(client: httpx.AsyncClient, host: str) -> str:
    try:
        r = await client.get(
            f"https://urlscan.io/api/v1/search/?q=page.domain:{host}&size=1",
            timeout=6.0,
        )
        if r.status_code == 200:
            results = r.json().get("results", [])
            if results:
                return results[0].get("result") or ""
    except Exception:
        pass
    return ""


async def capture_screenshots_playwright(
    finding_id: int,
    urls_to_capture: list[tuple[str, str]],  # [(slot_name, url), ...]
) -> list[dict[str, str]]:
    """Capture genuine unedited viewport screenshots using Playwright Chromium if available."""
    captured: list[dict[str, str]] = []
    try:
        from playwright.async_api import async_playwright
    except Exception:
        return captured

    out_dir = SCREENSHOT_DIR / str(finding_id)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            context = await browser.new_context(
                viewport={"width": 1440, "height": 900},
                user_agent=DESKTOP_UA,
                ignore_https_errors=True,
            )
            for slot_name, target_url in urls_to_capture[:3]:
                v = validate_and_canonicalize(target_url)
                if not v.is_valid or not v.host:
                    continue
                ok_dns, _ = await check_public_dns(v.host)
                if not ok_dns:
                    continue
                page = await context.new_page()
                try:
                    await page.goto(target_url, wait_until="domcontentloaded", timeout=15000)
                    await page.wait_for_timeout(1500)
                    fname = f"{slot_name}.png"
                    fpath = out_dir / fname
                    await page.screenshot(path=str(fpath), full_page=False)
                    captured.append(
                        {
                            "slot": slot_name,
                            "filename": fname,
                            "url": page.url,
                            "captured_at": _wib_now_str(),
                        }
                    )
                except Exception:
                    pass
                finally:
                    await page.close()
            await browser.close()
    except Exception:
        return captured
    return captured


async def run_deep_forensics(
    finding_id: int,
    target_url: str,
    take_screenshots: bool = True,
) -> dict[str, Any]:
    """Perform passive forensic collection for Hackathon 303 Dossier & claims.json."""
    v = validate_and_canonicalize(target_url)
    if not v.is_valid or not v.submit_url or not v.host:
        raise ValueError("URL tidak valid untuk pemeriksaan forensik.")

    host = v.host
    ok_dns, dns_err = await check_public_dns(host)
    if not ok_dns:
        raise ValueError(dns_err or "DNS gagal.")

    dns_info, tls_info = await asyncio.gather(
        asyncio.to_thread(_dns_lookup_sync, host),
        asyncio.to_thread(_tls_cert_sync, host),
    )

    parsed_root = urlsplit(v.submit_url)
    base_root = f"{parsed_root.scheme}://{parsed_root.netloc}"

    async with httpx.AsyncClient(verify=False, http2=False, follow_redirects=False) as client:
        # 1. Main page + redirect hop trace
        hops: list[dict[str, Any]] = []
        curr = v.submit_url
        main_resp: httpx.Response | None = None
        for idx in range(MAX_REDIRECT_HOPS + 1):
            try:
                r = await client.get(
                    curr,
                    headers={"User-Agent": DESKTOP_UA, "Accept-Language": "id-ID,id;q=0.9"},
                    timeout=12.0,
                )
                qs = parse_qs(urlsplit(curr).query)
                hops.append(
                    {
                        "hop": idx + 1,
                        "url": curr,
                        "status": r.status_code,
                        "clickid": qs.get("clickid", [""])[0],
                        "utm_source": qs.get("utm_source", [""])[0],
                    }
                )
                main_resp = r
                if r.is_redirect and "location" in r.headers:
                    nxt = urljoin(curr, r.headers["location"].strip())
                    nv = validate_and_canonicalize(nxt)
                    if not nv.is_valid or not nv.host:
                        break
                    ok_n, _ = await check_public_dns(nv.host)
                    if not ok_n:
                        break
                    curr = nxt
                    continue
                break
            except Exception as exc:
                hops.append({"hop": idx + 1, "url": curr, "status": None, "error": str(exc)[:80]})
                break

        main_html = ""
        raw_headers: dict[str, str] = {}
        final_url = v.submit_url
        status_code = None
        if main_resp is not None:
            status_code = main_resp.status_code
            final_url = str(main_resp.url)
            raw_headers = {k.lower(): val for k, val in main_resp.headers.items()}
            main_html = main_resp.content[:MAX_BODY_BYTES].decode(main_resp.encoding or "utf-8", errors="replace")

        soup = BeautifulSoup(main_html, "lxml") if main_html else None
        main_text = soup.get_text("\n", strip=True) if soup else ""

        # 2. Favicon mmh3 hash
        favicon_url = f"{base_root}/favicon.ico"
        if soup:
            icon_tag = soup.find("link", rel=lambda r: r and any("icon" in x.lower() for x in (r if isinstance(r, list) else [r])))
            if icon_tag and icon_tag.get("href"):
                favicon_url = urljoin(final_url, icon_tag["href"].strip())

        favicon_hash: int | None = None
        try:
            f_val = validate_and_canonicalize(favicon_url)
            if f_val.is_valid and f_val.host:
                ok_f, _ = await check_public_dns(f_val.host)
                if ok_f:
                    r_fav = await client.get(favicon_url, timeout=6.0, follow_redirects=True)
                    if r_fav.status_code == 200 and r_fav.content:
                        favicon_hash = compute_favicon_mmh3(r_fav.content[:200_000])
        except Exception:
            pass

        # 3. RDAP WHOIS, ASN, and urlscan permalink in parallel
        primary_ip = dns_info["a_records"][0] if dns_info["a_records"] else ""
        rdap_info, asn_info, urlscan_permalink = await asyncio.gather(
            _lookup_rdap_whois(client, host),
            _lookup_ip_asn(client, primary_ip),
            _lookup_urlscan_permalink(client, host),
        )

        # 4. Inspect public subpages (mirrors, deposit/bank, rtp/robots/sitemap)
        mirror_links: list[str] = []
        apk_links: list[str] = []
        deposit_page_url: str | None = None
        mirror_page_url: str | None = None
        rtp_page_url: str | None = None
        all_subpage_text = main_text
        all_subpage_html = main_html
        public_checks: list[dict[str, Any]] = []

        # Discover candidate subpage URLs from homepage anchors
        if soup:
            for a in soup.find_all("a", href=True):
                href = urljoin(final_url, a["href"].strip())
                low_h = href.lower()
                low_t = a.get_text(" ", strip=True).lower()
                if low_h.endswith(".apk") or "apk" in low_h or "download apk" in low_t:
                    if href not in apk_links:
                        apk_links.append(href)
                if any(w in low_h or w in low_t for w in ("alternatif", "mirror", "link-alt")):
                    if not mirror_page_url and href.startswith(base_root):
                        mirror_page_url = href
                    elif href.startswith(("http://", "https://")) and host not in low_h:
                        mirror_links.append(href)
                if any(w in low_h or w in low_t for w in ("deposit", "kasir", "bank", "topup")) and href.startswith(base_root):
                    if not deposit_page_url:
                        deposit_page_url = href
                if "/rtp" in low_h and href.startswith(base_root) and not rtp_page_url:
                    rtp_page_url = href

        probe_targets: list[tuple[str, str]] = []
        if mirror_page_url:
            probe_targets.append(("mirror", mirror_page_url))
        else:
            for p in _PUBLIC_SUBPATHS_MIRROR:
                probe_targets.append(("mirror", f"{base_root}{p}"))

        if deposit_page_url:
            probe_targets.append(("deposit", deposit_page_url))
        else:
            for p in _PUBLIC_SUBPATHS_DEPOSIT[:3]:
                probe_targets.append(("deposit", f"{base_root}{p}"))

        for p in _PUBLIC_SUBPATHS_INFO:
            probe_targets.append(("info", f"{base_root}{p}"))

        seen_sub: set[str] = set()
        for kind, sub_url in probe_targets:
            if sub_url in seen_sub:
                continue
            seen_sub.add(sub_url)
            try:
                rs = await client.get(sub_url, timeout=6.0, headers={"User-Agent": DESKTOP_UA})
                public_checks.append(
                    {
                        "path": urlsplit(sub_url).path or "/",
                        "status": rs.status_code,
                        "note": f"Ukuran {len(rs.content)} bytes" if rs.status_code == 200 else "Tidak tersedia",
                    }
                )
                if rs.status_code == 200 and rs.content:
                    txt = rs.content[:300_000].decode(rs.encoding or "utf-8", errors="replace")
                    if kind == "mirror":
                        mirror_page_url = sub_url
                        msoup = BeautifulSoup(txt, "lxml")
                        for a in msoup.find_all("a", href=True):
                            u = urljoin(sub_url, a["href"].strip())
                            uv = validate_and_canonicalize(u)
                            if uv.is_valid and uv.host and uv.host != host and u not in mirror_links:
                                mirror_links.append(u)
                    if kind == "deposit":
                        deposit_page_url = sub_url
                    if kind in ("mirror", "deposit", "info"):
                        sub_soup = BeautifulSoup(txt, "lxml")
                        all_subpage_text += "\n" + sub_soup.get_text("\n", strip=True)
                        all_subpage_html += "\n" + txt
            except Exception:
                continue

    trackers = extract_trackers_from_html(all_subpage_html)
    gambling_elements = extract_gambling_elements(all_subpage_html, all_subpage_text)
    payments = extract_payment_instruments(all_subpage_text, all_subpage_html)

    screenshots: list[dict[str, str]] = []
    if take_screenshots:
        shot_targets: list[tuple[str, str]] = [("main", final_url)]
        if mirror_page_url:
            shot_targets.append(("link_alt", mirror_page_url))
        if deposit_page_url:
            shot_targets.append(("deposit", deposit_page_url))
        screenshots = await capture_screenshots_playwright(finding_id, shot_targets)

    return {
        "collected_at": _wib_iso(),
        "seed_domain": host,
        "submit_url": v.submit_url,
        "final_url": final_url,
        "http_status": status_code,
        "headers": raw_headers,
        "dns": dns_info,
        "asn": asn_info,
        "rdap": rdap_info,
        "tls": tls_info,
        "favicon_url": favicon_url,
        "favicon_mmh3": favicon_hash,
        "urlscan_permalink": urlscan_permalink,
        "redirect_hops": hops,
        "trackers": trackers,
        "gambling_elements": gambling_elements,
        "payments": payments,
        "mirror_page_url": mirror_page_url,
        "mirror_links": mirror_links[:20],
        "apk_links": apk_links[:10],
        "deposit_page_url": deposit_page_url,
        "rtp_page_url": rtp_page_url,
        "public_checks": public_checks,
        "screenshots": screenshots,
    }
