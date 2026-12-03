from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from app.rules_data import (
    BIO_LINK_HOSTS,
    DOMAIN_SUSPICIOUS_PATTERNS,
    PROTECTED_PUBLIC_TLDS,
    SAFE_CONTEXT_PATTERNS,
    SIGNAL_RULES,
    normalize_obfuscated_text,
)
from app.validator import validate_and_canonicalize

_META_REFRESH_RE = re.compile(
    r"content\s*=\s*['\"]?\s*\d+\s*;\s*url\s*=\s*([^'\">\s]+)",
    re.IGNORECASE,
)
_JS_REDIRECT_RE = re.compile(
    r"(?:window\.location(?:\.href)?|location\.href|location\.replace|top\.location)\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
    re.IGNORECASE,
)
_ATOB_RE = re.compile(r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]{8,800})['\"]\s*\)")
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass
class FetchedSnapshot:
    url: str
    final_url: str
    status_code: int | None
    headers: dict[str, str] = field(default_factory=dict)
    html: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    error: str | None = None
    elapsed_ms: int = 0


@dataclass
class MatchedSignal:
    label: str
    category: str
    weight: int
    location: str  # title, body, url, redirect, bot_cloaking


@dataclass
class AnalysisOutput:
    score: int
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, CLEAN, ERROR
    category: str
    description: str
    title: str
    meta_description: str
    matched_signals: list[dict]
    redirect_chain: list[str]
    cloaking_detected: bool
    is_public_institution_compromise: bool
    discovered_links: list[str]
    evidence_snippet: str


def _clean_text(text: str, max_len: int = 25000) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()[:max_len]


def extract_html_artifacts(base_url: str, html: str) -> dict:
    if not html:
        return {
            "title": "",
            "meta_description": "",
            "body_text": "",
            "cta_text": "",
            "meta_refresh_urls": [],
            "js_redirect_urls": [],
            "outbound_urls": [],
            "has_amp_link": False,
        }

    soup = BeautifulSoup(html, "lxml")

    title = _clean_text(soup.title.get_text(" ", strip=True), 300) if soup.title else ""

    meta_desc = ""
    for meta in soup.find_all("meta"):
        name = (meta.get("name") or meta.get("property") or "").lower()
        if name in ("description", "og:description", "keywords") and meta.get("content"):
            meta_desc += " " + meta.get("content", "")
    meta_desc = _clean_text(meta_desc, 500)

    meta_refresh_urls: list[str] = []
    for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}):
        raw_tag = str(meta)
        m = _META_REFRESH_RE.search(raw_tag)
        if m:
            meta_refresh_urls.append(urljoin(base_url, m.group(1).strip()))

    js_redirect_urls: list[str] = []
    decoded_script_parts: list[str] = []
    for script in soup.find_all("script"):
        script_txt = script.string or script.get_text() or ""
        for m in _JS_REDIRECT_RE.finditer(script_txt):
            js_redirect_urls.append(m.group(1).strip())
        for m_b64 in _ATOB_RE.finditer(script_txt):
            try:
                decoded = base64.b64decode(m_b64.group(1)).decode("utf-8", errors="ignore")
                if decoded:
                    decoded_script_parts.append(decoded[:500])
                    for u in _URL_IN_TEXT_RE.findall(decoded):
                        js_redirect_urls.append(u.strip())
            except Exception:
                continue

    has_amp_link = bool(soup.find("link", rel=lambda r: r and "amphtml" in r))

    outbound_urls: list[str] = []
    cta_parts: list[str] = []
    seen_out: set[str] = set()
    for tag in soup.find_all(["a", "button"]):
        txt = _clean_text(tag.get_text(" ", strip=True), 120)
        if txt:
            cta_parts.append(txt)
        href = tag.get("href")
        if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
            abs_url = urljoin(base_url, href.strip())
            if abs_url.startswith(("http://", "https://")) and abs_url not in seen_out:
                seen_out.add(abs_url)
                outbound_urls.append(abs_url)

    # Remove script/style for body text
    for noise in soup(["script", "style", "noscript", "svg"]):
        noise.decompose()
    body_text = _clean_text(
        soup.get_text(" ", strip=True) + " " + " ".join(decoded_script_parts),
        30000,
    )

    return {
        "title": title,
        "meta_description": meta_desc,
        "body_text": body_text,
        "cta_text": _clean_text(" | ".join(cta_parts), 4000),
        "meta_refresh_urls": meta_refresh_urls[:10],
        "js_redirect_urls": js_redirect_urls[:10],
        "outbound_urls": outbound_urls[:150],
        "has_amp_link": has_amp_link,
    }


def _match_text_signals(
    text: str,
    location: str,
    multiplier: float = 1.0,
) -> tuple[list[MatchedSignal], set[str]]:
    if not text:
        return [], set()
    normalized = normalize_obfuscated_text(text)
    matched: list[MatchedSignal] = []
    categories: set[str] = set()
    for rule in SIGNAL_RULES:
        if rule.pattern.search(text) or rule.pattern.search(normalized):
            w = max(1, int(round(rule.weight * multiplier)))
            matched.append(
                MatchedSignal(
                    label=rule.label,
                    category=rule.category,
                    weight=w,
                    location=location,
                )
            )
            categories.add(rule.category)
    return matched, categories


def _is_protected_public_host(host: str) -> bool:
    h = host.lower()
    return any(h.endswith(tld) for tld in PROTECTED_PUBLIC_TLDS)


def _is_bio_link_host(host: str) -> bool:
    h = host.lower()
    return any(h == b or h.endswith(f".{b}") for b in BIO_LINK_HOSTS)


def analyze_snapshots(
    input_url: str,
    host: str,
    normal: FetchedSnapshot,
    bot: FetchedSnapshot | None = None,
) -> AnalysisOutput:
    """Analyze fetched normal + optional Googlebot snapshots to produce severity & description."""
    if normal.error and not normal.html and normal.status_code is None:
        return AnalysisOutput(
            score=0,
            severity="ERROR",
            category="Tidak Terjangkau",
            description=f"Gagal mengakses target ({normal.error}). Periksa ulang apakah domain aktif atau terblokir DNS/ISP.",
            title="",
            meta_description="",
            matched_signals=[],
            redirect_chain=normal.redirect_chain,
            cloaking_detected=False,
            is_public_institution_compromise=False,
            discovered_links=[],
            evidence_snippet="",
        )

    norm_art = extract_html_artifacts(normal.final_url or input_url, normal.html)
    bot_art = (
        extract_html_artifacts(bot.final_url or input_url, bot.html)
        if bot and bot.html
        else None
    )

    signals: list[MatchedSignal] = []
    seen_sig_keys: set[tuple[str, str]] = set()
    found_categories: set[str] = set()

    def add_signal(sig: MatchedSignal) -> None:
        key = (sig.label, sig.location)
        if key not in seen_sig_keys:
            seen_sig_keys.add(key)
            signals.append(sig)
            found_categories.add(sig.category)

    # 1. URL / Domain string indicators
    url_blob = f"{input_url} {normal.final_url} {' '.join(normal.redirect_chain)}"
    for pat, label, weight in DOMAIN_SUSPICIOUS_PATTERNS:
        if weight > 0 and pat.search(url_blob):
            add_signal(MatchedSignal(label=label, category="url_pattern", weight=weight, location="url"))

    # 2. Title & Meta (high signal weight)
    title_meta_blob = f"{norm_art['title']} {norm_art['meta_description']}".strip()
    m_title, c_title = _match_text_signals(title_meta_blob, "title/meta", multiplier=1.35)
    for s in m_title:
        add_signal(s)
    found_categories.update(c_title)

    # 3. CTA / Anchor text
    m_cta, c_cta = _match_text_signals(norm_art["cta_text"], "cta", multiplier=1.2)
    for s in m_cta:
        add_signal(s)
    found_categories.update(c_cta)

    # 4. Body text
    m_body, c_body = _match_text_signals(norm_art["body_text"], "body", multiplier=1.0)
    for s in m_body:
        add_signal(s)
    found_categories.update(c_body)

    # 5. Cloaking detection (Googlebot sees gambling/illegal content while normal user doesn't or differs sharply)
    cloaking_detected = False
    if bot_art:
        bot_blob = f"{bot_art['title']} {bot_art['meta_description']} {bot_art['body_text']}"
        m_bot, c_bot = _match_text_signals(bot_blob, "googlebot_cloaking", multiplier=1.25)
        normal_labels = {s.label for s in signals}
        bot_only = [s for s in m_bot if s.label not in normal_labels]
        if bot_only and (
            len(bot_only) >= 2
            or norm_art["title"].lower() != bot_art["title"].lower()
        ):
            cloaking_detected = True
            for s in bot_only:
                add_signal(s)
            found_categories.update(c_bot)

    # 6. Redirects (HTTP redirect chain, meta refresh, JS redirect)
    all_redirect_targets = list(
        dict.fromkeys(
            normal.redirect_chain
            + norm_art["meta_refresh_urls"]
            + norm_art["js_redirect_urls"]
        )
    )
    cross_domain_redirect = False
    for r_url in all_redirect_targets:
        val = validate_and_canonicalize(r_url)
        if val.host and val.host != host and not val.host.endswith(f".{host}"):
            cross_domain_redirect = True
            break
    if cross_domain_redirect:
        add_signal(
            MatchedSignal(
                label="redirect lintas-domain terdeteksi",
                category="redirect",
                weight=10,
                location="redirect",
            )
        )

    # 7. Safe context dampener (news/education/research without strong CTA)
    has_cta = "judol_cta" in found_categories
    safe_dampener = 0
    safe_labels: list[str] = []
    combined_norm_text = f"{title_meta_blob} {norm_art['body_text'][:8000]}"
    for pat, label, penalty in SAFE_CONTEXT_PATTERNS:
        if pat.search(combined_norm_text):
            safe_dampener += penalty
            safe_labels.append(label)
    if has_cta or cloaking_detected:
        # Real gambling pages rarely have genuine anti-gambling context, keep dampener small
        safe_dampener = min(safe_dampener, 10)

    # Compute raw score taking highest weight per unique signal label (prevents title+body double counting)
    max_by_label: dict[str, int] = {}
    for s in signals:
        prev = max_by_label.get(s.label, 0)
        if s.weight > prev:
            max_by_label[s.label] = s.weight
    raw_score = sum(max_by_label.values())

    # Bonus for multi-category co-occurrence (e.g. judol_core + judol_cta + judol_game)
    judol_dims = len(found_categories & {"judol_core", "judol_game", "judol_cta"})
    if judol_dims >= 2:
        raw_score += 12
    if judol_dims == 3:
        raw_score += 10
    if cloaking_detected:
        raw_score += 20

    # When news/anti-gambling context is present with zero CTA/game/cloaking signals,
    # apply stronger dampening so anti-judol articles aren't flagged as illegal sites.
    if safe_dampener > 0 and not has_cta and "judol_game" not in found_categories and not cloaking_detected:
        safe_dampener = int(round(safe_dampener * 1.6))

    is_public_inst = _is_protected_public_host(host)
    is_public_compromise = is_public_inst and (
        (raw_score - safe_dampener) >= 25
        or ("judol_core" in found_categories and safe_dampener < 15)
    )
    if is_public_compromise:
        raw_score += 25

    score = max(0, min(100, raw_score - safe_dampener))

    # Determine severity & category
    if score >= 75 or is_public_compromise:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    elif score >= 10:
        severity = "LOW"
    else:
        severity = "CLEAN"

    is_bio_link = _is_bio_link_host(host)
    if is_public_compromise:
        category = "Situs Resmi Tersusupi (SEO/Defacement)"
    elif is_bio_link and score >= 25:
        category = "Bio-Link / Perantara Web Ilegal"
    elif "phishing_scam" in found_categories and score >= 25:
        category = "Phishing / Penipuan"
    elif "pinjol_ilegal" in found_categories and score >= 25:
        category = "Pinjol Ilegal"
    elif judol_dims >= 1 and score >= 50:
        category = "Judol Aktif"
    elif cross_domain_redirect and score >= 25:
        category = "Redirect Web Ilegal"
    elif score >= 25:
        category = "Mencurigakan"
    elif normal.status_code in (403, 429, 503) and score < 25:
        category = "Terproteksi WAF / Perlu Cek Manual"
    else:
        category = "Bersih / Tidak Terindikasi"

    # Collect valid discovered outbound/redirect URLs
    discovered: list[str] = []
    seen_can: set[str] = set()
    for candidate in all_redirect_targets + norm_art["outbound_urls"]:
        v = validate_and_canonicalize(candidate)
        if v.is_valid and v.submit_url and v.canonical_url and v.canonical_url not in seen_can:
            seen_can.add(v.canonical_url)
            discovered.append(v.submit_url)

    # Build clear Indonesian description for hackathon evaluation
    top_labels = []
    seen_lbl: set[str] = set()
    for s in sorted(signals, key=lambda x: x.weight, reverse=True):
        if s.label not in seen_lbl:
            seen_lbl.add(s.label)
            top_labels.append(f"{s.label} ({s.location})")
        if len(top_labels) >= 6:
            break

    desc_parts: list[str] = []
    desc_parts.append(f"[{severity} - {category}] (Skor {score}/100).")
    if normal.status_code is not None:
        desc_parts.append(f"HTTP {normal.status_code}.")
    if norm_art["title"]:
        desc_parts.append(f"Judul: \"{norm_art['title'][:100]}\".")
    if top_labels:
        desc_parts.append(f"Indikator terdeteksi: {', '.join(top_labels)}.")
    if is_public_compromise:
        desc_parts.append(
            f"PERHATIAN: Domain institusi publik/akademik ({host}) terindikasi disusupi konten ilegal."
        )
    if is_bio_link and discovered:
        desc_parts.append(
            f"Halaman bio-link/perantara ({host}) memuat {len(discovered)} link keluar; cek link tujuan untuk mendapat domain utama."
        )
    if cloaking_detected:
        desc_parts.append(
            "Terdeteksi cloaking: respons untuk Googlebot berbeda dan memuat konten judol/ilegal."
        )
    if cross_domain_redirect and all_redirect_targets:
        desc_parts.append(
            f"Rantai redirect/tujuan: {' -> '.join(all_redirect_targets[:4])}."
        )
    if safe_labels and safe_dampener > 0:
        desc_parts.append(
            f"Catatan konteks aman: {', '.join(safe_labels)} (mengurangi risiko false-positive)."
        )
    if severity in ("CRITICAL", "HIGH"):
        desc_parts.append("Rekomendasi: Sangat layak diverifikasi singkat lalu disubmit.")
    elif severity == "MEDIUM":
        desc_parts.append("Rekomendasi: Cek manual sebentar sebelum submit agar tidak ditolak panitia.")
    elif normal.status_code in (403, 429, 503):
        desc_parts.append("Halaman mengembalikan status blokir/WAF; buka manual di browser untuk memastikan.")
    else:
        desc_parts.append("Tidak ditemukan bukti kuat konten ilegal.")

    snippet_source = norm_art["body_text"] or (bot_art["body_text"] if bot_art else "")
    evidence_snippet = snippet_source[:360]

    return AnalysisOutput(
        score=score,
        severity=severity,
        category=category,
        description=" ".join(desc_parts),
        title=norm_art["title"] or (bot_art["title"] if bot_art else ""),
        meta_description=norm_art["meta_description"],
        matched_signals=[
            {
                "label": s.label,
                "category": s.category,
                "weight": s.weight,
                "location": s.location,
            }
            for s in signals
        ],
        redirect_chain=all_redirect_targets,
        cloaking_detected=cloaking_detected,
        is_public_institution_compromise=is_public_compromise,
        discovered_links=discovered[:100],
        evidence_snippet=evidence_snippet,
    )
