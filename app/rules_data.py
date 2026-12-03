from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SignalRule:
    pattern: re.Pattern[str]
    label: str
    category: str  # judol_core, judol_game, judol_cta, phishing_scam, pinjol_ilegal, context_safe
    weight: int


def _kw(pattern: str, label: str, category: str, weight: int) -> SignalRule:
    return SignalRule(
        pattern=re.compile(pattern, re.IGNORECASE),
        label=label,
        category=category,
        weight=weight,
    )


# Strong Indonesian online gambling (judol) & illegal site indicators
SIGNAL_RULES: tuple[SignalRule, ...] = (
    # Core Indonesian judol terminology
    _kw(r"\bslot\s*gacor\b", "slot gacor", "judol_core", 24),
    _kw(r"\bjudi\s*online\b", "judi online", "judol_core", 18),
    _kw(r"\bsitus\s*(?:slot|judi|togel|taruhan)\b", "situs slot/judi/togel", "judol_core", 24),
    _kw(r"\bagen\s*(?:slot|togel|sbobet|judi|casino)\b", "agen slot/togel/judi", "judol_core", 22),
    _kw(r"\bbandar\s*(?:togel|judi|slot|bola|casino)\b", "bandar togel/judi", "judol_core", 22),
    _kw(r"\brtp\s*(?:live|slot|gacor)\b", "RTP live/slot", "judol_core", 22),
    _kw(r"\bmaxwin\b", "maxwin", "judol_core", 18),
    _kw(r"\bscatter\s*hitam\b", "scatter hitam", "judol_core", 20),
    _kw(r"\bpola\s*gacor\b", "pola gacor", "judol_core", 20),
    _kw(r"\blink\s*alternatif\b", "link alternatif", "judol_core", 14),
    _kw(r"\btoto\s*(?:macau|4d|slot|hk|sgp|sdy)\b", "toto macau/4d/togel", "judol_core", 22),
    _kw(r"\btogel\s*(?:online|hongkong|singapore|sydney|macau|hk|sgp|sdy)\b", "togel online/pasaran", "judol_core", 24),
    _kw(r"\b(?:4d|togel)\b", "togel/4d", "judol_core", 10),
    _kw(r"\bsabung\s*ayam\b", "sabung ayam", "judol_core", 16),
    _kw(r"\b(?:live\s*casino|casino\s*online|bola\s*tangkas|qiu\s*qiu|domino\s*qq|bandarqq)\b", "casino/dominoqq", "judol_core", 18),
    _kw(r"\bbocoran\s*(?:slot|rtp|togel|hk|sgp)\b", "bocoran slot/rtp/togel", "judol_core", 20),

    # Game providers & infamous judol game titles
    _kw(r"\bpragmatic\s*play\b", "Pragmatic Play", "judol_game", 15),
    _kw(r"\bpg\s*soft\b", "PG Soft", "judol_game", 14),
    _kw(r"\bmahjong\s*ways\b", "Mahjong Ways", "judol_game", 16),
    _kw(r"\bgates\s*of\s*olympus\b", "Gates of Olympus", "judol_game", 16),
    _kw(r"\bstarlight\s*princess\b", "Starlight Princess", "judol_game", 15),
    _kw(r"\b(?:sbobet|habanero|spadegaming|joker123|microgaming|slot88|zeus\s*slot|kakek\s*zeus)\b", "provider/brand judol", "judol_game", 16),

    # Transactional / gambling CTA cues
    _kw(r"\b(?:minimal|min\.?)\s*(?:deposit|depo|wd|withdraw)\b", "minimal deposit/WD", "judol_cta", 16),
    _kw(r"\bdeposit\s*(?:pulsa|dana|ovo|gopay|qris)\b", "deposit pulsa/ewallet/QRIS", "judol_cta", 20),
    _kw(r"\b(?:depo|deposit)\s*(?:5k|10k|5000|10\.000|20\.000)\b", "nominal deposit 5k/10k", "judol_cta", 20),
    _kw(r"\bbonus\s*(?:new\s*member|rollingan|cashback|kekalahan|garansi)\b", "bonus new member/rollingan", "judol_cta", 18),
    _kw(r"\bdaftar\s*(?:sekarang|disini|di\s*sini|slot|togel|vip)\b", "CTA daftar slot/togel", "judol_cta", 12),
    _kw(r"\b(?:anti\s*rungkad|rungkad|gampang\s*menang|pasti\s*jp|jackpot\s*besar)\b", "anti rungkad / JP", "judol_cta", 18),
    _kw(r"\b(?:withdraw|wd)\s*(?:cepat|kilat|lunas|tanpa\s*potongan)\b", "withdraw cepat", "judol_cta", 14),
    _kw(r"\b(?:slot\s*deposit|slot\s*qris|slot\s*dana)\b", "slot deposit/QRIS", "judol_cta", 22),

    # Phishing / Scam / Fake Gov / Pinjol Ilegal
    _kw(r"\b(?:cek\s*bansos|bantuan\s*sosial|dana\s*kaget|klaim\s*saldo)\b", "impersonasi bansos/dana kaget", "phishing_scam", 10),
    _kw(r"\b(?:pinjaman\s*online\s*tanpa\s*ktp|pinjol\s*cair\s*cepat|tanpa\s*bi\s*checking|bunga\s*0%\s*cair)\b", "indikasi pinjol ilegal", "pinjol_ilegal", 16),
    _kw(r"\b(?:verifikasi\s*akun\s*bri|brimo\s*blokir|livin\s*mandiri\s*update|bca\s*mobile\s*blokir)\b", "indikasi phishing perbankan", "phishing_scam", 24),
    _kw(r"\b(?:apk\s*(?:mod|slot|hack|cheat|undangan))\b", "APK ilegal/penipuan", "phishing_scam", 14),
)

DOMAIN_SUSPICIOUS_PATTERNS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"(?:slot|gacor|togel|toto|judol|maxwin|jackpot|casino|bet|bola|zeus|mahjong|olympus|scatter|rtp)", re.IGNORECASE), "kata kunci judol pada domain/path", 18),
    (re.compile(r"(?:777|888|999|88|4d|win|hoki|cuan|jp)(?:$|[^a-z0-9])", re.IGNORECASE), "angka/istilah khas domain judol (88/4d/hoki/jp)", 8),
)

SAFE_CONTEXT_PATTERNS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"\b(?:kominfo|komdigi|polri|bareskrim|ppatk|ojk|kementerian|berita|redaksi|wartawan|jurnalis)\b", re.IGNORECASE), "konteks berita/otoritas resmi", 10),
    (re.compile(r"\b(?:pemberantasan|anti[\s-]*judi|bahaya\s*judi|kecanduan\s*judi|blokir\s*situs|kampanye\s*anti)\b", re.IGNORECASE), "konteks edukasi/pemberantasan judi", 16),
    (re.compile(r"\b(?:penelitian|skripsi|jurnal|abstrak|metodologi|daftar\s*pustaka|universitas)\b", re.IGNORECASE), "konteks akademik/penelitian", 12),
)

PROTECTED_PUBLIC_TLDS = (".go.id", ".ac.id", ".sch.id", ".mil.id", ".desa.id")

BIO_LINK_HOSTS = (
    "linktr.ee",
    "heylink.me",
    "s.id",
    "bit.ly",
    "tinyurl.com",
    "bio.link",
    "lynk.id",
    "taplink.cc",
    "beacons.ai",
    "campsite.bio",
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_LEET_WORD_RE = re.compile(r"\b(?=[a-z0-9]*[a-z])(?=[a-z0-9]*\d)[a-z0-9]{3,20}\b", re.IGNORECASE)
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize_obfuscated_text(text: str) -> str:
    """Strip zero-width obfuscation chars and decode common leetspeak words (e.g. sl0t g4c0r)."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)

    def _replace_leet(m: re.Match[str]) -> str:
        word = m.group(0)
        # Keep known game numbers like 4d / slot88 / joker123 intact alongside decoded form
        decoded = word.lower().translate(_LEET_MAP)
        return f"{word} {decoded}" if decoded != word.lower() else word

    return _LEET_WORD_RE.sub(_replace_leet, cleaned)
