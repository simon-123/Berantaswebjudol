from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_URL_LENGTH = 300
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class ValidationResult:
    raw_input: str
    is_valid: bool
    submit_url: str | None
    canonical_url: str | None
    host: str | None
    path: str | None
    scheme: str | None
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "raw_input": self.raw_input,
            "is_valid": self.is_valid,
            "submit_url": self.submit_url,
            "canonical_url": self.canonical_url,
            "host": self.host,
            "path": self.path,
            "scheme": self.scheme,
            "reasons": list(self.reasons),
        }


def _is_ip_literal(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    # Also catch pure integer / hex / dotted-numeric obfuscated IPv4 like 2130706433 or 0x7f.0.0.1
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", cleaned, re.IGNORECASE):
        return True
    parts = cleaned.split(".")
    if len(parts) == 4 and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", p, re.IGNORECASE) for p in parts
    ):
        return True
    return False


def _is_valid_domain(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if "." not in host:
        return False
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    labels = ascii_host.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return False
    # TLD cannot be all-numeric
    if labels[-1].isdigit() or len(labels[-1]) < 2:
        return False
    return True


def validate_and_canonicalize(raw_input: str) -> ValidationResult:
    """Validate an entry and compute its hackathon canonical form ('bentuk catat').

    Hackathon rules:
    - Format: http or https, no port, no username/password, not an IP or localhost, max 300 chars.
    - Canonicalization ('bentuk catat'):
      Strip scheme (http/https), strip leading 'www.', lowercase domain only,
      strip '?query', '#fragment', and trailing '/', while keeping path case-sensitive.
    """
    raw = (raw_input or "").strip()
    reasons: list[str] = []

    if not raw:
        return ValidationResult(
            raw_input=raw_input,
            is_valid=False,
            submit_url=None,
            canonical_url=None,
            host=None,
            path=None,
            scheme=None,
            reasons=("Input kosong.",),
        )

    if any(ch.isspace() for ch in raw):
        reasons.append("URL tidak boleh mengandung spasi atau baris baru.")

    scheme_match = _SCHEME_RE.match(raw)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        rest = scheme_match.group(2)
        if scheme not in ("http", "https"):
            reasons.append(f"Skema harus http atau https (ditemukan '{scheme}').")
        elif not rest.startswith("//"):
            reasons.append("Format skema URL tidak valid (harus 'http://' atau 'https://').")
        candidate = raw
    else:
        scheme = "https"
        candidate = f"https://{raw.lstrip('/')}"

    if len(raw) > MAX_URL_LENGTH:
        reasons.append(f"Input melebihi batas maksimal {MAX_URL_LENGTH} karakter ({len(raw)} karakter).")
    elif len(candidate) > MAX_URL_LENGTH:
        reasons.append(
            f"URL lengkap melebihi batas maksimal {MAX_URL_LENGTH} karakter ({len(candidate)} karakter)."
        )

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        reasons.append(f"Format URL tidak valid: {exc}.")
        return ValidationResult(
            raw_input=raw,
            is_valid=False,
            submit_url=None,
            canonical_url=None,
            host=None,
            path=None,
            scheme=scheme,
            reasons=tuple(reasons),
        )

    # Check userinfo (username / password / '@')
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        reasons.append("URL tidak boleh mengandung nama pengguna atau kata sandi.")

    # Check port explicitly from netloc (after stripping any userinfo)
    host_port = parsed.netloc.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        # IPv6 literal
        if "]:" in host_port:
            reasons.append("URL tidak boleh menyertakan port.")
    elif ":" in host_port:
        reasons.append("URL tidak boleh menyertakan port.")

    host_raw = parsed.hostname or ""
    host_lower = host_raw.lower().rstrip(".")

    if not host_lower:
        reasons.append("Nama domain tidak ditemukan.")
    else:
        if host_lower == "localhost" or host_lower.endswith(".localhost"):
            reasons.append("Tidak boleh menggunakan localhost.")
        elif _is_ip_literal(host_lower):
            reasons.append("Tidak boleh menggunakan alamat IP.")
        elif not _is_valid_domain(host_lower):
            reasons.append(f"Nama domain tidak valid: '{host_raw}'.")

    # Compute canonical URL ("bentuk catat") even if minor validation failed when host exists,
    # unless host itself is missing/unparseable.
    canonical_url: str | None = None
    clean_path = (parsed.path or "").rstrip("/")
    if host_lower and not reasons_prevent_canonical(host_lower):
        canonical_host = host_lower[4:] if host_lower.startswith("www.") else host_lower
        canonical_url = f"{canonical_host}{clean_path}"

    is_valid = len(reasons) == 0 and canonical_url is not None
    submit_url = f"{parsed.scheme.lower()}://{host_lower}{parsed.path}" if is_valid else None
    if is_valid and parsed.query:
        submit_url = f"{submit_url}?{parsed.query}"
    if is_valid and parsed.fragment:
        submit_url = f"{submit_url}#{parsed.fragment}"

    # Re-check submit_url length
    if submit_url and len(submit_url) > MAX_URL_LENGTH:
        is_valid = False
        reasons.append(f"URL submit melebihi {MAX_URL_LENGTH} karakter.")
        submit_url = None

    return ValidationResult(
        raw_input=raw,
        is_valid=is_valid,
        submit_url=submit_url,
        canonical_url=canonical_url,
        host=host_lower or None,
        path=clean_path or "",
        scheme=parsed.scheme.lower() if parsed.scheme else None,
        reasons=tuple(reasons),
    )


def reasons_prevent_canonical(host_lower: str) -> bool:
    return not host_lower or host_lower in ("localhost",) or _is_ip_literal(host_lower)


def canonicalize_for_compare(url: str) -> str | None:
    """Return canonical form ('bentuk catat') if parseable as a domain URL, else None."""
    res = validate_and_canonicalize(url)
    return res.canonical_url if res.is_valid else None
