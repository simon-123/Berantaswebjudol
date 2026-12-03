from __future__ import annotations

import asyncio
import re
from urllib.parse import quote, urlsplit

import httpx

from app.config import DESKTOP_UA, GOOGLEBOT_UA
from app.scanner import check_public_dns, discover_sitemap_suspicious_urls, discover_subdomains_from_crt
from app.validator import validate_and_canonicalize

DEFAULT_HUNT_KEYWORDS = ("slot gacor", "togel online", "maxwin", "rtp live", "slot", "toto")
COMMON_INJECTION_PATHS = (
    "/slot/",
    "/gacor/",
    "/slot-gacor/",
    "/togel/",
    "/rtp-slot/",
    "/toto/",
)
ALLOWED_HUNTER_TLDS = (
    "*",
    ".com",
    ".co.id",
    ".go.id",
    ".ac.id",
    ".sch.id",
    ".id",
    ".net",
    ".org",
    ".xyz",
    ".vip",
    ".site",
    ".pages.dev",
)
_BARE_TLD_NAMES = {t.lstrip(".") for t in ALLOWED_HUNTER_TLDS if t != "*"}


async def hunt_urlscan_live(
    client: httpx.AsyncClient,
    keyword: str,
    tlds: list[str],
    limit: int = 25,
) -> list[str]:
    """Query urlscan.io public search API for live gambling / illegal pages."""
    kw = keyword.strip()
    if not kw:
        return []

    allow_all = "*" in tlds or not tlds
    # Build safe non-wildcard queries supported by urlscan.io
    queries: list[str] = []
    if " " in kw:
        queries.append(f'page.title:"{kw}"')
    else:
        queries.append(f'page.title:"{kw}"')
        queries.append(f"page.title:{kw} AND page.country:ID")

    # Add targeted single-token domain queries for fast TLD hits (com, id, site, vip, xyz, net)
    single_tld_tokens = []
    for t in tlds:
        clean = t.lstrip(".").lower()
        if clean and "." not in clean:
            single_tld_tokens.append(clean)
        elif clean in ("co.id", "go.id", "ac.id", "sch.id"):
            single_tld_tokens.append("id")
    for tok in dict.fromkeys(single_tld_tokens):
        if tok in ("com", "id", "site", "vip", "xyz", "net"):
            queries.append(f'page.title:"{kw}" AND page.domain:{tok}')

    found: list[str] = []
    seen_can: set[str] = set()

    for q in queries[:4]:
        try:
            resp = await client.get(
                f"https://urlscan.io/api/v1/search/?q={quote(q)}&size=30",
                timeout=12.0,
                headers={"User-Agent": DESKTOP_UA},
            )
            if resp.status_code != 200:
                continue
            data = resp.json()
            for item in data.get("results", []):
                page = item.get("page") or {}
                task = item.get("task") or {}
                raw_url = page.get("url") or task.get("url") or ""
                if not raw_url:
                    continue
                v = validate_and_canonicalize(raw_url)
                if not v.is_valid or not v.submit_url or not v.canonical_url or not v.host:
                    continue
                if not allow_all:
                    if not any(v.host == t.lstrip(".") or v.host.endswith(t) for t in tlds if t != "*"):
                        continue
                if v.canonical_url not in seen_can:
                    seen_can.add(v.canonical_url)
                    found.append(v.submit_url)
                    if len(found) >= limit:
                        return found
        except Exception:
            continue

    return found


async def expand_seed_domain_targets(
    client: httpx.AsyncClient,
    raw_seed: str,
    tlds: list[str],
    probe_injection_paths: bool = True,
    limit_per_seed: int = 20,
) -> list[str]:
    """Expand a domain or brand keyword across TLDs, subdomains, sitemaps, and common injection paths."""
    cleaned = raw_seed.strip().lower().lstrip(".")
    if not cleaned or cleaned in _BARE_TLD_NAMES:
        # Ignore bare TLDs like "go.id" or "co.id" accidentally typed as a domain
        return []

    candidates: list[str] = []
    seen_can: set[str] = set()

    def _add(u: str) -> None:
        v = validate_and_canonicalize(u)
        if v.is_valid and v.canonical_url and v.submit_url and v.canonical_url not in seen_can:
            seen_can.add(v.canonical_url)
            candidates.append(v.submit_url)

    # If user gave a brand/word without a dot (e.g. "slot88"), expand across selected TLDs
    if "." not in cleaned and "://" not in cleaned:
        slug = re.sub(r"[^a-z0-9-]", "", cleaned)
        if slug:
            for tld in tlds:
                if tld == "*":
                    continue
                clean_tld = tld if tld.startswith(".") else f".{tld}"
                test_host = f"{slug}{clean_tld}"
                ok_dns, _ = await check_public_dns(test_host)
                if ok_dns:
                    _add(f"https://{test_host}")
        return candidates[:limit_per_seed]

    v = validate_and_canonicalize(cleaned)
    if not v.is_valid or not v.submit_url or not v.host:
        return []

    _add(v.submit_url)

    # 1. Subdomains via HackerTarget / crt.sh
    subs = await discover_subdomains_from_crt(client, v.host, limit=10)
    for s in subs:
        _add(s)

    # 2. Sitemap suspicious URLs
    smap = await discover_sitemap_suspicious_urls(client, v.submit_url, limit=10)
    for sm in smap:
        _add(sm)

    # 3. Robots.txt sitemap hints
    parsed = urlsplit(v.submit_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    try:
        r_rob = await client.get(f"{root}/robots.txt", timeout=6.0, headers={"User-Agent": GOOGLEBOT_UA})
        if r_rob.status_code == 200 and "sitemap:" in r_rob.text.lower():
            for line in r_rob.text.splitlines():
                if line.lower().startswith("sitemap:"):
                    sm_url = line.split(":", 1)[1].strip()
                    if sm_url.startswith(("http://", "https://")):
                        try:
                            r_sm = await client.get(sm_url, timeout=6.0, headers={"User-Agent": GOOGLEBOT_UA})
                            if r_sm.status_code == 200:
                                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r_sm.text, re.I):
                                    if any(k in loc.lower() for k in ("slot", "gacor", "togel", "maxwin", "toto", "judol")):
                                        _add(loc)
                        except Exception:
                            pass
    except Exception:
        pass

    # 4. Optional quick path probe on root domains
    if probe_injection_paths and (parsed.path in ("", "/")):
        for p in COMMON_INJECTION_PATHS:
            _add(f"{root}{p}")

    return candidates[:limit_per_seed]


async def run_auto_hunt(
    keywords: list[str],
    tlds: list[str],
    seed_domains: list[str],
    max_targets: int = 40,
    probe_injection_paths: bool = True,
) -> list[str]:
    """Discover live gambling/illegal candidate URLs via urlscan.io + seed domain audits."""
    valid_tlds = [
        t if (t == "*" or t.startswith(".")) else f".{t}"
        for t in tlds
        if t
    ]
    valid_tlds = [t.lower() for t in valid_tlds if t.lower() in ALLOWED_HUNTER_TLDS] or ["*"]

    clean_kws = [k.strip() for k in keywords if k and k.strip()]
    clean_seeds = [s.strip() for s in seed_domains if s and s.strip()]

    discovered: list[str] = []
    seen: set[str] = set()

    def _collect(urls: list[str]) -> None:
        for u in urls:
            v = validate_and_canonicalize(u)
            if v.is_valid and v.canonical_url and v.submit_url and v.canonical_url not in seen:
                seen.add(v.canonical_url)
                discovered.append(v.submit_url)

    async with httpx.AsyncClient(verify=False, http2=False) as client:
        tasks = []
        for seed in clean_seeds[:15]:
            tasks.append(
                expand_seed_domain_targets(
                    client,
                    seed,
                    valid_tlds,
                    probe_injection_paths=probe_injection_paths,
                    limit_per_seed=15,
                )
            )
        for kw in clean_kws[:6]:
            tasks.append(hunt_urlscan_live(client, kw, valid_tlds, limit=25))

        if tasks:
            batches = await asyncio.gather(*tasks, return_exceptions=True)
            for batch in batches:
                if isinstance(batch, list):
                    _collect(batch)
                    if len(discovered) >= max_targets:
                        break

    return discovered[:max_targets]
