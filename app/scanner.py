from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.analyzer import AnalysisOutput, FetchedSnapshot, analyze_snapshots
from app.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_TIMEOUT_SECONDS,
    DESKTOP_UA,
    GOOGLEBOT_UA,
    MAX_BODY_BYTES,
    MAX_REDIRECT_HOPS,
)
from app.validator import ValidationResult, validate_and_canonicalize


@dataclass
class ScanOptions:
    concurrency: int = DEFAULT_CONCURRENCY
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    check_cloaking: bool = True
    discover_outbound: bool = False
    max_discovered_per_seed: int = 10
    discover_subdomains_crt: bool = False
    check_sitemap: bool = False
    verify_ssl: bool = False  # Many illegal sites have expired/self-signed certs
    proxy_url: str | None = None
    request_delay_ms: int = 0
    dns_precheck: bool = True


@dataclass
class ScanItemResult:
    raw_input: str
    validation: ValidationResult
    analysis: AnalysisOutput | None
    status_code: int | None
    final_url: str | None
    elapsed_ms: int
    source: str = "seed"  # seed, outbound, crt_sh, sitemap

    def to_dict(self) -> dict:
        v = self.validation
        a = self.analysis
        return {
            "raw_input": self.raw_input,
            "source": self.source,
            "is_valid_rule": v.is_valid,
            "rule_reasons": list(v.reasons),
            "submit_url": v.submit_url,
            "canonical_url": v.canonical_url,
            "host": v.host,
            "status_code": self.status_code,
            "final_url": self.final_url,
            "elapsed_ms": self.elapsed_ms,
            "score": a.score if a else 0,
            "severity": a.severity if a else ("INVALID_RULE" if not v.is_valid else "ERROR"),
            "category": a.category if a else "Tidak Lolos Aturan URL",
            "description": a.description if a else "; ".join(v.reasons),
            "title": a.title if a else "",
            "meta_description": a.meta_description if a else "",
            "matched_signals": a.matched_signals if a else [],
            "redirect_chain": a.redirect_chain if a else [],
            "cloaking_detected": a.cloaking_detected if a else False,
            "is_public_institution_compromise": a.is_public_institution_compromise if a else False,
            "discovered_links": a.discovered_links if a else [],
            "evidence_snippet": a.evidence_snippet if a else "",
        }


def _resolve_public_host_sync(host: str) -> tuple[bool, str | None]:
    """Resolve DNS and reject NXDOMAIN or private/loopback/link-local IPs (anti-SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, "DNS tidak ditemukan (domain mati / NXDOMAIN)"
    except Exception as exc:
        return False, f"DNS gagal: {type(exc).__name__}"

    if not infos:
        return False, "DNS tidak mengembalikan alamat IP"

    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return False, f"Diblokir demi keamanan: DNS mengarah ke IP internal/privat ({ip_str})"
    return True, None


async def check_public_dns(host: str) -> tuple[bool, str | None]:
    return await asyncio.to_thread(_resolve_public_host_sync, host)


async def _fetch_with_redirects(
    client: httpx.AsyncClient,
    start_url: str,
    user_agent: str,
    timeout: float,
    check_dns: bool = True,
) -> FetchedSnapshot:
    started = time.perf_counter()
    current_url = start_url
    redirect_chain: list[str] = []
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    }

    try:
        last_resp: httpx.Response | None = None
        for _ in range(MAX_REDIRECT_HOPS + 1):
            resp = await client.get(
                current_url,
                headers=headers,
                follow_redirects=False,
                timeout=timeout,
            )
            last_resp = resp
            if resp.is_redirect and "location" in resp.headers:
                next_raw = urljoin(current_url, resp.headers["location"].strip())
                next_val = validate_and_canonicalize(next_raw)
                # Guard against redirects to localhost/IP/non-http
                if not next_val.is_valid or not next_val.host:
                    redirect_chain.append(next_raw)
                    break
                if check_dns:
                    ok_dns, _ = await check_public_dns(next_val.host)
                    if not ok_dns:
                        redirect_chain.append(next_raw)
                        break
                if next_raw not in redirect_chain:
                    redirect_chain.append(next_raw)
                current_url = next_raw
                continue
            break

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        if last_resp is None:
            return FetchedSnapshot(
                url=start_url,
                final_url=current_url,
                status_code=None,
                error="Tidak ada respons HTTP",
                elapsed_ms=elapsed_ms,
            )

        content_type = (last_resp.headers.get("content-type") or "").lower()
        html = ""
        if any(ct in content_type for ct in ("text/", "html", "xml", "xhtml", "json")) or not content_type:
            raw_bytes = last_resp.content[:MAX_BODY_BYTES]
            encoding = last_resp.encoding or "utf-8"
            html = raw_bytes.decode(encoding, errors="replace")

        return FetchedSnapshot(
            url=start_url,
            final_url=str(last_resp.url),
            status_code=last_resp.status_code,
            headers={k.lower(): v for k, v in last_resp.headers.items()},
            html=html,
            redirect_chain=redirect_chain,
            elapsed_ms=elapsed_ms,
        )
    except httpx.ConnectError as exc:
        # Fallback to http:// if https:// failed on TLS/connection
        if start_url.startswith("https://"):
            http_url = "http://" + start_url[len("https://"):]
            return await _fetch_with_redirects(
                client, http_url, user_agent, timeout, check_dns=check_dns
            )
        return FetchedSnapshot(
            url=start_url,
            final_url=current_url,
            status_code=None,
            redirect_chain=redirect_chain,
            error=f"Koneksi gagal: {type(exc).__name__}",
            elapsed_ms=int((time.perf_counter() - started) * 1000),
        )
    except Exception as exc:
        return FetchedSnapshot(
            url=start_url,
            final_url=current_url,
            status_code=None,
            redirect_chain=redirect_chain,
            error=f"{type(exc).__name__}: {str(exc)[:120]}",
            elapsed_ms=int((time.perf_counter() - started) * 1000),
        )


async def discover_subdomains_from_crt(
    client: httpx.AsyncClient,
    domain: str,
    limit: int = 25,
) -> list[str]:
    """Discover subdomains via HackerTarget hostsearch + crt.sh fallback."""
    base = domain.lower()
    if base.startswith("www."):
        base = base[4:]
    found: list[str] = []
    seen: set[str] = {base}

    # 1. Fast HackerTarget hostsearch
    try:
        r_ht = await client.get(
            f"https://api.hackertarget.com/hostsearch/?q={base}",
            timeout=8.0,
            headers={"User-Agent": DESKTOP_UA},
        )
        if r_ht.status_code == 200 and "error" not in r_ht.text.lower()[:40]:
            for line in r_ht.text.splitlines():
                host_part = line.split(",", 1)[0].strip().lower()
                if host_part and host_part not in seen and host_part.endswith(f".{base}"):
                    val = validate_and_canonicalize(f"https://{host_part}")
                    if val.is_valid and val.submit_url:
                        seen.add(host_part)
                        found.append(val.submit_url)
                        if len(found) >= limit:
                            return found
    except Exception:
        pass

    # 2. crt.sh fallback / supplement
    try:
        resp = await client.get(
            f"https://crt.sh/?q=%.{base}&output=json",
            timeout=10.0,
            headers={"User-Agent": DESKTOP_UA},
        )
        if resp.status_code != 200:
            return found
        data = resp.json()
        if not isinstance(data, list):
            return found
        for row in data:
            name_val = str(row.get("name_value") or "")
            for line in name_val.splitlines():
                sub = line.strip().lstrip("*.").lower()
                if sub and sub not in seen and sub.endswith(f".{base}"):
                    val = validate_and_canonicalize(f"https://{sub}")
                    if val.is_valid and val.submit_url:
                        seen.add(sub)
                        found.append(val.submit_url)
                        if len(found) >= limit:
                            return found
    except Exception:
        pass
    return found


async def discover_sitemap_suspicious_urls(
    client: httpx.AsyncClient,
    base_url: str,
    limit: int = 15,
) -> list[str]:
    """Check sitemap.xml for injected gambling/illegal URLs (common in SEO-poisoned .ac.id/.go.id)."""
    parsed = urlsplit(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    suspicious_words = ("slot", "gacor", "togel", "toto", "maxwin", "rtp", "casino", "judol", "sbobet", "olympus")
    found: list[str] = []
    seen: set[str] = set()
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        try:
            resp = await client.get(f"{root}{path}", timeout=8.0, headers={"User-Agent": GOOGLEBOT_UA})
            if resp.status_code == 200 and "<loc>" in resp.text.lower():
                import re

                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text, re.IGNORECASE):
                    low = loc.lower()
                    if any(w in low for w in suspicious_words):
                        v = validate_and_canonicalize(loc)
                        if v.is_valid and v.submit_url and v.canonical_url not in seen:
                            seen.add(v.canonical_url or "")
                            found.append(v.submit_url)
                            if len(found) >= limit:
                                return found
        except Exception:
            continue
    return found


async def scan_single_target(
    client: httpx.AsyncClient,
    raw_input: str,
    options: ScanOptions,
    source: str = "seed",
) -> ScanItemResult:
    validation = validate_and_canonicalize(raw_input)
    if not validation.is_valid or not validation.submit_url or not validation.host:
        return ScanItemResult(
            raw_input=raw_input,
            validation=validation,
            analysis=None,
            status_code=None,
            final_url=None,
            elapsed_ms=0,
            source=source,
        )

    if options.request_delay_ms > 0:
        await asyncio.sleep(options.request_delay_ms / 1000.0)

    use_dns_guard = options.dns_precheck and not options.proxy_url
    if use_dns_guard:
        ok_dns, dns_err = await check_public_dns(validation.host)
        if not ok_dns:
            err_snap = FetchedSnapshot(
                url=validation.submit_url,
                final_url=validation.submit_url,
                status_code=None,
                error=dns_err or "DNS gagal",
                elapsed_ms=0,
            )
            analysis = analyze_snapshots(
                input_url=validation.submit_url,
                host=validation.host,
                normal=err_snap,
            )
            return ScanItemResult(
                raw_input=raw_input,
                validation=validation,
                analysis=analysis,
                status_code=None,
                final_url=None,
                elapsed_ms=0,
                source=source,
            )

    normal_snap = await _fetch_with_redirects(
        client,
        validation.submit_url,
        DESKTOP_UA,
        options.timeout_seconds,
        check_dns=use_dns_guard,
    )

    bot_snap: FetchedSnapshot | None = None
    if options.check_cloaking and (normal_snap.status_code is not None or normal_snap.html):
        bot_snap = await _fetch_with_redirects(
            client,
            validation.submit_url,
            GOOGLEBOT_UA,
            options.timeout_seconds,
            check_dns=use_dns_guard,
        )

    analysis = analyze_snapshots(
        input_url=validation.submit_url,
        host=validation.host,
        normal=normal_snap,
        bot=bot_snap,
    )

    return ScanItemResult(
        raw_input=raw_input,
        validation=validation,
        analysis=analysis,
        status_code=normal_snap.status_code,
        final_url=normal_snap.final_url,
        elapsed_ms=normal_snap.elapsed_ms,
        source=source,
    )


async def run_batch_scan(
    targets: list[str],
    options: ScanOptions,
    on_result: Callable[[ScanItemResult, int, int], Awaitable[None]] | None = None,
) -> list[ScanItemResult]:
    """Scan a list of URLs/domains concurrently, with optional discovery expansion."""
    # Deduplicate initial targets by canonical form (while keeping invalid ones so user sees why)
    queued: list[tuple[str, str]] = []
    seen_canonical: set[str] = set()
    for raw in targets:
        cleaned = raw.strip()
        if not cleaned:
            continue
        v = validate_and_canonicalize(cleaned)
        if v.is_valid and v.canonical_url:
            if v.canonical_url in seen_canonical:
                continue
            seen_canonical.add(v.canonical_url)
        queued.append((cleaned, "seed"))

    results: list[ScanItemResult] = []
    sem = asyncio.Semaphore(max(1, min(options.concurrency, 25)))
    total_estimate = len(queued)
    completed = 0
    lock = asyncio.Lock()

    client_kwargs: dict = {"verify": options.verify_ssl, "http2": False}
    if options.proxy_url:
        client_kwargs["proxy"] = options.proxy_url

    async with httpx.AsyncClient(**client_kwargs) as client:
        # Optional pre-discovery via crt.sh / sitemap for seed domains
        extra_discovered: list[tuple[str, str]] = []
        if options.discover_subdomains_crt or options.check_sitemap:
            seed_hosts_seen: set[str] = set()
            for raw, _ in queued:
                v = validate_and_canonicalize(raw)
                if not v.is_valid or not v.host or not v.submit_url:
                    continue
                if options.discover_subdomains_crt and v.host not in seed_hosts_seen:
                    seed_hosts_seen.add(v.host)
                    subs = await discover_subdomains_from_crt(client, v.host, limit=15)
                    for sub_url in subs:
                        sv = validate_and_canonicalize(sub_url)
                        if sv.is_valid and sv.canonical_url and sv.canonical_url not in seen_canonical:
                            seen_canonical.add(sv.canonical_url)
                            extra_discovered.append((sub_url, "crt_sh"))
                if options.check_sitemap:
                    smap_urls = await discover_sitemap_suspicious_urls(client, v.submit_url, limit=10)
                    for sm_url in smap_urls:
                        sv = validate_and_canonicalize(sm_url)
                        if sv.is_valid and sv.canonical_url and sv.canonical_url not in seen_canonical:
                            seen_canonical.add(sv.canonical_url)
                            extra_discovered.append((sm_url, "sitemap"))

        all_work = queued + extra_discovered
        total_estimate = len(all_work)

        async def worker(raw: str, source: str) -> ScanItemResult:
            nonlocal completed
            async with sem:
                res = await scan_single_target(client, raw, options, source=source)
            async with lock:
                completed += 1
                results.append(res)
                if on_result:
                    await on_result(res, completed, total_estimate)
            return res

        seed_results = await asyncio.gather(*(worker(r, s) for r, s in all_work))

        # Optional outbound/redirect link expansion from HIGH/CRITICAL/MEDIUM seed hits
        if options.discover_outbound:
            outbound_queue: list[tuple[str, str]] = []
            for res in seed_results:
                if not res.analysis or res.analysis.severity not in ("CRITICAL", "HIGH", "MEDIUM"):
                    continue
                added_for_seed = 0
                for link in res.analysis.discovered_links:
                    lv = validate_and_canonicalize(link)
                    if (
                        lv.is_valid
                        and lv.canonical_url
                        and lv.canonical_url not in seen_canonical
                        and lv.host != (res.validation.host or "")
                    ):
                        seen_canonical.add(lv.canonical_url)
                        outbound_queue.append((link, "outbound"))
                        added_for_seed += 1
                        if added_for_seed >= options.max_discovered_per_seed:
                            break
            if outbound_queue:
                total_estimate += len(outbound_queue)
                await asyncio.gather(*(worker(r, s) for r, s in outbound_queue))

    # Sort highest severity & score first
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "CLEAN": 4, "ERROR": 5, "INVALID_RULE": 6}
    results.sort(key=lambda r: (severity_rank.get(r.to_dict()["severity"], 9), -(r.analysis.score if r.analysis else 0)))
    return results
