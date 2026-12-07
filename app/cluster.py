from __future__ import annotations

import hashlib
from typing import Any

from app.validator import validate_and_canonicalize


def build_cluster_analysis(
    seed_domain: str,
    forensics: dict[str, Any],
    other_dossiers: list[dict[str, Any]] | None = None,
    extra_domains: list[str] | None = None,
) -> dict[str, Any]:
    """Group related domains by independent signal classes: konten/tracker, sertifikat, and infra."""
    seed_host = seed_domain.lower().strip()
    fav_hash = forensics.get("favicon_mmh3")
    trackers = forensics.get("trackers") or {}
    seed_tracker_ids = set(
        (trackers.get("ga_ids") or [])
        + (trackers.get("gtm_ids") or [])
        + (trackers.get("adsense_ids") or [])
        + (trackers.get("meta_pixels") or [])
    )
    primary_tracker = next(iter(sorted(seed_tracker_ids)), "-")
    tls_sans = {s.lower().lstrip("*.") for s in ((forensics.get("tls") or {}).get("sans") or [])}
    seed_ns = set((forensics.get("dns") or {}).get("ns_records") or [])
    seed_ips = set((forensics.get("dns") or {}).get("a_records") or [])

    members: dict[str, dict[str, Any]] = {
        seed_host: {
            "domain": seed_host,
            "favicon_mmh3": fav_hash if fav_hash is not None else "-",
            "tracker_id": primary_tracker,
            "classes": set(["konten"] + (["sertifikat"] if tls_sans else []) + (["infra"] if seed_ips or seed_ns else [])),
        }
    }

    def _add_domain(dom: str, fav: Any, trk: str, cls_name: str) -> None:
        d = dom.lower().strip()
        if not d or d == seed_host:
            return
        if d not in members:
            members[d] = {
                "domain": d,
                "favicon_mmh3": fav if fav is not None else "-",
                "tracker_id": trk or "-",
                "classes": set(),
            }
        members[d]["classes"].add(cls_name)
        if members[d]["favicon_mmh3"] == "-" and fav is not None:
            members[d]["favicon_mmh3"] = fav
        if members[d]["tracker_id"] == "-" and trk and trk != "-":
            members[d]["tracker_id"] = trk

    # 1. Mirrors found directly on /link-alternatif or outbound
    for u in forensics.get("mirror_links") or []:
        v = validate_and_canonicalize(u)
        if v.host and v.host != seed_host:
            _add_domain(v.host, fav_hash, primary_tracker, "konten")

    # 2. SAN domains on the same TLS cert (excluding wildcard prefix & generic CDN hostnames)
    for san in tls_sans:
        if san != seed_host and "." in san and not san.endswith(("cloudflare.com", "cloudflaressl.com", "pages.dev")):
            _add_domain(san, None, "-", "sertifikat")

    # 3. Cross-match against other dossiers stored in SQLite
    for other in other_dossiers or []:
        of = other.get("forensics") or {}
        ohost = (of.get("seed_domain") or "").lower().strip()
        if not ohost or ohost == seed_host:
            continue
        ofav = of.get("favicon_mmh3")
        otrk = of.get("trackers") or {}
        otrk_ids = set(
            (otrk.get("ga_ids") or [])
            + (otrk.get("gtm_ids") or [])
            + (otrk.get("adsense_ids") or [])
            + (otrk.get("meta_pixels") or [])
        )
        o_first_trk = next(iter(sorted(otrk_ids)), "-")
        osans = {s.lower().lstrip("*.") for s in ((of.get("tls") or {}).get("sans") or [])}
        ons = set((of.get("dns") or {}).get("ns_records") or [])
        oips = set((of.get("dns") or {}).get("a_records") or [])

        if fav_hash is not None and ofav == fav_hash:
            _add_domain(ohost, ofav, o_first_trk, "konten")
        if seed_tracker_ids and (seed_tracker_ids & otrk_ids):
            shared_t = next(iter(sorted(seed_tracker_ids & otrk_ids)))
            _add_domain(ohost, ofav, shared_t, "konten")
        if tls_sans and (tls_sans & osans):
            _add_domain(ohost, ofav, o_first_trk, "sertifikat")
        if (seed_ips and (seed_ips & oips)) or (seed_ns and (seed_ns & ons) and not any("cloudflare.com" in n for n in (seed_ns & ons))):
            _add_domain(ohost, ofav, o_first_trk, "infra")

    # 4. User-added manual cluster domains
    for raw_dom in extra_domains or []:
        v = validate_and_canonicalize(raw_dom)
        if v.host and v.host != seed_host:
            _add_domain(v.host, None, "-", "konten")

    member_list = []
    all_classes: set[str] = set()
    for d_info in members.values():
        cls_sorted = sorted(d_info["classes"])
        all_classes.update(cls_sorted)
        member_list.append(
            {
                "domain": d_info["domain"],
                "favicon_mmh3": d_info["favicon_mmh3"],
                "tracker_id": d_info["tracker_id"],
                "signal_classes": ", ".join(cls_sorted),
            }
        )

    cluster_hash = int(hashlib.sha1(seed_host.encode("utf-8")).hexdigest()[:5], 16) % 99999
    cluster_id = f"CL-{cluster_hash:05d}"

    peer_domains = [m["domain"] for m in member_list if m["domain"] != seed_host]
    qualifies_sig2 = len(peer_domains) >= 1 and (
        fav_hash is not None or bool(seed_tracker_ids) or len(all_classes) >= 2
    )
    qualifies_k3 = len(member_list) >= 3 and len(all_classes) >= 2

    return {
        "cluster_id": cluster_id,
        "total_domains": len(member_list),
        "independent_classes": sorted(all_classes),
        "members": member_list,
        "peer_domains": peer_domains,
        "qualifies_sig2": qualifies_sig2,
        "qualifies_k3": qualifies_k3,
    }
