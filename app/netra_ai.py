from __future__ import annotations

import json
import os
from typing import Any

import httpx

DEFAULT_NETRA_BASE_URL = "https://api.netraruntime.com/v1"
DEFAULT_NETRA_MODEL = "deepseek/deepseek-v4.1-flash:uncensored"


def is_netra_configured() -> bool:
    return bool(os.getenv("NETRA_API_KEY", "").strip())


async def analyze_with_netra(
    finding: dict[str, Any],
    forensics: dict[str, Any],
) -> dict[str, Any] | None:
    """Use Netra Runtime (DeepSeek) to classify and draft a formal Dossier summary."""
    api_key = os.getenv("NETRA_API_KEY", "").strip()
    if not api_key:
        return None

    base_url = os.getenv("NETRA_BASE_URL", DEFAULT_NETRA_BASE_URL).rstrip("/")
    model = os.getenv("NETRA_MODEL", DEFAULT_NETRA_MODEL)

    payments = forensics.get("payments") or {}
    trackers = forensics.get("trackers") or {}
    ge = forensics.get("gambling_elements") or {}
    rdap = forensics.get("rdap") or {}
    asn = forensics.get("asn") or {}

    context_payload = {
        "seed_domain": forensics.get("seed_domain") or finding.get("host"),
        "http_status": forensics.get("http_status") or finding.get("status_code"),
        "title": finding.get("title", ""),
        "category_heuristic": finding.get("category", ""),
        "gambling_elements": ge,
        "payments_public": {
            "banks": payments.get("banks", [])[:5],
            "ewallets": payments.get("ewallets", [])[:5],
            "qris_nmids": payments.get("qris_nmids", [])[:3],
            "virtual_accounts": payments.get("virtual_accounts", [])[:3],
        },
        "trackers": trackers,
        "mirror_links_count": len(forensics.get("mirror_links") or []),
        "asn": asn,
        "registrar": rdap.get("registrar", ""),
        "evidence_snippet": (finding.get("evidence_snippet") or "")[:600],
    }

    system_prompt = (
        "Anda adalah analis forensik OSINT Hackathon 303 Berantas Web Ilegal. "
        "Berdasarkan data observasi mentah yang diberikan, hasilkan JSON valid saja tanpa markdown fence dengan field:\n"
        '- "category_claim": salah satu dari "judol", "phishing", "pinjol", "scam"\n'
        '- "ringkasan": 2-4 kalimat Bahasa Indonesia formal dan faktual tentang fungsi situs, elemen ilegal, pembayaran publik (jika ada), dan infrastruktur/klaster, hanya menyebut fakta yang ada di input.\n'
        '- "payment_notes": 1 kalimat singkat tentang instrumen pembayaran publik (atau "Tidak terdeteksi pada halaman publik." jika kosong).\n'
        '- "legal_notes": 1 kalimat singkat tentang klaim lisensi/legalitas footer jika ada.\n'
    )

    try:
        async with httpx.AsyncClient(timeout=25.0) as client:
            resp = await client.post(
                f"{base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "temperature": 0.2,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": json.dumps(context_payload, ensure_ascii=False)},
                    ],
                },
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            content = (
                data.get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
                .strip()
            )
            # Strip optional markdown code fences
            if content.startswith("```"):
                content = content.strip("`")
                if content.startswith("json"):
                    content = content[4:].strip()
            parsed = json.loads(content)
            return {
                "category_claim": str(parsed.get("category_claim") or "judol"),
                "ringkasan": str(parsed.get("ringkasan") or ""),
                "payment_notes": str(parsed.get("payment_notes") or ""),
                "legal_notes": str(parsed.get("legal_notes") or ""),
                "model_id": f"{model} via {base_url.replace('https://', '').split('/')[0]}",
            }
    except Exception:
        return None
