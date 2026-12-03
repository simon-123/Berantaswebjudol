from __future__ import annotations

import argparse
import asyncio
import csv
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table

from app.scanner import ScanOptions, run_batch_scan
from app.storage import ScannerStore

console = Console()


async def _run_cli_scan(args: argparse.Namespace) -> None:
    targets: list[str] = []
    if args.file:
        content = Path(args.file).read_text(encoding="utf-8")
        targets.extend(line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#"))
    if args.urls:
        targets.extend(args.urls)

    if not targets:
        console.print("[red]Tidak ada target URL/domain yang diberikan.[/red]")
        return

    opts = ScanOptions(
        concurrency=args.concurrency,
        timeout_seconds=args.timeout,
        check_cloaking=not args.no_cloaking,
        discover_outbound=args.outbound,
        discover_subdomains_crt=args.crt,
        check_sitemap=args.sitemap,
    )

    console.print(f"[cyan]Memulai scan {len(targets)} target...[/cyan]")
    results = await run_batch_scan(targets, opts)

    store = ScannerStore()
    table = Table(title="Hasil Scan GarudaWatch", show_lines=True)
    table.add_column("Severity", style="bold")
    table.add_column("Skor", justify="right")
    table.add_column("URL Submit")
    table.add_column("Bentuk Catat")
    table.add_column("Deskripsi")

    rows_dict = []
    for r in results:
        d = r.to_dict()
        store.upsert_finding(d)
        rows_dict.append(d)
        sev = d["severity"]
        color = {
            "CRITICAL": "red",
            "HIGH": "bright_red",
            "MEDIUM": "yellow",
            "LOW": "dim",
            "CLEAN": "green",
        }.get(sev, "white")
        table.add_row(
            f"[{color}]{sev}[/{color}]",
            str(d["score"]),
            d["submit_url"] or d["raw_input"],
            d["canonical_url"] or "-",
            d["description"][:140] + ("..." if len(d["description"]) > 140 else ""),
        )

    console.print(table)

    if args.output:
        out_path = Path(args.output)
        if out_path.suffix.lower() == ".json":
            out_path.write_text(json.dumps(rows_dict, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            with out_path.open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["severity", "score", "category", "submit_url", "canonical_url", "is_valid_rule", "status_code", "description"])
                for d in rows_dict:
                    w.writerow([
                        d["severity"],
                        d["score"],
                        d["category"],
                        d["submit_url"] or "",
                        d["canonical_url"] or "",
                        d["is_valid_rule"],
                        d["status_code"] or "",
                        d["description"],
                    ])
        console.print(f"[green]Hasil diekspor ke {out_path}[/green]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GarudaWatch — Anti-Judol & Illegal Web Hackathon Scanner")
    sub = parser.add_subparsers(dest="command")

    web_p = sub.add_parser("web", help="Jalankan Web Dashboard (FastAPI)")
    web_p.add_argument("--host", default="127.0.0.1")
    web_p.add_argument("--port", type=int, default=8000)

    scan_p = sub.add_parser("scan", help="Scan URL/domain langsung dari terminal")
    scan_p.add_argument("urls", nargs="*", help="URL atau domain target")
    scan_p.add_argument("-f", "--file", help="File .txt berisi daftar URL/domain (1 per baris)")
    scan_p.add_argument("-o", "--output", help="Simpan hasil ke .csv atau .json")
    scan_p.add_argument("-c", "--concurrency", type=int, default=8)
    scan_p.add_argument("-t", "--timeout", type=float, default=12.0)
    scan_p.add_argument("--no-cloaking", action="store_true", help="Matikan pengecekan Googlebot cloaking")
    scan_p.add_argument("--outbound", action="store_true", help="Crawl link keluar/redirect dari temuan mencurigakan")
    scan_p.add_argument("--crt", action="store_true", help="Cari subdomain via crt.sh")
    scan_p.add_argument("--sitemap", action="store_true", help="Cek injeksi judol di sitemap.xml")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "scan":
        asyncio.run(_run_cli_scan(args))
    else:
        import uvicorn

        host = getattr(args, "host", "127.0.0.1")
        port = getattr(args, "port", 8000)
        uvicorn.run("app.main:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
