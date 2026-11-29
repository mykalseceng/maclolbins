"""Command-line entry point: `maclolbins scan`, `maclolbins render` and `maclolbins mcp`."""

import argparse
import sys
from pathlib import Path

from maclolbins.catalog import CatalogError, load_catalog
from maclolbins.probe import ProbeError, parallels_command, run_probe
from maclolbins.reports import write_report
from maclolbins.scan import (
    ScanFileError,
    build_scan,
    load_scan,
    rejoin_catalog,
)
from maclolbins.server import build_server
from maclolbins.site import in_report, render_site


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = _parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "mcp":
            return _mcp(args)
        return _render(args)
    except (CatalogError, ProbeError, ScanFileError) as exc:
        print(f"maclolbins: error: {exc}", file=sys.stderr)
        return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="maclolbins",
        description="Enumerate Apple living-off-the-land binaries on a Mac or macOS VM.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan", help="probe a Parallels VM's PATH and write scan.json plus index.html"
    )
    scan.add_argument("--vm", required=True, help="Parallels VM name or UUID (see prlctl list)")
    scan.add_argument(
        "--out", type=Path, default=Path("reports"), help="parent directory for scan output"
    )
    scan.add_argument("--catalog", type=Path, help="catalog TOML (default: packaged catalog)")
    scan.add_argument(
        "--timeout", type=float, default=900, help="seconds to wait for the probe (default 900)"
    )

    render = commands.add_parser("render", help="re-render the site from a saved scan.json")
    render.add_argument("scan_json", type=Path)
    render.add_argument(
        "-o", "--output", type=Path, help="site directory (default: beside scan.json)"
    )
    render.add_argument("--catalog", type=Path, help="catalog TOML (default: packaged catalog)")

    mcp = commands.add_parser("mcp", help="serve scans and the catalog over MCP on stdio")
    mcp.add_argument(
        "--reports",
        type=Path,
        default=Path("reports"),
        help="directory holding scan directories (default: ./reports)",
    )
    mcp.add_argument("--catalog", type=Path, help="catalog TOML (default: packaged catalog)")
    return parser


def _scan(args: argparse.Namespace) -> int:
    catalog = load_catalog(args.catalog)
    print(f"Probing {args.vm} ({len(catalog.capabilities)} capability rules)…", file=sys.stderr)
    probe = run_probe(parallels_command(args.vm), catalog.all_symbols(), args.timeout)
    scan = build_scan(catalog, probe, target=args.vm)

    out_dir = write_report(scan, args.out)

    in_report_count = sum(1 for item in scan["inventory"] if in_report(item, facts=scan["facts"]))
    print(
        f"{in_report_count} Apple binaries in the report out of {len(scan['inventory'])} "
        f"executables on PATH ({', '.join(scan['scan_dirs'])})",
        file=sys.stderr,
    )
    print(out_dir / "index.html")
    return 0


def _render(args: argparse.Namespace) -> int:
    scan = rejoin_catalog(load_scan(args.scan_json), load_catalog(args.catalog))
    out_dir = args.output or args.scan_json.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    print(render_site(scan, out_dir))
    return 0


def _mcp(args: argparse.Namespace) -> int:
    build_server(args.reports.resolve(), load_catalog(args.catalog)).run("stdio")
    return 0
