"""Render a scan result as a browsable Apple-LOLBin report.

The page is `browser.html`, a self-contained column browser over the scanned filesystem. It
reads `window.LOLBINS` from `assets/data.js`, which this module writes. The probe inventories
every executable on the target's default PATH; the report keeps the Apple ones, ranked by how
much capability and privilege evidence each carries.
"""

import json
import shutil
from collections.abc import Mapping
from importlib import resources
from pathlib import Path
from typing import Any

from maclolbins.entitlements import (
    RUNTIME_WEAKENERS,
    explain,
    runtime_weakeners,
    tcc_grant_entitlements,
)
from maclolbins.probe import FileRecord, TccGrant
from maclolbins.scan import (
    PRIVATE_ENTITLEMENTS,
    InventoryItem,
    NoteRef,
    ScanResult,
    TechniqueRef,
)
from maclolbins.tcc import SERVICE_LABELS

# Flags that say a binary runs with, or can reach, more than its caller could. Each counts
# twice a capability in the evidence score.
PRIVILEGE_SIGNALS = (
    "setuid",
    "setgid",
    "private-entitled",
    "tcc-entitled",
    "tcc-granted",
    "weakened-runtime",
    "xpc-server-candidate",
)
SIGNAL_WEIGHT = 2

# Pages written by earlier versions of this renderer, removed when re-rendering over them.
_STALE = ("catalog.html", "inventory.html", "entitlements.html", "report.html")
_STALE_DIRS = ("binaries", "files")


def render_site(scan: ScanResult, out_dir: Path) -> Path:
    """Write the report into out_dir and return the path of its index page.

    Args:
        scan: The scan to render.
        out_dir: Directory to write into; existing report files are replaced.

    Returns:
        The path of index.html.
    """
    index = out_dir / "index.html"
    index.write_text(
        resources.files("maclolbins").joinpath("browser.html").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    assets = out_dir / "assets"
    assets.mkdir(exist_ok=True)
    payload = json.dumps(site_data(scan), separators=(",", ":"), sort_keys=False)
    (assets / "data.js").write_text(f"window.LOLBINS = {payload};\n", encoding="utf-8")

    for name in _STALE:
        (out_dir / name).unlink(missing_ok=True)
    for name in _STALE_DIRS:
        shutil.rmtree(out_dir / name, ignore_errors=True)
    for name in ("site.css", "site.js"):
        (assets / name).unlink(missing_ok=True)
    return index


def site_data(scan: ScanResult) -> dict[str, Any]:
    """Return everything the page needs, as the `window.LOLBINS` object."""
    inventory = [item for item in scan["inventory"] if in_report(item, facts=scan["facts"])]
    notes = {note["name"]: note for note in scan["notes"]}
    capabilities = {cap["id"]: cap for cap in scan["capabilities"]}
    return {
        "facts": scan["facts"],
        "scan_dirs": scan["scan_dirs"],
        "catalog_version": scan["catalog_version"],
        "tool_version": scan["tool_version"],
        "inventoried": len(scan["inventory"]),
        "capabilities": capabilities,
        "notes": notes,
        "inventory": [_file(item, capabilities, notes) for item in inventory],
        "entitlements": _explanations(inventory),
        "tcc": _visible_tcc(scan, inventory),
        "tcc_labels": SERVICE_LABELS,
        "runtime_weakeners": RUNTIME_WEAKENERS,
    }


def dev_tools_installed(facts: Mapping[str, str] | None) -> bool:
    """Whether Xcode or Command Line Tools are configured on the scanned host."""
    developer_dir = (facts or {}).get("developer_dir", "").strip()
    return bool(developer_dir and developer_dir != "none")


def in_report(item: InventoryItem, *, facts: Mapping[str, str] | None = None) -> bool:
    """Whether an inventoried file belongs in the report.

    It must be part of the stock Apple install, shown by a platform signature or by SIP's
    restricted flag (which keeps Apple's unsigned system scripts). Developer-tools shims
    (xcode-select stubs) are excluded when no Xcode or Command Line Tools installation is
    configured (developer_dir == "none"); active shims stay in the report. Evidence does not
    decide inclusion: a binary whose abuse is its normal job (id, base64) shows nothing
    distinctive, so it is listed with a score of 0.
    """
    record = item["file"]
    apple = record["signing"]["platform_binary"] or "restricted" in record["bsd_flags"]
    if not apple:
        return False
    return not (record["is_dev_shim"] and not dev_tools_installed(facts))


def _counted_signals(item: InventoryItem) -> set[str]:
    """Return the privilege signals that contribute to a binary's evidence score.

    Private entitlements already counted under `tcc-entitled` or `weakened-runtime` do not also
    award `private-entitled` unless the binary holds at least one other private entitlement.
    """
    signals = set(PRIVILEGE_SIGNALS) & set(item["flags"])
    if "private-entitled" in signals and (signals & {"tcc-entitled", "weakened-runtime"}):
        entitlements = item["file"]["entitlements"]
        counted_keys = set(runtime_weakeners(entitlements)) | set(
            tcc_grant_entitlements(entitlements)
        )
        has_other_private = any(
            key.startswith(PRIVATE_ENTITLEMENTS) and key not in counted_keys for key in entitlements
        )
        if not has_other_private:
            signals.discard("private-entitled")
    return signals


def evidence_score(item: InventoryItem) -> int:
    """Return one point per capability plus SIGNAL_WEIGHT per distinct privilege signal."""
    return len(item["capabilities"]) + SIGNAL_WEIGHT * len(_counted_signals(item))


def _visible_tcc(scan: ScanResult, inventory: list[InventoryItem]) -> dict[str, Any]:
    """Keep TCC collection status plus grants that matched a visible Apple LOLBin."""
    grants: list[TccGrant] = []
    seen: set[str] = set()
    for item in inventory:
        for grant in item["tcc"]:
            key = json.dumps(grant, sort_keys=True)
            if key not in seen:
                seen.add(key)
                grants.append(grant)
    return {"sources": scan["tcc"]["sources"], "grants": grants}


def _file(
    item: InventoryItem, capabilities: dict[str, Any], notes: dict[str, NoteRef]
) -> dict[str, Any]:
    """Flatten one inventory item; entitlement values stay exactly as the scan recorded them.

    Techniques and tactics combine the file's capabilities with its note, if it has one.
    """
    record = item["file"]
    note = notes.get(item["note"]) if item["note"] else None
    techniques: dict[str, TechniqueRef] = {}
    tactics: dict[str, None] = {}
    for source in [capabilities[match["id"]] for match in item["capabilities"]] + (
        [note] if note else []
    ):
        techniques.update({t["id"]: t for t in source["techniques"]})
        tactics.update(dict.fromkeys(source["tactics"]))
    return {
        "path": record["path"],
        "summary": record["summary"],
        "link": record["link_target"],
        "owner": f"{record['owner']}:{record['group']}",
        "perms": record["perms"],
        "size": record["size"],
        "sha256": record["sha256"],
        "bsd_flags": record["bsd_flags"],
        "signing": record["signing"],
        "entitlements": record["entitlements"],
        "xpc": record["xpc"],
        "flags": item["flags"],
        "tcc": item["tcc"],
        "capabilities": item["capabilities"],
        "note": item["note"],
        "techniques": list(techniques.values()),
        "tactics": list(tactics),
        "privilege": note["privilege"] if note else _privilege(record),
        "score": evidence_score(item),
    }


def _privilege(record: FileRecord) -> str:
    """Who can run the file: "user" when others may execute it, else "root"."""
    perms = record["perms"] or ""
    return "user" if len(perms) > 9 and perms[9] in "xst" else "root"


def _explanations(inventory: list[InventoryItem]) -> dict[str, dict[str, Any]]:
    """Explain every entitlement key held by any inventoried file, keyed by the key itself."""
    keys = {key for item in inventory for key in item["file"]["entitlements"]}
    out = {}
    for key in sorted(keys):
        info = explain(key)
        out[key] = {
            "title": info.title,
            "summary": info.summary,
            "namespace": info.namespace,
            "url": info.url,
            "documented": info.documented,
        }
    return out
