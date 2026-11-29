import os
import sys
from pathlib import Path

import pytest
from conftest import ENTITLEMENTS_PLIST, SHIM_CODESIGN, b64, f_record, probe_text

from maclolbins.catalog import load_catalog
from maclolbins.probe import (
    DEFAULT_EXTRA_PATHS,
    DEFAULT_PATH_SOURCES,
    HEREDOC_DELIMITER,
    ProbeError,
    build_script,
    parse_codesign,
    parse_output,
    parse_whatis,
    run_probe,
)

LOCAL_BASH = ["/bin/bash", "-s"]


def test_parse_codesign_apple_platform_binary():
    signing = parse_codesign(
        "Identifier=com.apple.curl\nFormat=Mach-O\n"
        "CodeDirectory v=20400 size=1 flags=0x10000(runtime) hashes=1\n"
        "Platform identifier=26\nAuthority=macOS Software Signing\nAuthority=Apple Root CA\n"
        "TeamIdentifier=not set\n"
    )
    assert signing["state"] == "signed"
    assert signing["identifier"] == "com.apple.curl"
    assert signing["platform_binary"] is True
    assert signing["team_id"] is None
    assert signing["flags"] == ["runtime"]
    assert signing["authorities"] == ["macOS Software Signing", "Apple Root CA"]


def test_parse_codesign_adhoc_with_team_and_no_flags():
    signing = parse_codesign(
        "Identifier=a.out\nCodeDirectory v=20400 flags=0x2(adhoc) hashes=1\n"
        "Signature=adhoc\nTeamIdentifier=ABCDE12345\n"
    )
    assert signing["state"] == "adhoc"
    assert signing["team_id"] == "ABCDE12345"
    assert signing["platform_binary"] is False


@pytest.mark.parametrize(
    ("text", "state", "error"),
    [
        ("/opt/x: code object is not signed at all\n", "unsigned", "not signed at all"),
        ("/usr/bin/sudo: Permission denied\n", "unreadable", "Permission denied"),
        ("", "unreadable", "no output"),
    ],
)
def test_parse_codesign_failures(text, state, error):
    signing = parse_codesign(text)
    assert signing["state"] == state
    assert error in (signing["error"] or "")
    assert signing["identifier"] is None


def test_parse_output_joins_stats_hashes_and_entitlements():
    output = parse_output(
        probe_text(
            "P\t-rwsr-xr-x\troot\twheel\t1234\trestricted,compressed\t/bin/ps",
            "S\tabc123\t/bin/ps",
            f_record("/bin/ps", ents=ENTITLEMENTS_PLIST, link="../ps"),
            f_record("/usr/bin/swift", codesign=SHIM_CODESIGN),
        )
    )
    ps = output["files"]["/bin/ps"]
    assert (ps["perms"], ps["owner"], ps["size"], ps["sha256"]) == (
        "-rwsr-xr-x",
        "root",
        1234,
        "abc123",
    )
    assert ps["bsd_flags"] == ["restricted", "compressed"]
    assert ps["link_target"] == "../ps"
    assert ps["entitlements"]["com.apple.private.tcc.allow"] == ["kTCCServiceAll"]
    assert output["files"]["/usr/bin/swift"]["is_dev_shim"] is True
    assert output["files"]["/usr/bin/swift"]["sha256"] is None
    assert output["files"]["/usr/bin/swift"]["bsd_flags"] == []
    assert output["facts"]["developer_dir"] == "none"


def test_parse_output_splits_evidence_into_symbols_and_library_paths():
    tokens = b64("_curl_easy_perform\n/usr/lib/libcurl.4.dylib\n_curl_easy_perform\n\n")
    output = parse_output(
        probe_text(
            f_record("/usr/bin/curl"), f_record("/usr/bin/true"), f"C\t/usr/bin/curl\t{tokens}"
        )
    )
    curl = output["files"]["/usr/bin/curl"]
    assert curl["symbols"] == ["_curl_easy_perform"]
    assert curl["library_paths"] == ["/usr/lib/libcurl.4.dylib"]
    assert output["files"]["/usr/bin/true"]["symbols"] == []
    assert output["files"]["/usr/bin/true"]["library_paths"] == []


def test_parse_output_reads_tcc_sources_and_grants():
    output = parse_output(
        probe_text(
            "P\t-rwxr-xr-x\troot\twheel\t10\t-\t/opt/tool",
            "D\tsystem\tok\t/Library/Application Support/com.apple.TCC/TCC.db",
            "T\tsystem\tkTCCServiceSystemPolicyAllFiles\t/opt/tool\t1\t2\tUNUSED",
            "D\tuser\tunreadable\tError: authorization denied ",
            "T\tuser\tkTCCServiceAppleEvents\tcom.apple.Terminal\t0\t0\tcom.apple.finder",
            "T\tuser\tkTCCServiceCamera\tcom.example.app\t0\t5\t",
            "T\tuser\tkTCCServiceMicrophone\tcom.example.app\t0\t1\t",
            f_record("/opt/tool"),
        )
    )
    assert output["files"]["/opt/tool"]["bsd_flags"] == []
    sources = {s["scope"]: s for s in output["tcc"]["sources"]}
    assert sources["system"]["status"] == "ok"
    assert sources["user"] == {
        "scope": "user",
        "status": "unreadable",
        "detail": "Error: authorization denied",
    }
    fda, automation, camera, microphone = output["tcc"]["grants"]
    assert (fda["client_type"], fda["auth"], fda["target"]) == ("path", "allowed", None)
    assert (automation["client_type"], automation["auth"]) == ("bundle", "denied")
    assert automation["target"] == "com.apple.finder"
    assert (fda["auth_value"], automation["auth_value"]) == (2, 0)
    # Codes outside 0-3 must not be mistaken for "unknown" (1); the raw code is kept.
    assert (camera["auth"], camera["auth_value"], camera["target"]) == ("other", 5, None)
    assert (microphone["auth"], microphone["auth_value"]) == ("unknown", 1)


def test_parse_output_without_tcc_records_has_empty_snapshot():
    output = parse_output(probe_text(f_record("/x")))
    assert output["tcc"] == {"sources": [], "grants": []}


def test_parse_output_attaches_launchd_xpc_candidate_evidence():
    mach_services = b64(
        '{"com.apple.helper":{"HideUntilCheckIn":true},"com.apple.helper.events":true}'
    )
    listener_markers = b64("NSXPCListener\nshouldAcceptNewConnection")
    output = parse_output(
        probe_text(
            f_record("/usr/libexec/helper"),
            "X\t/usr/libexec/helper\tcom.apple.helper\tsystem\t"
            f"/System/Library/LaunchDaemons/com.apple.helper.plist\t"
            f"{mach_services}\t{listener_markers}",
        )
    )
    (registration,) = output["files"]["/usr/libexec/helper"]["xpc"]
    assert registration["label"] == "com.apple.helper"
    assert registration["run_context"] == "system"
    assert registration["listener_markers"] == ["NSXPCListener", "shouldAcceptNewConnection"]
    assert registration["mach_services"] == [
        {
            "name": "com.apple.helper",
            "properties": {"HideUntilCheckIn": True},
        },
        {"name": "com.apple.helper.events", "properties": True},
    ]


def test_parse_output_converts_plist_data_to_json_safe_values():
    plist = (
        '<?xml version="1.0"?><plist version="1.0"><dict>'
        "<key>blob</key><data>AAE=</data><key>when</key><date>2026-01-01T00:00:00Z</date>"
        "</dict></plist>"
    )
    record = parse_output(probe_text(f_record("/x", ents=plist)))["files"]["/x"]
    assert record["entitlements"]["blob"] == "base64:AAE="
    assert record["entitlements"]["when"].startswith("2026-01-01")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("H\tonly-key\n", "expected 2"),
        ("Z\twhat\n", "unknown record"),
        ("M\t/gone\n", "unknown record"),
        ("C\t/x\tnot-base64!\nE\tok\n", "invalid base64"),
        ("H\tk\tv\n", "truncated"),
        ("F\t/x\t\t0\tnot-base64!\t\nE\tok\n", "invalid base64"),
        (f"F\t/x\t\t0\t\t{b64('<plist><array/></plist>')}\nE\tok\n", "not a dictionary"),
        (f"F\t/x\t\t0\t\t{b64('garbage')}\nE\tok\n", "not a valid plist"),
        ("P\t-rwxr-xr-x\troot\twheel\t1\t/x\nE\tok\n", "expected 6"),
        ("D\tother\tok\t/db\nE\tok\n", "unknown TCC database"),
        ("D\tsystem\tbroken\t/db\nE\tok\n", "unknown TCC database"),
        ("T\tsystem\tsvc\tclient\t9\t2\t\nE\tok\n", "unknown TCC grant"),
        ("T\tsystem\tsvc\tclient\t1\nE\tok\n", "expected 6"),
        ("T\tsystem\tsvc\tclient\t1\tallowed\t\nE\tok\n", "unknown TCC grant"),
        (
            "X\t/x\tlabel\tother\t/p\t"
            + b64('{"svc":true}')
            + "\t"
            + b64("NSXPCListener")
            + "\nE\tok\n",
            "unknown XPC run context",
        ),
        (
            "X\t/x\tlabel\tsystem\t/p\t" + b64("{}") + "\t" + b64("NSXPCListener") + "\nE\tok\n",
            "non-empty dictionary",
        ),
        (
            "X\t/x\tlabel\tsystem\t/p\t"
            + b64('{"svc":true}')
            + "\t"
            + b64("made-up-marker")
            + "\nE\tok\n",
            "unknown XPC listener markers",
        ),
    ],
)
def test_parse_output_rejects_malformed_input(text, message):
    with pytest.raises(ProbeError, match=message):
        parse_output(text)


def test_build_script_carries_path_sources_and_symbols():
    script = build_script(["_curl_easy_perform"], ["/etc/paths", "/etc/paths.d"])
    assert "LOLBINS_PATH_SOURCES=$(cat <<'__LOLBINS_EOF__'\n/etc/paths\n/etc/paths.d\n" in script
    assert "LOLBINS_SYMBOLS=$(cat <<'__LOLBINS_EOF__'\n_curl_easy_perform\n" in script
    assert "LOLBINS_EXTRA_PATHS=" not in script
    for helper in DEFAULT_EXTRA_PATHS:
        assert helper in script
    assert DEFAULT_PATH_SOURCES == ("/etc/paths", "/etc/paths.d")

    override = build_script(["_curl_easy_perform"], ["/etc/paths"], extra_paths=["/opt/my tool"])
    assert "LOLBINS_EXTRA_PATHS=$(cat <<'__LOLBINS_EOF__'\n/opt/my tool\n" in override


def test_build_script_rejects_values_that_would_break_the_heredoc():
    with pytest.raises(ProbeError, match="cannot be passed"):
        build_script(["_a\nb"])
    with pytest.raises(ProbeError, match="cannot be passed"):
        build_script(["_x"], [HEREDOC_DELIMITER])
    with pytest.raises(ProbeError, match="cannot be passed"):
        build_script(["_x"], extra_paths=[HEREDOC_DELIMITER])


def test_parse_output_preserves_spaces_in_paths():
    path = "/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor"
    tokens = b64("_OBJC_CLASS_$_NSPropertyListSerialization\n")
    output = parse_output(
        probe_text(
            f"P\t-rwxr-xr-x\troot\twheel\t4096\trestricted\t{path}",
            f"S\t{'a' * 64}\t{path}",
            f_record(path),
            f"C\t{path}\t{tokens}",
        )
    )
    record = output["files"][path]
    assert record["perms"] == "-rwxr-xr-x"
    assert record["sha256"] == "a" * 64
    assert record["bsd_flags"] == ["restricted"]
    assert record["symbols"] == ["_OBJC_CLASS_$_NSPropertyListSerialization"]


def test_run_probe_reports_missing_command():
    with pytest.raises(ProbeError, match="not found on PATH"):
        run_probe(["/nonexistent/prlctl"], [], timeout=5)


def test_run_probe_reports_failure_with_stderr():
    with pytest.raises(ProbeError, match=r"exit code 3.*boom"):
        run_probe(["/bin/sh", "-c", "echo boom >&2; exit 3"], [], timeout=5)


def test_run_probe_reports_timeout():
    with pytest.raises(ProbeError, match=r"did not finish within 0\.2s"):
        run_probe(["/bin/sh", "-c", "exec /bin/sleep 5"], [], timeout=0.2)


def path_sources(tmp_path: Path, *dirs: Path) -> list[str]:
    """Write a paths file and a paths.d directory listing dirs, as /etc/paths does."""
    first, *rest = dirs
    paths = tmp_path / "paths"
    paths.write_text(f"# default PATH\n{first}\n\n{first}\n")
    paths_d = tmp_path / "paths.d"
    paths_d.mkdir()
    for index, directory in enumerate(rest):
        (paths_d / f"{90 - index:02d}-extra").write_text(f"{directory}\n")
    return [str(paths), str(paths_d), str(tmp_path / "no-such-source")]


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_probe_script_end_to_end_on_this_mac(tmp_path: Path):
    scan_dir = tmp_path / "bin"
    scan_dir.mkdir()
    script = scan_dir / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    (scan_dir / "not-executable").write_text("data")
    (scan_dir / "link").symlink_to("hello.sh")
    space_dir = tmp_path / "with space"
    space_dir.mkdir()
    spaced = space_dir / "tool"
    spaced.write_text("#!/bin/sh\n")
    # A setuid file owned by the test user in a private temp dir, so the flag can be observed.
    os.chmod(spaced, 0o4755)  # noqa: S103
    later_dir = tmp_path / "later"
    later_dir.mkdir()

    output = run_probe(
        LOCAL_BASH,
        [],
        timeout=60,
        path_sources=path_sources(tmp_path, scan_dir, later_dir, space_dir),
        extra_paths=(),
    )

    # paths.d files are read in name order, so 89-extra (space_dir) comes before 90-extra.
    assert output["facts"]["path_dirs"] == f"{scan_dir}:{space_dir}:{later_dir}"
    assert set(output["files"]) == {str(script), str(scan_dir / "link"), str(spaced)}
    hello = output["files"][str(script)]
    assert hello["is_script"] is True
    assert hello["signing"]["state"] == "unsigned"
    assert hello["sha256"] is not None
    assert len(hello["sha256"]) == 64
    assert output["files"][str(scan_dir / "link")]["link_target"] == "hello.sh"
    assert output["files"][str(spaced)]["perms"] == "-rwsr-xr-x"
    assert hello["bsd_flags"] == []
    assert hello["symbols"] == []  # scripts get no evidence record
    assert {source["scope"] for source in output["tcc"]["sources"]} == {"system", "user"}
    assert all(source["detail"] == source["detail"].strip() for source in output["tcc"]["sources"])
    assert output["facts"]["user"]
    assert "collected_at" in output["facts"]


def linked_system_tools(tmp_path: Path, *tools: str) -> Path:
    """Make a PATH directory of symlinks to real system binaries."""
    bin_dir = tmp_path / "sysbin"
    bin_dir.mkdir()
    for tool in tools:
        (bin_dir / Path(tool).name).symlink_to(tool)
    return bin_dir


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_probe_script_reads_real_entitlements_and_evidence(tmp_path: Path):
    bin_dir = linked_system_tools(tmp_path, "/usr/bin/tccutil", "/usr/bin/curl")
    output = run_probe(
        LOCAL_BASH,
        ["_curl_easy_perform", "_TCCAccessReset", "_no_such_symbol"],
        timeout=60,
        path_sources=path_sources(tmp_path, bin_dir),
        extra_paths=(),
    )
    tccutil = output["files"][str(bin_dir / "tccutil")]
    assert tccutil["signing"]["platform_binary"] is True
    assert "restricted" in tccutil["bsd_flags"]
    assert any(key.startswith("com.apple.private.tcc.") for key in tccutil["entitlements"])
    assert tccutil["symbols"] == ["_TCCAccessReset"]
    curl = output["files"][str(bin_dir / "curl")]
    assert curl["symbols"] == ["_curl_easy_perform"]
    assert any(lib.endswith("/libcurl.4.dylib") for lib in curl["library_paths"])


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_packaged_catalog_matches_open_by_its_real_import(tmp_path: Path):
    bin_dir = linked_system_tools(tmp_path, "/usr/bin/open")
    catalog = load_catalog()
    output = run_probe(
        LOCAL_BASH,
        catalog.all_symbols(),
        timeout=60,
        path_sources=path_sources(tmp_path, bin_dir),
        extra_paths=(),
    )
    record = output["files"][str(bin_dir / "open")]
    (opens_apps,) = (cap for cap in catalog.capabilities if cap.id == "opens-apps")
    evidence = opens_apps.evidence(record["symbols"], record["library_paths"])
    assert "__LSOpenURLsWithCompletionHandler" in evidence  # the Mach-O name of the SPI


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_packaged_catalog_matches_diskutil_by_its_erase_classes(tmp_path: Path):
    bin_dir = linked_system_tools(tmp_path, "/usr/sbin/diskutil")
    catalog = load_catalog()
    output = run_probe(
        LOCAL_BASH,
        catalog.all_symbols(),
        timeout=60,
        path_sources=path_sources(tmp_path, bin_dir),
        extra_paths=(),
    )
    record = output["files"][str(bin_dir / "diskutil")]
    (erases_disks,) = (cap for cap in catalog.capabilities if cap.id == "erases-disks")
    evidence = erases_disks.evidence(record["symbols"], record["library_paths"])
    assert {"_OBJC_CLASS_$_DMEraseDisk", "_OBJC_CLASS_$_SKAPFSSnapshotDisk"} <= set(evidence)


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_probe_script_probes_off_path_helpers_with_spaces(tmp_path: Path):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    helper_dir = tmp_path / "Script Editor.app" / "Contents" / "MacOS"
    helper_dir.mkdir(parents=True)
    spaced_helper = helper_dir / "Script Editor"
    spaced_helper.write_text("#!/bin/sh\necho ok\n")
    spaced_helper.chmod(0o755)
    missing_helper = tmp_path / "does not exist"

    output = run_probe(
        LOCAL_BASH,
        [],
        timeout=60,
        path_sources=path_sources(tmp_path, empty_dir),
        extra_paths=[str(spaced_helper), str(missing_helper)],
    )
    assert set(output["files"]) == {str(spaced_helper)}
    record = output["files"][str(spaced_helper)]
    assert record["is_script"] is True
    assert record["perms"] == "-rwxr-xr-x"
    assert record["sha256"] is not None
    assert len(record["sha256"]) == 64


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_probe_script_collects_stock_off_path_helpers(tmp_path: Path):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    catalog = load_catalog()
    output = run_probe(
        LOCAL_BASH,
        catalog.all_symbols(),
        timeout=60,
        path_sources=path_sources(tmp_path, empty_dir),
    )
    expected = {p for p in DEFAULT_EXTRA_PATHS if Path(p).is_file() and os.access(p, os.X_OK)}
    assert expected <= set(output["files"])
    script_editor = "/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor"
    if script_editor in expected:
        rec = output["files"][script_editor]
        assert rec["signing"]["platform_binary"] is True
        assert rec["sha256"] is not None
        assert "_OBJC_CLASS_$_NSPropertyListSerialization" in rec["symbols"]


def test_parse_whatis_prefers_most_specific_page():
    summaries = parse_whatis(
        [
            "builtin(1), !(1), log(1), login(1) - shell built-in commands",
            "log(1)                   - Access system wide log messages",
            "curl(1)                  - transfer a URL",
            "curl-config(1)           - Get information about a libcurl installation",
            "tool(3)                  - library page",
            "tool(8)                  - admin page",
            "malformed line without separator",
        ]
    )
    assert summaries["log"] == "Access system wide log messages"
    assert summaries["login"] == "shell built-in commands"
    assert summaries["curl"] == "transfer a URL"
    assert summaries["tool"] == "admin page"
    assert "malformed" not in " ".join(summaries)


def test_parse_output_attaches_summary_by_basename():
    output = parse_output(
        probe_text(
            f_record("/usr/bin/curl"), f_record("/usr/bin/nodoc"), "W\tcurl(1) - transfer a URL"
        )
    )
    assert output["files"]["/usr/bin/curl"]["summary"] == "transfer a URL"
    assert output["files"]["/usr/bin/nodoc"]["summary"] is None


@pytest.mark.skipif(sys.platform != "darwin", reason="probe.sh relies on macOS tools")
def test_probe_script_collects_man_page_summaries(tmp_path: Path):
    bin_dir = linked_system_tools(tmp_path, "/usr/bin/tccutil", "/usr/bin/log")
    output = run_probe(
        LOCAL_BASH, [], timeout=120, path_sources=path_sources(tmp_path, bin_dir), extra_paths=()
    )
    summary = output["files"][str(bin_dir / "tccutil")]["summary"]
    assert summary is not None
    assert "privacy" in summary.lower()
    log_summary = output["files"][str(bin_dir / "log")]["summary"]
    assert log_summary is not None
    assert "log" in log_summary.lower()
    assert "built-in" not in log_summary.lower()
