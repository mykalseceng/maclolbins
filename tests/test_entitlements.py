from maclolbins.entitlements import explain, runtime_weakener


def test_documented_key_links_to_apple():
    info = explain("com.apple.security.network.client")
    assert info.documented is True
    assert info.url.startswith(
        "https://developer.apple.com/documentation/bundleresources/entitlements/"
    )
    assert info.summary


def test_documented_lookup_is_case_insensitive():
    lower = explain("com.apple.security.cs.disable-library-validation")
    mixed = explain("Com.Apple.Security.CS.Disable-Library-Validation")
    assert lower.documented
    assert mixed.documented
    assert lower.url == mixed.url
    assert lower.title == mixed.title
    assert lower.summary == mixed.summary
    assert mixed.namespace == lower.namespace == "Hardened runtime"
    assert mixed.key == "Com.Apple.Security.CS.Disable-Library-Validation"


def test_real_mixed_case_apple_entitlement_is_documented():
    info = explain("com.apple.CommCenter.fine-grained")
    assert info.documented is True
    assert info.title == "com.apple.CommCenter.fine-grained"
    assert info.url.endswith("/com.apple.commcenter.fine-grained")


def test_runtime_weakener_lookup_is_case_insensitive():
    lower = runtime_weakener("com.apple.security.cs.disable-library-validation")
    mixed = runtime_weakener("Com.Apple.Security.CS.Disable-Library-Validation")
    assert lower is not None
    assert mixed == lower
    assert runtime_weakener("Get-Task-Allow") == runtime_weakener("get-task-allow")
    assert runtime_weakener("com.apple.private.tcc.allow") is None


def test_undocumented_key_has_no_offsite_link():
    info = explain("com.apple.private.tcc.allow")
    assert info.documented is False
    assert info.url == ""
    assert info.namespace == "Private TCC"


def test_namespace_is_assigned_by_prefix():
    assert explain("com.apple.rootless.volume.Preboot").namespace == "SIP (rootless)"
    assert explain("Com.Apple.Private.TCC.Allow").namespace == "Private TCC"
    assert explain("com.apple.security.cs.allow-jit").namespace == "Hardened runtime"
    assert explain("task_for_pid-allow").namespace == "Other"
