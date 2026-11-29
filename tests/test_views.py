import pytest

from maclolbins.views import entitlement_info, explain_entitlement


def test_explain_entitlement_is_consistently_case_insensitive():
    lower = explain_entitlement("com.apple.security.cs.disable-library-validation")
    mixed = explain_entitlement("Com.Apple.Security.CS.Disable-Library-Validation")
    assert mixed["key"] == "Com.Apple.Security.CS.Disable-Library-Validation"
    assert mixed["documented"] is True
    assert mixed["namespace"] == lower["namespace"] == "Hardened runtime"
    assert mixed["apple_docs_url"] == lower["apple_docs_url"]
    assert mixed["weakens_runtime"] == lower["weakens_runtime"]
    assert mixed["weakens_runtime"] is not None

    undocumented = explain_entitlement("Com.Apple.Private.TCC.Allow")
    assert undocumented["documented"] is False
    assert undocumented["namespace"] == "Private TCC"
    assert undocumented["apple_docs_url"] is None
    assert undocumented["weakens_runtime"] is None


@pytest.mark.parametrize(
    "key", ["com.apple.private.tcc.allow", "com.apple.private.tcc.allow.overridable"]
)
def test_grant_keys_name_their_tcc_services(key):
    info = entitlement_info(key, ["kTCCServiceSystemPolicyAllFiles"])
    assert info["tcc_services"] == [
        {"service": "kTCCServiceSystemPolicyAllFiles", "label": "Full Disk Access"}
    ]


@pytest.mark.parametrize(
    "key",
    [
        "com.apple.private.tcc.allow-prompting",
        "com.apple.private.tcc.manager.access.delete",
        "com.apple.private.tcc.check-allow-on-responsible-process",
    ],
)
def test_non_grant_tcc_keys_list_no_services(key):
    assert entitlement_info(key, ["kTCCServiceAll"])["tcc_services"] == []


def test_grant_key_with_non_list_value_lists_no_services():
    assert entitlement_info("com.apple.private.tcc.allow", True)["tcc_services"] == []
