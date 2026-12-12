from pathlib import Path

import pytest

from vulnscan.fortigate import FortiGateError, load_fortigate

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_quoted_names_lists_and_policy_order():
    config = load_fortigate(FIXTURES / "fortigate-office.conf")
    assert not config.warnings and not config.unsupported_path
    assert config.table("system interface")["wan1"]["allowaccess"] == ("https", "ssh")
    assert config.table("firewall addrgrp")["Office cameras"]["member"] == ("Camera range", "Office subnet")
    assert config.table("firewall vip")["Camera forward"]["mappedip"] == ("192.0.2.20",)
    assert config.table("firewall service custom")["Camera port"]["tcp-portrange"] == ("8080", "8443-8444")
    assert list(config.table("firewall policy")) == ["30", "10", "50"]


def test_sensitive_values_and_ignored_nested_objects_never_enter_model(tmp_path):
    file = tmp_path / "test.conf"
    file.write_text('''config system interface
    edit "wan1"
        set role wan
        set password "SYNTHETIC-PASSWORD"
        set psksecret ENC SYNTHETIC-ENC
        set ip ENC SYNTHETIC-IP
        set certificate "-----BEGIN CERTIFICATE-----
end
SYNTHETIC-CERT
-----END CERTIFICATE-----"
        config ipv6
            set ip6-allowaccess https
        end
    next
end
config vpn certificate local
    edit ignored
        set private-key "-----BEGIN PRIVATE KEY-----
SYNTHETIC-KEY
-----END PRIVATE KEY-----"
    next
end
''', encoding="utf-8")
    config = load_fortigate(file)
    assert config.table("system interface") == {"wan1": {"role": ("wan",), "__uncertain__": ("yes",)}}
    assert "SYNTHETIC-" not in repr(config)
    assert config.warnings


@pytest.mark.parametrize("content", [b"#encrypted-config\nopaque", b"\x00binary", b"#config-version=x\nopaque", b"\xff"])
def test_encrypted_or_non_text_input_has_safe_instructions(tmp_path, content):
    path = tmp_path / "encrypted.conf"
    path.write_bytes(content)
    with pytest.raises(FortiGateError, match="Encryption disabled") as error:
        load_fortigate(path)
    assert "opaque" not in str(error.value)


def test_malformed_file_reports_only_line_number():
    with pytest.raises(FortiGateError, match="near line 4"):
        load_fortigate(FIXTURES / "fortigate-malformed.conf")
