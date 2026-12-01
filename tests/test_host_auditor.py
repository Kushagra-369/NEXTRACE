from nextrace.host_auditor import _parse_address, _classify


def test_ipv4_address():
    assert _parse_address("127.0.0.1:8000") == ("127.0.0.1", 8000)


def test_ipv6_address():
    assert _parse_address("[::1]:443") == ("::1", 443)


def test_wildcard_ipv4():
    assert _classify("0.0.0.0") == ("all_interfaces", "medium")


def test_wildcard_ipv6():
    assert _classify("::") == ("all_interfaces", "medium")


def test_loopback():
    assert _classify("127.0.0.1") == ("localhost_only", "info")


def test_specific_interface():
    assert _classify("192.168.1.10") == ("specific_interface", "low")
