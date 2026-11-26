"""
测试配置模块（地址解析）
"""

import pytest

from tls_wrapper.config import _parse_address


class TestParseAddress:
    """地址解析测试"""

    # (input, expected_output)
    PARSE_CASES = [
        # IPv4 + 端口
        ("127.0.0.1:25565", ("127.0.0.1", 25565)),
        ("0.0.0.0:443", ("0.0.0.0", 443)),
        ("192.168.1.1:1234", ("192.168.1.1", 1234)),
        # IPv4 无端口（默认 25565）
        ("127.0.0.1", ("127.0.0.1", 25565)),
        ("0.0.0.0", ("0.0.0.0", 25565)),
        # IPv6 方括号 + 端口
        ("[::1]:25565", ("::1", 25565)),
        ("[2001:db8::1]:4433", ("2001:db8::1", 4433)),
        ("[fe80::1]:12345", ("fe80::1", 12345)),
        # IPv6 方括号 无端口（默认 25565）
        ("[::1]", ("::1", 25565)),
        ("[2001:db8::1]", ("2001:db8::1", 25565)),
        # 裸 IPv6（无方括号，多个冒号 → 视为裸 IPv6，默认端口）
        ("::1", ("::1", 25565)),
        ("2001:db8::1", ("2001:db8::1", 25565)),
        ("fe80::1", ("fe80::1", 25565)),
        ("::ffff:172.16.0.1", ("::ffff:172.16.0.1", 25565)),
        # 主机名
        ("localhost:25565", ("localhost", 25565)),
        ("mc.example.com:25565", ("mc.example.com", 25565)),
        ("hypixel.net:25565", ("hypixel.net", 25565)),
        # 主机名无端口
        ("localhost", ("localhost", 25565)),
        ("minecraft.net", ("minecraft.net", 25565)),
    ]

    @pytest.mark.parametrize("address,expected", PARSE_CASES)
    def test_valid_addresses(self, address, expected):
        assert _parse_address(address) == expected

    def test_invalid_port(self):
        """端口非数字应抛出 ValueError"""
        with pytest.raises(ValueError, match="无效的端口号"):
            _parse_address("127.0.0.1:abc")

    def test_ipv6_bracket_invalid_port(self):
        """IPv6 方括号格式的端口非数字应抛出 ValueError"""
        with pytest.raises(ValueError, match="无效的端口号"):
            _parse_address("[::1]:notaport")

    def test_edge_empty_bracket(self):
        """空方括号应返回空字符串 host"""
        host, port = _parse_address("[]:25565")
        assert host == ""
        assert port == 25565

    def test_ipv6_many_colons(self):
        """多个冒号的 IPv6 压缩格式"""
        host, port = _parse_address("2001:db8:85a3::8a2e:370:7334")
        assert host == "2001:db8:85a3::8a2e:370:7334"
        assert port == 25565
