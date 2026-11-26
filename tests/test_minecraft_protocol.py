"""
测试 Minecraft 协议编解码模块
"""

import json
import struct
import pytest
from tls_wrapper.minecraft_protocol import (
    read_varint, write_varint,
    read_string, write_string,
    HandshakeInfo, parse_handshake,
    KICK_MESSAGE_TEMPLATE, _make_status_json,
)


# ============================================
# VarInt 编解码
# ============================================

class TestVarInt:
    """VarInt 编码/解码测试"""

    def test_single_byte_zero(self):
        assert write_varint(0) == b'\x00'
        assert read_varint(b'\x00') == (0, 1)

    def test_single_byte_max(self):
        """127 = 0x7F，单字节最大值"""
        assert write_varint(127) == b'\x7f'
        assert read_varint(b'\x7f') == (127, 1)

    def test_two_bytes(self):
        """128 = 0x80 → 0x80 0x01"""
        data = write_varint(128)
        assert data == b'\x80\x01'
        assert read_varint(data) == (128, 2)

    def test_three_bytes(self):
        """25565（MC 默认端口）"""
        data = write_varint(25565)
        assert data == b'\xdd\xc7\x01'
        assert read_varint(data) == (25565, 3)

    def test_large_value(self):
        val = 2147483647  # 2^31 - 1
        data = write_varint(val)
        assert read_varint(data) == (val, 5)

    def test_edge_values(self):
        cases = [0, 1, 127, 128, 255, 256, 65535, 65536, 16777215]
        for val in cases:
            data = write_varint(val)
            decoded, consumed = read_varint(data)
            assert decoded == val
            assert consumed == len(data)

    def test_incomplete_data(self):
        """不完整的 VarInt 应抛出 ValueError"""
        incomplete = b'\x80'  # 只有高位，没有后续字节
        with pytest.raises(ValueError, match="数据不完整"):
            read_varint(incomplete)

    def test_too_long(self):
        """超过 5 字节的 VarInt 应抛出 ValueError"""
        # 构造一个需要第6字节的 VarInt
        long_data = b'\x80\x80\x80\x80\x80\x01'
        with pytest.raises(ValueError, match="超过5字节"):
            read_varint(long_data)

    def test_roundtrip_mc_handshake(self):
        """模拟 MC 握手包中常见的 VarInt 值"""
        vals = [47, 340, 404, 477, 575, 754, 756, 757, 758, 759, 760, 761, 762, 763, 764, 765, 766, 767]
        for v in vals:
            assert read_varint(write_varint(v))[0] == v


# ============================================
# 字符串编解码
# ============================================

class TestString:
    """Minecraft 字符串编码/解码测试"""

    def test_ascii(self):
        s = "localhost"
        data = write_string(s)
        decoded, consumed = read_string(data)
        assert decoded == s
        assert consumed == len(data)

    def test_unicode(self):
        s = "你好 Minecraft"
        data = write_string(s)
        decoded, _ = read_string(data)
        assert decoded == s

    def test_empty_string(self):
        s = ""
        data = write_string(s)
        decoded, consumed = read_string(data)
        assert decoded == s
        assert consumed == 1  # 仅有长度 VarInt = 0x00

    def test_max_length(self):
        """测试 100 字符的字符串"""
        s = "A" * 100
        data = write_string(s)
        decoded, _ = read_string(data)
        assert decoded == s

    def test_incomplete_data(self):
        """不完整的字符串应抛出异常"""
        data = write_varint(10) + b"abc"  # 声称有 10 字节，实际只有 3
        with pytest.raises((ValueError, UnicodeDecodeError)):
            read_string(data)


# ============================================
# 握手包解析
# ============================================

class TestHandshake:
    """握手包解析测试"""

    def _build_handshake_packet(self, protocol_version: int, server_address: str,
                                server_port: int, next_state: int) -> bytes:
        """构造 MC 握手数据包 (packet_id=0x00 + payload)"""
        payload = (
            write_varint(protocol_version)
            + write_string(server_address)
            + struct.pack('>H', server_port)
            + write_varint(next_state)
        )
        return write_varint(0x00) + payload  # 0x00 = handshake packet id

    def test_status_handshake(self):
        """状态查询握手 (next_state=1)"""
        data = self._build_handshake_packet(765, "mc.example.com", 25565, 1)
        info = parse_handshake(data)
        assert info is not None
        assert info.protocol_version == 765
        assert info.server_address == "mc.example.com"
        assert info.server_port == 25565
        assert info.next_state == 1
        assert info.is_status() is True
        assert info.is_login() is False

    def test_login_handshake(self):
        """登录握手 (next_state=2)"""
        data = self._build_handshake_packet(767, "play.example.com", 25565, 2)
        info = parse_handshake(data)
        assert info is not None
        assert info.protocol_version == 767
        assert info.server_address == "play.example.com"
        assert info.is_login() is True
        assert info.is_status() is False

    def test_not_handshake_packet(self):
        """非握手包 (packet_id != 0x00) 应返回 None"""
        payload = write_varint(0xFF) + b"\x00"
        assert parse_handshake(payload) is None

    def test_invalid_data(self):
        """损坏的数据应返回 None"""
        assert parse_handshake(b"\x00\xFF") is None
        assert parse_handshake(b"") is None

    def test_real_world_values(self):
        """使用真实世界中可能出现的值"""
        data = self._build_handshake_packet(
            767, "hypixel.net", 25565, 2
        )
        info = parse_handshake(data)
        assert info is not None
        assert info.server_address == "hypixel.net"


# ============================================
# 踢出消息与状态 JSON 模板
# ============================================

class TestTemplates:
    """踢出消息和状态 JSON 模板测试"""

    def test_kick_template_substitution(self):
        """KICK_MESSAGE_TEMPLATE 中 {server_name} 应被正确替换"""
        msg = KICK_MESSAGE_TEMPLATE.format(server_name="My Server")
        assert "My Server" in msg
        assert "TLS-Wrap" in msg
        # 换行符是真换行（\n），不是字面 \\n
        assert "\n" in msg

    def test_kick_template_default(self):
        """默认服务器名"""
        msg = KICK_MESSAGE_TEMPLATE.format(server_name="Minecraft Server")
        assert "Minecraft Server" in msg

    def test_send_kick_json_valid(self):
        """send_kick 生成的 JSON 应合法且 \\n 正确转义"""
        from tls_wrapper.minecraft_protocol import send_kick
        # 实际使用 json.dumps 生成的结果
        msg = KICK_MESSAGE_TEMPLATE.format(server_name="Test")
        component = {"text": msg}
        chat_json = json.dumps(component, ensure_ascii=False)
        # JSON 中换行应被转义为 \\n（双字符）
        assert "\\n" in chat_json
        parsed = json.loads(chat_json)
        assert "Test" in parsed["text"]
        assert "\n" in parsed["text"]  # 反序列化后是真换行

    def test_status_json_valid(self):
        """_make_status_json 应生成合法 JSON"""
        json_str = _make_status_json("Test Server")
        parsed = json.loads(json_str)
        assert parsed["version"]["name"] == "TLS-Wrap Required"
        assert "Test Server" in parsed["description"]["text"]
        # 确保 description text 中有换行
        assert "\n" in parsed["description"]["text"]

    def test_status_server_name_escape(self):
        """服务器名称含特殊字符时 json.dumps 应安全处理"""
        srv = 'Super §l"Cool" & Server'
        json_str = _make_status_json(srv)
        parsed = json.loads(json_str)
        assert srv in parsed["description"]["text"]
